import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import time
import uuid

from vps_migration.core import common as c

MAIN = Path('/etc/ssh/sshd_config')
INCLUDE = Path('/etc/ssh/vps-stack-port.conf')
SOCKET = Path('/etc/systemd/system/ssh.socket.d/90-vps-stack-port.conf')
JAIL = Path('/etc/fail2ban/jail.d/99-vps-stack-port.local')
PENDING = Path('/etc/ssh/vps-stack-port-pending.json')


def validate_port(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ValueError('Новый SSH-порт должен быть целым числом от 1024 до 65535')
    return value


def connection_port():
    fields = os.environ.get('SSH_CONNECTION', '').split()
    if len(fields) != 4 or not fields[3].isdigit():
        raise RuntimeError('Нужно проверенное SSH-соединение')
    return int(fields[3])


def clean_main(content):
    lines = content.splitlines(keepends=True)
    cleaned = []
    in_match = False
    for line in lines:
        keyword = line.strip().split(None, 1)[0].lower() if line.strip() else ''
        if keyword == 'match':
            in_match = True
        if not in_match and keyword == 'port':
            continue
        if line.strip() == 'Include ' + str(INCLUDE):
            continue
        cleaned.append(line)
    return 'Include ' + str(INCLUDE) + '\n' + ''.join(cleaned)


def snapshot(path):
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise RuntimeError('Символическая ссылка в настройках SSH; нужна ручная проверка')
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise RuntimeError('Неожиданный файл настроек SSH')
    return {'content': base64.b64encode(path.read_bytes()).decode(), 'mode': path.stat().st_mode & 0o777}


def save(job, state):
    c.write(job / 'ssh-port-state.json', state)


def read_state(job):
    return json.loads((job / 'ssh-port-state.json').read_text())


def effective_ports():
    output = c.run(['/usr/sbin/sshd', '-T']).stdout.decode().splitlines()
    return {int(line.split()[1]) for line in output if line.startswith('port ')}


def listening_ports():
    output = c.run(['ss', '-H', '-ltn']).stdout.decode()
    ports = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].rsplit(':', 1)[-1].isdigit():
            ports.add(int(fields[3].rsplit(':', 1)[-1]))
    return ports


def apply_ports(state, ports):
    c.write(INCLUDE, ''.join('Port ' + str(port) + '\n' for port in ports))
    c.write(MAIN, clean_main(base64.b64decode(state['files']['main']['content']).decode()))
    if state['socket_active']:
        c.write(SOCKET, '[Socket]\nListenStream=\n' + ''.join('ListenStream=' + str(port) + '\n' for port in ports))
    c.write(JAIL, '[sshd]\nport = ' + ','.join(str(port) for port in ports) + '\n')
    c.run(['/usr/sbin/sshd', '-t'])
    if effective_ports() != set(ports):
        raise RuntimeError('Дополнительные Port/Include мешают смене порта; требуется ручная проверка')
    c.run(['fail2ban-client', '-t'])
    c.run(['systemctl', 'daemon-reload'])
    if state['socket_active']:
        c.run(['systemctl', 'stop', 'ssh.service'])
        c.run(['systemctl', 'restart', 'ssh.socket'])
        c.run(['systemctl', 'start', 'ssh.service'])
    else:
        c.run(['systemctl', 'reload', 'ssh.service'])
    c.run(['fail2ban-client', 'reload'])
    for attempt in range(40):
        listening = listening_ports()
        if set(ports) <= listening and (len(ports) != 1 or state['old'] not in listening):
            break
        if attempt == 39:
            raise RuntimeError('Новые SSH-порты не начали слушать или старый слушатель остался активным')
        time.sleep(0.25)


def prepare(request, job):
    port = validate_port(request.get('ssh_new_port'))
    old = connection_port()
    if old == port:
        raise ValueError('SSH уже использует выбранный порт')
    state_file = job / 'ssh-port-state.json'
    if state_file.exists():
        raise RuntimeError('Задание смены порта уже существует; проверьте его состояние перед повтором')
    if PENDING.exists():
        raise RuntimeError('На сервере уже есть незавершённая смена SSH-порта')
    c.run(['/usr/sbin/sshd', '-t'])
    if effective_ports() != {old}:
        raise RuntimeError('Поддерживается один исходный SSH-порт без скрытых дополнительных слушателей')
    if shutil.which('docker'):
        published = c.run(['docker', 'ps', '--format', '{{.Ports}}']).stdout.decode()
        for start, end in re.findall(r':([0-9]+)(?:-([0-9]+))?->[^\s,]+/tcp', published):
            if int(start) <= port <= int(end or start):
                raise ValueError('Новый порт уже опубликован контейнером')
    if port in listening_ports():
        raise ValueError('Новый TCP-порт уже занят')
    kill_mode = c.run(['systemctl', 'show', 'ssh.service', '-p', 'KillMode', '--value']).stdout.decode().strip()
    if kill_mode != 'process':
        raise RuntimeError('SSH-служба может завершить текущие сеансы при перезапуске; нужна консольная настройка')
    c.run(['fail2ban-client', 'status', 'sshd'])
    ufw = c.run(['env', 'LC_ALL=C', 'ufw', 'status']).stdout.decode()
    if not ufw.startswith('Status: active'):
        raise RuntimeError('Для автоматической смены нужен активный UFW; внешний firewall откройте отдельно')
    paths = {'main': MAIN, 'include': INCLUDE, 'socket': SOCKET, 'jail': JAIL}
    files = {name: snapshot(path) for name, path in paths.items()}
    if files['main'] is None:
        raise RuntimeError('Основной файл sshd отсутствует')
    state = {'old': old, 'new': port, 'files': files, 'committed': False, 'rolled_back': False,
             'socket_active': c.run(['systemctl', 'is-active', '--quiet', 'ssh.socket'], check=False).returncode == 0,
             'unit': 'vps-ssh-port-' + uuid.uuid4().hex, 'ufw_added': False}
    save(job, state)
    c.write(PENDING, {'job': str(job)})
    try:
        c.run(['systemd-run', '--unit=' + state['unit'], '--on-active=300s', '--timer-property=AccuracySec=1s',
               '/usr/bin/python3', str(job / 'remote.py'), 'ssh-port-rollback', '--job', str(job)])
        rules = c.run(['env', 'LC_ALL=C', 'ufw', 'show', 'added']).stdout.decode().splitlines()
        state['ufw_added'] = not any(re.fullmatch(r'ufw allow (?:in )?' + str(port) + r'/tcp(?: comment .*)?', line) for line in rules)
        save(job, state)
        c.run(['ufw', 'allow', str(port) + '/tcp'])
        apply_ports(state, [old, port])
    except Exception:
        rollback(job)
        raise


def rollback(job):
    state = read_state(job)
    if state['committed'] or state['rolled_back']:
        return
    restore_files(state['files'], state['socket_active'])
    if state['ufw_added']:
        c.run(['ufw', '--force', 'delete', 'allow', str(state['new']) + '/tcp'])
    state['rolled_back'] = True
    save(job, state)
    PENDING.unlink(missing_ok=True)


def switch(job):
    state = read_state(job)
    if state['rolled_back'] or state['committed']:
        raise RuntimeError('Операция уже завершена или откачена')
    if connection_port() != state['new']:
        raise RuntimeError('Переключение возможно только через новое SSH-соединение на новом порту')
    apply_ports(state, [state['new']])
    state['switched'] = True
    save(job, state)


def commit(job):
    state = read_state(job)
    if state['rolled_back']:
        raise RuntimeError('Сработал откат; новый порт не подтверждён')
    if connection_port() != state['new']:
        raise RuntimeError('Подтверждение возможно только через новое SSH-соединение на новом порту')
    if state['committed']:
        return
    if not state.get('switched') or effective_ports() != {state['new']}:
        raise RuntimeError('Сначала необходимо закрыть старый SSH-слушатель и повторно проверить новый вход')
    listening = listening_ports()
    if state['new'] not in listening or state['old'] in listening:
        raise RuntimeError('Состояние слушателей не соответствует новому SSH-порту')
    state['backup_sha256'] = backup_hash(state['files'])
    state['committed'] = True
    save(job, state)
    PENDING.unlink(missing_ok=True)
    c.run(['systemctl', 'stop', state['unit'] + '.timer'])


def restore_files(files, socket_active):
    paths = {'main': MAIN, 'include': INCLUDE, 'socket': SOCKET, 'jail': JAIL}
    for name, path in paths.items():
        before = files[name]
        if before is None:
            path.unlink(missing_ok=True)
        else:
            c.write(path, base64.b64decode(before['content']))
            path.chmod(before['mode'])
    c.run(['/usr/sbin/sshd', '-t'])
    c.run(['systemctl', 'daemon-reload'])
    if socket_active:
        c.run(['systemctl', 'stop', 'ssh.service'])
        c.run(['systemctl', 'restart', 'ssh.socket'])
        c.run(['systemctl', 'start', 'ssh.service'])
    else:
        c.run(['systemctl', 'reload', 'ssh.service'])
    c.run(['fail2ban-client', 'reload'])


JOB_ROOT = Path('/root/vps-transfer')


def expected_contents(state):
    content: dict[str, bytes | None] = {'main': clean_main(base64.b64decode(state['files']['main']['content']).decode()).encode(),
               'include': ('Port ' + str(state['new']) + '\n').encode(),
               'jail': ('[sshd]\nport = ' + str(state['new']) + '\n').encode()}
    if state['socket_active']:
        content['socket'] = ('[Socket]\nListenStream=\nListenStream=' + str(state['new']) + '\n').encode()
    else:
        before = state['files']['socket']
        content['socket'] = base64.b64decode(before['content']) if before else None
    return content


def backup_hash(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def validated_source(request, job):
    value = request.get('ssh_source_job')
    if not isinstance(value, str):
        raise ValueError('Нужна предыдущая операция SSH')
    source = Path(value).resolve()
    if source.parent != JOB_ROOT.resolve() or source == job.resolve() or not re.fullmatch('[a-z0-9-]+', source.name):
        raise ValueError('Недопустимый каталог предыдущей операции')
    path = source / 'ssh-port-state.json'
    if path.is_symlink() or path.stat().st_size > 8 * 1024 ** 2:
        raise ValueError('Недопустимый файл предыдущей операции')
    state = json.loads(path.read_text())
    if state.get('committed') is not True or state.get('rolled_back') is not False or (state.get('restored_by') and state['restored_by'] != str(job)):
        raise ValueError('Предыдущая смена не подтверждена или уже отменена')
    if (type(state.get('old')) is not int or not 1 <= state['old'] <= 65535
            or type(state.get('new')) is not int or not 1024 <= state['new'] <= 65535
            or state['old'] == state['new'] or type(state.get('socket_active')) is not bool
            or type(state.get('ufw_added')) is not bool):
        raise ValueError('Некорректная запись предыдущей операции')
    files = state.get('files')
    if not isinstance(files, dict) or set(files) != {'main', 'include', 'socket', 'jail'} or files['main'] is None:
        raise ValueError('Неполная резервная копия SSH')
    if state.get('backup_sha256') != backup_hash(files):
        raise ValueError('Контрольная сумма исходной копии отсутствует или не совпадает; автоматический откат запрещён')
    for row in files.values():
        if row is None:
            continue
        if (not isinstance(row, dict) or set(row) != {'content', 'mode'} or type(row['mode']) is not int
                or not 0 <= row['mode'] <= 0o777 or not isinstance(row['content'], str)
                or len(row['content']) > 2 * 1024 ** 2):
            raise ValueError('Некорректная резервная копия SSH')
        base64.b64decode(row['content'], validate=True)
    return source, state


def restore_prepare(request, job):
    source, before = validated_source(request, job)
    if connection_port() != before['new']:
        raise RuntimeError('Откат нужно запускать через текущий порт отменяемой операции')
    if PENDING.exists() or (job / 'ssh-port-state.json').exists():
        raise RuntimeError('Сначала завершите текущую SSH-операцию')
    if before['old'] in listening_ports():
        raise RuntimeError('Исходный порт уже занят другим слушателем')
    if shutil.which('docker'):
        published = c.run(['docker', 'ps', '--format', '{{.Ports}}']).stdout.decode()
        if any(int(start) <= before['old'] <= int(end or start)
               for start, end in re.findall(r':([0-9]+)(?:-([0-9]+))?->[^\s,]+/tcp', published)):
            raise RuntimeError('Исходный порт уже опубликован контейнером')
    c.run(['fail2ban-client', '-t'])
    paths = {'main': MAIN, 'include': INCLUDE, 'socket': SOCKET, 'jail': JAIL}
    current = {name: snapshot(path) for name, path in paths.items()}
    for name, expected in expected_contents(before).items():
        actual = base64.b64decode(current[name]['content']) if current[name] else None
        if actual != expected:
            raise RuntimeError('SSH-файлы изменены после смены порта; автоматический откат остановлен')
    active = c.run(['systemctl', 'is-active', '--quiet', 'ssh.socket'], check=False).returncode == 0
    if active != before['socket_active']:
        raise RuntimeError('Режим socket activation изменён после операции')
    kill_mode = c.run(['systemctl', 'show', 'ssh.service', '-p', 'KillMode', '--value']).stdout.decode().strip()
    if kill_mode != 'process':
        raise RuntimeError('SSH-служба может завершить сеансы; нужна консольная настройка')
    ufw = c.run(['env', 'LC_ALL=C', 'ufw', 'status']).stdout.decode()
    if not ufw.startswith('Status: active') or effective_ports() != {before['new']}:
        raise RuntimeError('Состояние SSH/firewall изменилось; нужна ручная проверка')
    state = {'old': before['new'], 'new': before['old'], 'files': current, 'committed': False,
             'rolled_back': False, 'socket_active': active, 'unit': 'vps-ssh-port-' + uuid.uuid4().hex,
             'ufw_added': False, 'restore_source': str(source), 'switched': False}
    save(job, state)
    c.write(PENDING, {'job': str(job)})
    try:
        c.run(['systemd-run', '--unit=' + state['unit'], '--on-active=300s', '--timer-property=AccuracySec=1s',
               '/usr/bin/python3', str(job / 'remote.py'), 'ssh-port-rollback', '--job', str(job)])
        rules = c.run(['env', 'LC_ALL=C', 'ufw', 'show', 'added']).stdout.decode().splitlines()
        state['ufw_added'] = not any(re.fullmatch(r'ufw allow (?:in )?' + str(state['new']) + r'/tcp(?: comment .*)?', line) for line in rules)
        save(job, state)
        c.run(['ufw', 'allow', str(state['new']) + '/tcp'])
        restore_files(before['files'], active)
        if effective_ports() != {state['new']}:
            raise RuntimeError('Исходный порт не восстановлен')
        for attempt in range(40):
            listening = listening_ports()
            if state['new'] in listening and state['old'] not in listening:
                break
            if attempt == 39:
                raise RuntimeError('Исходный SSH-слушатель не восстановлен')
            time.sleep(0.25)
        state['switched'] = True
        save(job, state)
    except Exception:
        rollback(job)
        raise


def restore_commit(job):
    state = read_state(job)
    source, original = validated_source({'ssh_source_job': state.get('restore_source')}, job)
    if state.get('committed') and state.get('firewall_cleanup') and original.get('restored_by') == str(job):
        if connection_port() != state['new']:
            raise RuntimeError('Подтверждение возврата требует исходный порт')
        return
    commit(job)
    cleanup = 'preserved_existing_rule'
    if original['ufw_added']:
        published = c.run(['docker', 'ps', '--format', '{{.Ports}}']).stdout.decode() if shutil.which('docker') else ''
        shared = any(int(start) <= state['old'] <= int(end or start)
                     for start, end in re.findall(r':([0-9]+)(?:-([0-9]+))?->[^\s,]+/tcp', published))
        rules = c.run(['env', 'LC_ALL=C', 'ufw', 'show', 'added']).stdout.decode().splitlines()
        if not shared and 'ufw allow ' + str(state['old']) + '/tcp' in rules:
            c.run(['ufw', '--force', 'delete', 'allow', str(state['old']) + '/tcp'])
            cleanup = 'removed_rule_added_by_source_operation'
        else:
            cleanup = 'preserved_shared_or_changed_rule'
    state = read_state(job)
    state['firewall_cleanup'] = cleanup
    save(job, state)
    original['restored_by'] = str(job)
    c.write(source / 'ssh-port-state.json', original)
