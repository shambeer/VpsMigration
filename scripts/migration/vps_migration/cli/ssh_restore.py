from pathlib import PurePosixPath
import re
import shlex
import sys
import uuid

from vps_migration.cli import console as ui
from vps_migration.cli.ssh_port import known_hosts_text
from vps_migration.core import common as c


def validate_record(record):
    if not isinstance(record, dict) or record.get('confirmed') is not True or record.get('operation') == 'restore':
        raise ValueError('Нужен подтверждённый ssh-port-result.json исходной смены порта')
    address = c.validate_ip(record.get('host', ''))
    for field in ['old_port', 'new_port']:
        if type(record.get(field)) is not int or not 1 <= record[field] <= 65535:
            raise ValueError('Некорректная запись портов')
    if record['old_port'] == record['new_port']:
        raise ValueError('Порты должны отличаться')
    value = record.get('job')
    if not isinstance(value, str):
        raise ValueError('Нужен каталог исходной операции')
    job = PurePosixPath(value)
    if job.parent != PurePosixPath('/root/vps-transfer') or not re.fullmatch('[a-z0-9-]+', job.name) or str(job) != value:
        raise ValueError('Недопустимый каталог исходной операции')
    return address


def run_restore(read=None):
    from vps_migration.cli import wizard
    from vps_migration.cli.home import read_json
    if read is None and not sys.stdin.isatty():
        raise ValueError('Возврат SSH требует терминал')
    read = ui.prompt if read is None else read
    ui.section('Вернуть SSH к настройкам до смены порта')
    ui.note('Нужны результат подтверждённой операции, сохранённый серверный журнал и текущий вход по ключу.')
    path = read('Путь к ssh-port-result.json исходной смены; 0 назад', None)
    if path == '0':
        return None
    record = read_json(path)
    address = validate_record(record)
    host = wizard.connection('Текущий сервер и порт ' + str(record['new_port']) + '; старый порт ' + str(record['old_port']))
    if host.address != address or host.port != record['new_port']:
        raise ValueError('Текущие адрес и порт должны совпадать с отменяемой операцией')
    ui.note('Будут восстановлены SSH, socket и Fail2ban; собственное правило нового порта удаляется только если оно не переиспользовано контейнером.')
    ui.note('Посторонние изменения содержимого SSH-файлов блокируют автоматический возврат. При неудачном старом входе действует таймер 300 секунд возврата текущих настроек.')
    if read('Для возврата введите RESTORE SSH ' + address, None) != 'RESTORE SSH ' + address:
        return None
    output = wizard.choose_output_directory('ssh-restore-' + uuid.uuid4().hex[:8])
    backup = host.ssh('cat ' + shlex.quote(record['job'] + '/ssh-port-state.json'), capture=True)
    c.write(output / 'source-ssh-port-backup.json', backup)
    c.write(output / 'source-ssh-port-backup.sha256', c.checksum(output / 'source-ssh-port-backup.json') + '\n')
    public_keys = host.ssh('cat /etc/ssh/ssh_host_*_key.pub', capture=True).decode()
    known = output / 'restored-port-known-hosts'
    c.write(known, known_hosts_text(address, record['old_port'], public_keys))
    restored = wizard.Connection(address, record['old_port'], host.key)
    restored.options = ['-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known), *host.options]
    job = wizard.prepare(host, {'mode': 'ssh-restore', 'ip': address, 'ssh_port': host.port,
                                'ssh_source_job': record['job']}, output)
    result = {'operation': 'restore', 'host': address, 'old_port': host.port, 'new_port': record['old_port'],
              'source_job': record['job'], 'job': job, 'confirmed': False}
    c.write(output / 'ssh-port-result.json', result)
    try:
        wizard.action_command(host, job, 'ssh-restore-prepare')
        if restored.ssh('id -u', capture=True).strip() != b'0':
            raise RuntimeError('Не подтверждён свежий вход на исходном порту')
        wizard.action_command(restored, job, 'ssh-restore-commit')
    except Exception:
        ui.error('Возврат не подтверждён. До commit действует таймер возврата текущих настроек; проверьте журнал, прежде чем повторять.')
        raise
    result['confirmed'] = True
    c.write(output / 'ssh-port-result.json', result)
    c.write(output / 'ssh-connect.txt', 'ssh -p ' + str(record['old_port']) + ' root@' + address + '\n')
    ui.note('Исходный SSH-порт восстановлен и вход по ключу проверен. Результаты сохранены в выбранной папке.')
    return result
