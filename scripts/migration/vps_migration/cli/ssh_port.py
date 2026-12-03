import re
import sys
import uuid

from vps_migration.cli import console as ui
from vps_migration.core import common as c
from vps_migration.server.ssh_port import validate_port


def known_hosts_text(address, port, public_keys):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Некорректный SSH-порт')
    lines = []
    endpoint = c.validate_ip(address) if port == 22 else '[' + c.validate_ip(address) + ']:' + str(port)
    for line in public_keys.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
            if not re.fullmatch('[A-Za-z0-9+/=]+', fields[1]):
                raise ValueError('Некорректный публичный ключ SSH сервера')
            lines.append(endpoint + ' ' + fields[0] + ' ' + fields[1])
    if not lines:
        raise ValueError('Не получен публичный SSH-ключ через исходное доверенное соединение')
    return '\n'.join(lines) + '\n'


def run_port_change(read=None):
    from vps_migration.cli import wizard
    if read is None and not sys.stdin.isatty():
        raise ValueError('Смена SSH-порта требует интерактивный терминал')
    read = ui.prompt if read is None else read
    ui.section('Смена SSH-порта / отдельный сервер')
    ui.note('Нужны root по ключу, активные UFW и Fail2ban. Откройте новый порт также в firewall провайдера.')
    host = wizard.connection('Сервер: укажите ТЕКУЩИЙ SSH-порт, основной VPS или relay')
    while True:
        value = read('Новый SSH-порт 1024–65535; 0 отмена', '22222')
        if value == '0':
            return None
        try:
            if not str(value).isdigit():
                raise ValueError('Нужно число')
            port = validate_port(int(value))
            if port == host.port:
                raise ValueError('Этот порт уже используется для подключения')
            break
        except ValueError:
            ui.error('Укажите другой целый порт от 1024 до 65535')
    ui.note('Сначала будут доступны оба порта; после нового входа старый слушатель закроется. Откат — через 300 секунд.')
    if read('Для смены порта введите SSH ' + host.address, None) != 'SSH ' + host.address:
        return None
    output = wizard.choose_output_directory('ssh-port-' + uuid.uuid4().hex[:8])
    public_keys = host.ssh('cat /etc/ssh/ssh_host_*_key.pub', capture=True).decode()
    known_hosts = output / 'ssh-port-known-hosts'
    c.write(known_hosts, known_hosts_text(host.address, port, public_keys))
    new = wizard.Connection(host.address, port, host.key)
    new.options = ['-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known_hosts), *host.options]
    job = wizard.prepare(host, {'mode': 'ssh-port', 'ip': host.address, 'ssh_port': host.port, 'ssh_new_port': port}, output)
    record = {'host': host.address, 'old_port': host.port, 'new_port': port, 'job': job, 'confirmed': False}
    c.write(output / 'ssh-port-result.json', record)
    try:
        wizard.action_command(host, job, 'ssh-port-prepare')
        if new.ssh('id -u', capture=True).strip() != b'0':
            raise RuntimeError('Не подтверждён новый вход root по ключу')
        wizard.action_command(new, job, 'ssh-port-switch')
        if new.ssh('id -u', capture=True).strip() != b'0':
            raise RuntimeError('Нет нового входа после закрытия старого слушателя; ожидается откат')
        wizard.action_command(new, job, 'ssh-port-commit')
    except Exception:
        ui.error('Смена не подтверждена. Проверьте ssh-port-result.json; до фиксации действует откат 300 секунд. Не запускайте новую смену вслепую.')
        raise
    record['confirmed'] = True
    c.write(output / 'ssh-port-result.json', record)
    c.write(output / 'ssh-connect.txt', 'ssh -p ' + str(port) + ' root@' + host.address + '\n')
    ui.note('Новый SSH-вход проверен; старый слушатель закрыт. Порт записан в ssh-port-result.json и ssh-connect.txt.')
    return record
