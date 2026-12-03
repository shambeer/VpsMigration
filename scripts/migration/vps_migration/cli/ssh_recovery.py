from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import sys
import time
import uuid

from vps_migration.cli import console as ui
from vps_migration.core import common as c

COMMON_PORTS = [22, 22222, 2222, 22022, 2022, 222, 9922]
CONSOLE_HELP = ('В консоли провайдера (VNC/noVNC/serial), независимо от SSH:\n'
                "  ss -ltnp | grep -E 'sshd|systemd'\n"
                "  /usr/sbin/sshd -T | grep '^port '\n"
                '  systemctl show ssh.socket -p Listen\n'
                'Если консоли нет — запросите rescue-режим у провайдера. Переустановка для поиска порта не требуется.')


def parse_range(value):
    fields = str(value).strip().split('-')
    if len(fields) not in (1, 2) or not all(field.isascii() and field.isdigit() for field in fields):
        raise ValueError('Укажите порт или диапазон, например 20000-25000')
    start, end = int(fields[0]), int(fields[-1])
    if not 1 <= start <= end <= 65535:
        raise ValueError('Допустим диапазон 1–65535')
    return list(range(start, end + 1))


def saved_ports(record):
    if not isinstance(record, dict) or type(record.get('confirmed')) is not bool:
        raise ValueError('Нужен ssh-port-result.json')
    address = c.validate_ip(record.get('host', ''))
    fields = ['new_port'] if record['confirmed'] else ['old_port', 'new_port']
    ports = []
    for field in fields:
        port = record.get(field)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('Некорректный сохранённый порт')
        if port not in ports:
            ports.append(port)
    return {'address': address, 'ports': ports, 'previously_confirmed': record['confirmed']}


def probe(address, port, timeout):
    deadline = time.monotonic() + timeout
    try:
        connection = socket.create_connection((address, port), timeout=timeout)
    except (OSError, TimeoutError):
        return {'port': port, 'status': 'unreachable'}
    with connection:
        received = b''
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {'port': port, 'status': 'open-no-ssh-banner'}
            connection.settimeout(remaining)
            connection.sendall(b'SSH-2.0-VpsMigrationProbe\r\n')
            while len(received) < 4096:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                connection.settimeout(remaining)
                chunk = connection.recv(min(512, 4096 - len(received)))
                if not chunk:
                    break
                received += chunk
                for line in received.split(b'\n')[:-1]:
                    if len(line.rstrip(b'\r')) <= 255 and line.startswith((b'SSH-2.0-', b'SSH-1.99-')):
                        return {'port': port, 'status': 'ssh-candidate'}
                if b'\n' in received and received.startswith((b'HTTP/', b'HTTP ')):
                    break
        except OSError:
            return {'port': port, 'status': 'open-no-ssh-banner'}
    return {'port': port, 'status': 'open-no-ssh-banner'}


def scan_ports(address, ports, timeout=3.0, workers=8, progress=None):
    address = c.validate_ip(address)
    if not isinstance(ports, (list, tuple, range)) or not 1 <= len(ports) <= 65535:
        raise ValueError('Нужен непустой ограниченный список портов')
    if any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise ValueError('Некорректные или повторные порты')
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError('Допустимо 1–16 одновременных проверок')
    if type(timeout) not in (int, float) or not 0.1 <= timeout <= 5:
        raise ValueError('Допустим timeout 0.1–5 секунд')
    result = {'address': address, 'checked': 0, 'total': len(ports), 'complete': False,
              'ssh_candidates': [], 'open_without_ssh_banner': [], 'authenticated': False}
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        for start in range(0, len(ports), workers):
            futures = [executor.submit(probe, address, port, timeout) for port in ports[start:start + workers]]
            for future in as_completed(futures):
                row = future.result()
                result['checked'] += 1
                if row['status'] == 'ssh-candidate':
                    result['ssh_candidates'].append(row['port'])
                elif row['status'] == 'open-no-ssh-banner':
                    result['open_without_ssh_banner'].append(row['port'])
                if progress:
                    progress(result['checked'], result['total'])
        result['complete'] = True
    except KeyboardInterrupt:
        pass
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    result['ssh_candidates'].sort()
    result['open_without_ssh_banner'].sort()
    return result


def run_recovery(read=None):
    from vps_migration.cli import wizard
    from vps_migration.cli.home import read_json
    if read is None and not sys.stdin.isatty():
        raise ValueError('Помощник восстановления требует терминал')
    read = ui.prompt if read is None else read
    ui.menu('Восстановление SSH-порта / без изменения сервера', [
        ('1', 'Прочитать сохранённый ssh-port-result.json'), ('2', 'Проверить частые порты'),
        ('3', 'Проверить свой диапазон'), ('4', 'Проверить все TCP-порты'),
        ('5', 'Инструкция для консоли провайдера'), ('0', 'Назад')])
    choice = ui.select('Выберите способ', ['0', '1', '2', '3', '4', '5'], read=read)
    if choice == '0':
        return None
    if choice == '5':
        ui.note(CONSOLE_HELP)
        return None
    if choice == '1':
        path = read('Путь к ssh-port-result.json; 0 назад', None)
        if path == '0':
            return None
        result = saved_ports(read_json(path))
        ui.note('Сохранённые порты: ' + ', '.join(str(port) for port in result['ports']))
        ui.note('Это запись прошлой операции, а не проверка доступности сервера сейчас. Для проверки выберите сетевой поиск.')
        return result
    value = read('Публичный IPv4 ВАШЕГО сервера; 0 назад', None)
    if value == '0':
        return None
    address = c.validate_ip(value)
    if choice == '2':
        ports = COMMON_PORTS
    elif choice == '3':
        value = read('Диапазон, например 20000-25000; 0 назад', None)
        if value == '0':
            return None
        ports = parse_range(value)
    else:
        ports = COMMON_PORTS + [port for port in range(1, 65536) if port not in COMMON_PORTS]
    ui.note('Проверка только вашего IP. Пароли и ключи не запрашиваются и не перебираются; конфигурация не меняется.')
    ui.note('Проверок: ' + str(len(ports)) + '. Не более 8 соединений одновременно. Таймаут 3 секунды на порт. Полный поиск может занять несколько часов; Ctrl+C сохранит частичный результат.')
    ui.note('Firewall, блокировка IP и задержка баннера могут скрыть SSH. Баннер — кандидат, а не доказательство личности сервера.')
    if read('Для разрешения сетевой проверки введите SCAN ' + address, None) != 'SCAN ' + address:
        return None
    output = wizard.choose_output_directory('ssh-recovery-' + uuid.uuid4().hex[:8])
    def progress(checked, total):
        if checked % 128 == 0 or checked == total:
            ui.note('Проверено ' + str(checked) + '/' + str(total))
    result = scan_ports(address, ports, progress=progress)
    c.write(output / 'ssh-recovery-result.json', result)
    ui.note('SSH-кандидаты: ' + (', '.join(str(port) for port in result['ssh_candidates']) or 'не найдены'))
    ui.note('Открытых портов без SSH-баннера: ' + str(len(result['open_without_ssh_banner'])))
    ui.note('Результат сохранён в ssh-recovery-result.json; complete=' + str(result['complete']))
    ui.note('Перед входом сверяйте host key. Пустой результат не доказывает отсутствие SSH. Если доступа нет:')
    ui.note(CONSOLE_HELP)
    return result
