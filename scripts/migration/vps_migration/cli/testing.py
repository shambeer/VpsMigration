import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

from vps_migration.cli import console as ui
from vps_migration.core import common as c

ROOT = Path(__file__).resolve().parents[4]
SUITES = {
    'local': ('Полный локальный QA', 'run.py', ['--group', 'local']),
    'quick': ('Быстрые регрессии QA', 'run.py', ['--group', 'quick']),
    'docs': ('Документация и публичный аудит', 'run.py', ['--group', 'docs']),
    'smoke': ('Smoke переносимого пакета', 'run.py', ['--group', 'smoke']),
    'lint': ('Ruff и Mypy', 'static.py', ['--group', 'lint']),
    'security': ('Bandit', 'static.py', ['--group', 'security']),
    'offline': ('Все offline-анализаторы', 'static.py', ['--group', 'offline']),
    'dependencies': ('Аудит установленного Python-окружения', 'static.py', ['--group', 'dependencies', '--allow-network', '--audit-environment']),
}


def test_modules(root=ROOT):
    modules = []
    for directory in ['scripts/migration/tests', 'scripts/qa']:
        for path in sorted((root / directory).glob('test_*.py')):
            if re.fullmatch(r'test_[a-z0-9_]+\.py', path.name) and not path.is_symlink():
                modules.append(path.relative_to(root).as_posix())
    return modules


def command_for(kind, module=None, allow_network=False, root=ROOT):
    if kind == 'module':
        if module not in test_modules(root):
            raise ValueError('Неизвестный тестовый модуль')
        path = Path(module)
        return [sys.executable, '-X', 'utf8', '-m', 'unittest', 'discover', '-s', path.parent.as_posix(), '-p', path.name]
    if kind not in SUITES or module is not None:
        raise ValueError('Неизвестная проверка')
    if kind == 'dependencies' and not allow_network:
        raise ValueError('Сетевой аудит требует отдельного согласия')
    _, script, options = SUITES[kind]
    return [sys.executable, '-X', 'utf8', 'scripts/qa/' + script, *options]


def result_root():
    sys.path.insert(0, str(ROOT / 'scripts'))
    from storage import private_root
    return private_root(ROOT) / 'test-interface'


def read_last(base):
    path = base / 'last-result.json'
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 8192:
        return None
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        if (not isinstance(value, dict) or set(value) != {'kind', 'module', 'status', 'exit_code', 'seconds', 'run_id'}
                or value['kind'] not in (*SUITES, 'module')
                or value['status'] not in ('passed', 'failed', 'blocked', 'error', 'timeout', 'cancelled')
                or (value['kind'] == 'module' and (not isinstance(value['module'], str) or not re.fullmatch(r'scripts/(migration/tests|qa)/test_[a-z0-9_]+\.py', value['module'])))
                or (value['kind'] != 'module' and value['module'] is not None)
                or not isinstance(value['run_id'], str) or not re.fullmatch('[a-f0-9]{32}', value['run_id'])
                or (value['exit_code'] is not None and type(value['exit_code']) is not int)
                or type(value['seconds']) not in (int, float) or not 0 <= value['seconds'] <= 86400):
            return None
        return value
    except (OSError, ValueError, TypeError):
        return None


def run_suite(kind, module=None, allow_network=False, root=ROOT, output=None):
    command = command_for(kind, module, allow_network, root)
    if not (root / 'scripts/qa/run.py').is_file():
        raise ValueError('Тестовые инструменты отсутствуют в этой сборке')
    base = result_root() if output is None else Path(output).resolve()
    if base.resolve().is_relative_to(root.resolve()):
        raise ValueError('Результаты тестов должны храниться вне программы')
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex
    directory = base / run_id
    directory.mkdir(mode=0o700)
    log = directory / 'console.log'
    c.write(log, b'')
    started = time.monotonic()
    status, exit_code = 'error', None
    try:
        with log.open('ab') as stream:
            process = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                     stdout=stream, stderr=subprocess.STDOUT, timeout=3600)
        exit_code = process.returncode
        status = 'passed' if exit_code == 0 else 'failed'
        with log.open('rb') as stream:
            stream.seek(max(0, log.stat().st_size - 65536))
            tail = stream.read().decode('utf-8', errors='replace')
        if kind != 'module':
            try:
                summary = json.loads(tail.strip().splitlines()[-1])
                if not isinstance(summary, dict) or type(summary.get('success')) is not bool:
                    status = 'error'
                elif not summary['success']:
                    problems = summary.get('problems')
                    blocked_only = isinstance(problems, list) and bool(problems) and all(
                        isinstance(row, dict) and row.get('status') == 'blocked' for row in problems)
                    status = 'blocked' if blocked_only else 'failed'
            except (ValueError, IndexError):
                status = 'error'
        elif re.search(r'Ran 0 tests', tail):
            status = 'error'
    except subprocess.TimeoutExpired:
        status = 'timeout'
    except KeyboardInterrupt:
        status = 'cancelled'
    except OSError:
        status = 'error'
    result = {'kind': kind, 'module': module, 'status': status, 'exit_code': exit_code,
              'seconds': round(time.monotonic() - started, 2), 'run_id': run_id}
    c.write(directory / 'result.json', result)
    c.write(base / 'last-result.json', result)
    return result


def show_result(result, base):
    if result is None:
        ui.note('Сохранённого корректного результата пока нет.')
        return
    name = result['module'] if result['kind'] == 'module' else SUITES[result['kind']][0]
    ui.note('Проверка: ' + name)
    ui.note('Результат: ' + result['status'] + '; время: ' + str(result['seconds']) + ' с; exit code: ' + str(result['exit_code']))
    ui.note('Приватный журнал: ' + str(base / result['run_id'] / 'console.log'))
    ui.note('Не публикуйте журнал без проверки: тестовые выводы могут содержать чувствительные данные.')


def run_testing(read=None):
    if read is None and not sys.stdin.isatty():
        raise ValueError('Меню тестирования требует терминал')
    read = ui.prompt if read is None else read
    choices = {'1': 'local', '2': 'quick', '3': 'docs', '4': 'smoke',
               '6': 'lint', '7': 'security', '8': 'offline', '9': 'dependencies'}
    try:
        while True:
            ui.menu('Тестирование / локальные проверки', [
                ('1', 'Полный локальный QA'), ('2', 'Быстрые регрессии QA'),
                ('3', 'Документация и публичный аудит'), ('4', 'Smoke переносимого пакета'),
                ('5', 'Отдельный тестовый модуль'), ('6', 'Ruff и Mypy'), ('7', 'Bandit'),
                ('8', 'Все offline-анализаторы'), ('9', 'Аудит зависимостей: требуется сеть'),
                ('10', 'Последний результат'), ('11', 'Что относится к серверным испытаниям'), ('0', 'Назад')])
            ui.note('Тесты не устанавливают анализаторы, не публикуют релиз и не меняют VPS. Логи хранятся приватно.')
            choice = ui.select('Выберите проверку', [str(number) for number in range(12)], read=read)
            if choice == '0':
                return
            if choice == '11':
                ui.note('Проверки работающих VPN, API панелей, WARP и выдачи входят в существующие этапы установки/миграции.')
                ui.note('Отдельный универсальный запуск этих проб на существующем VPS пока не подключён к меню.')
                ui.note('Relay E2E, реальные аварии/rollback, телефон, нагрузка и скорость требуют отдельного согласованного испытания.')
                continue
            try:
                base = result_root()
                if choice == '10':
                    show_result(read_last(base), base)
                    continue
                module = None
                network = False
                if choice == '5':
                    modules = test_modules()
                    ui.menu('Тестовые модули', [(str(index), path) for index, path in enumerate(modules, 1)] + [('0', 'Назад')])
                    selected = ui.select('Номер модуля', ['0', *[str(index) for index in range(1, len(modules) + 1)]], read=read)
                    if selected == '0':
                        continue
                    kind, module = 'module', modules[int(selected) - 1]
                else:
                    kind = choices[choice]
                if kind == 'dependencies':
                    ui.note('Будет сетевой запрос к базе уязвимостей с версиями пакетов выбранного Python. Файлы VPS не отправляются.')
                    if read('Для согласия введите AUDIT; 0 отмена', None) != 'AUDIT':
                        continue
                    network = True
                ui.note('Запускаю проверку. Вывод идёт в приватный журнал; по завершении появится итог.')
                result = run_suite(kind, module, network, output=base)
                show_result(result, base)
            except (ValueError, OSError):
                ui.error('Проверка не запущена или результат недоступен; подробные значения скрыты.')
    except (EOFError, KeyboardInterrupt):
        return
