import json
from pathlib import Path
import sys

from vps_migration.cli import console as ui
from vps_migration.core.legacy_plan import convert_legacy_request
from vps_migration.core.plans import preview_build
from vps_migration.core.selfsteal_options import validate as validate_options


def read_json(path):
    try:
        path = Path(path).expanduser()
        if path.stat().st_size > 4 * 1024 ** 2:
            raise ValueError('input too large')
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise ValueError('Не удалось прочитать JSON; путь и содержимое скрыты') from None


def read_legacy_plan(path):
    return convert_legacy_request(read_json(path))['plan']


def run_home(check, read=None):
    if read is None and not sys.stdin.isatty():
        raise ValueError('Главное меню требует терминал; используйте --check или --preview-build для non-TTY')
    read = ui.prompt if read is None else read
    options = None
    low_memory = False
    try:
        while True:
            ui.menu('VPS Migration / Главное меню', [
                ('1', 'Сервер / новая установка'), ('2', 'Сервер / миграция из полной копии'),
                ('3', 'Сервер / создать полную копию'), ('4', 'Сервер / обслуживание: ОС и очистка'),
                ('5', 'Сервер / всё включено'), ('6', 'Сборки / интерактивный редактор'),
                ('7', 'Сборки / быстрый предварительный план'), ('8', 'Совместимость / посмотреть прежний request.json'),
                ('9', 'Операции / продолжить session.json'), ('10', 'Диагностика / локальная проверка файлов'),
                ('11', 'Справка / возможности и ограничения'), ('12', 'Параметры / Self-Steal JSON и режим памяти'),
                ('13', 'Тестирование / QA, модули, анализаторы и результаты'),
                ('14', 'Удаление / локальный план без применения'),
                ('15', 'Безопасность / смена SSH-порта'),
                ('16', 'Восстановление / найти SSH-порт'),
                ('17', 'Восстановление / отменить смену SSH-порта'),
                ('0', 'Выйти без изменений')])
            ui.note('  Локальные инструменты не подключаются к VPS. Серверные операции требуют дальнейших подтверждений.', flush=True)
            ui.note('  Параметры установки: JSON ' + ('выбран' if options is not None else 'по умолчанию') + '; low-memory ' + ('включён' if low_memory else 'выключен'), flush=True)
            choice = ui.select('Выберите раздел', [str(number) for number in range(18)], read=read)
            if choice == '0':
                return None
            if choice in ('1', '2', '3', '4', '5'):
                if choice in ('3', '4') and (options is not None or low_memory):
                    ui.error('Параметры установки неприменимы к копии/обслуживанию; сбросьте их в разделе 12')
                    continue
                return {'operation': choice, 'resume': None, 'options': options, 'low_memory': low_memory}
            try:
                if choice == '6':
                    from vps_migration.cli.build_editor import run_editor
                    plan = run_editor(read=read)
                    if plan is not None:
                        print(json.dumps(plan, ensure_ascii=False, indent=2))
                elif choice == '7':
                    preset = ui.select('Сборка: 1 main, 2 full; 0 назад', ['0', '1', '2'], read=read)
                    if preset == '0':
                        continue
                    topology = ui.select('Схема: 1 один VPS, 2 relay; 0 назад', ['0', '1', '2'], read=read)
                    if topology != '0':
                        plan = preview_build('main' if preset == '1' else 'full', topology='single' if topology == '1' else 'relay')
                        print(json.dumps(plan, ensure_ascii=False, indent=2))
                elif choice == '8':
                    path = read('Путь к приватному request.json; 0 назад', None)
                    if path != '0':
                        print(json.dumps(read_legacy_plan(path), ensure_ascii=False, indent=2))
                elif choice == '9':
                    path = read('Путь к session.json; 0 назад', None)
                    if path != '0':
                        candidate = Path(path).expanduser()
                        if not candidate.is_file():
                            raise ValueError('Журнал не найден; путь скрыт')
                        if options is not None or low_memory:
                            raise ValueError('Для resume сбросьте параметры в разделе 12; используются настройки журнала')
                        return {'operation': None, 'resume': candidate, 'options': None, 'low_memory': False}
                elif choice == '17':
                    from vps_migration.cli.ssh_restore import run_restore
                    run_restore(read=read)
                elif choice == '16':
                    from vps_migration.cli.ssh_recovery import run_recovery
                    run_recovery(read=read)
                elif choice == '15':
                    from vps_migration.cli.ssh_port import run_port_change
                    run_port_change(read=read)
                elif choice == '14':
                    from vps_migration.cli.removal import run_removal
                    run_removal(read=read)
                elif choice == '13':
                    from vps_migration.cli.testing import run_testing
                    run_testing(read=read)
                elif choice == '10':
                    check()
                elif choice == '11':
                    ui.section('Возможности и границы')
                    ui.note('  Установка, миграция и копия используют прежний проверяемый мастер.', flush=True)
                    ui.note('  Обслуживание: план обновления ОС и выборочная очистка с подтверждениями.', flush=True)
                    ui.note('  Защита SSH/Fail2ban, TLS, выдача personal/shared и проверки входят в серверные этапы.', flush=True)
                    ui.note('  Редактор сборок пока создаёт только preview; выборочный deploy не реализован.', flush=True)
                    ui.note('  Все расширенные Self-Steal, XHTTP и клиентские параметры задаются JSON в разделе 12.', flush=True)
                    ui.note('  WARP требует отдельного согласия. Поддержка метода не гарантирует доступность в сети.', flush=True)
                else:
                    ui.menu('Параметры будущей серверной операции', [('1', 'Выбрать JSON Self-Steal'),
                            ('2', 'Переключить экспериментальный low-memory'), ('3', 'Сбросить параметры'), ('0', 'Назад')])
                    setting = ui.select('Выберите параметр', ['0', '1', '2', '3'], read=read)
                    if setting == '1':
                        path = read('Путь к JSON Self-Steal; 0 назад', None)
                        if path != '0':
                            candidate = Path(path).expanduser()
                            try:
                                validate_options(read_json(candidate))
                            except (ValueError, TypeError, AttributeError):
                                raise ValueError('Некорректные Self-Steal options; содержимое скрыто') from None
                            options = candidate
                    elif setting == '2':
                        low_memory = not low_memory
                        ui.note('  Low-memory не отменяет проверку RAM/swap и не гарантирует нагрузку.', flush=True)
                    elif setting == '3':
                        options = None
                        low_memory = False
            except (ValueError, OSError):
                ui.error('Действие не выполнено. Проверьте ввод и совместимость файла; значения скрыты.')
    except (EOFError, KeyboardInterrupt):
        return None
