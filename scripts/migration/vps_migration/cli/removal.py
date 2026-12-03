import json
from pathlib import Path
import sys

from vps_migration.cli import console as ui
from vps_migration.cli.build_editor import GROUPS
from vps_migration.cli.home import read_json
from vps_migration.core.catalog import CATALOG
from vps_migration.core.removal import PROTECTED, plan_removal, validate_inventory


def preview_file(path, selected=None, scope='selected', action='remove', nodes=('primary', 'relay')):
    return plan_removal(read_json(Path(path)), selected, scope, action, nodes)['plan']


def run_removal(read=None):
    if read is None and not sys.stdin.isatty():
        raise ValueError('План удаления требует терминал; используйте --preview-removal')
    read = ui.prompt if read is None else read
    try:
        ui.section('Удаление / локальный план — без применения')
        ui.note('Нужна приватная инвентаризация формата 1 с ресурсами и записями владения. Сервер не опрашивается.')
        path = read('Путь к JSON инвентаризации; 0 назад', None)
        if path == '0':
            return None
        inventory = read_json(path)
        components, _, _ = validate_inventory(inventory)
        scope_choice = ui.select('1 выбранные компоненты; 2 весь управляемый набор; 0 назад', ['0', '1', '2'], read=read)
        if scope_choice == '0':
            return None
        node_choice = ui.select('1 основной; 2 relay; 3 оба; 0 назад', ['0', '1', '2', '3'], read=read)
        if node_choice == '0':
            return None
        nodes = {'1': ('primary',), '2': ('relay',), '3': ('primary', 'relay')}[node_choice]
        eligible = sorted(key for key, row in components.items() if row['owned'] and row['id'] not in PROTECTED and row['node'] in nodes)
        ui.menu('Управляемые компоненты по заявленной инвентаризации', [(str(index), key + ' / ' + CATALOG[components[key]['id']].title) for index, key in enumerate(eligible, 1)])
        selected = None
        if scope_choice == '1':
            selection = ui.select('1 номера компонентов; 2 группа; 0 назад', ['0', '1', '2'], read=read)
            if selection == '0':
                return None
            if selection == '2':
                groups = list(GROUPS)
                ui.menu('Группа', [(str(index), name) for index, name in enumerate(groups, 1)] + [('0', 'Назад')])
                choice = ui.select('Номер группы', ['0', *[str(index) for index in range(1, len(groups) + 1)]], read=read)
                if choice == '0':
                    return None
                ids = GROUPS[groups[int(choice) - 1]]
                selected = [key for key in eligible if components[key]['id'] in ids]
            else:
                text = read('Номера через запятую; 0 назад', None)
                if text == '0':
                    return None
                values = [value.strip() for value in text.split(',')]
                allowed = {str(index): key for index, key in enumerate(eligible, 1)}
                if not values or len(set(values)) != len(values) or any(value not in allowed for value in values):
                    raise ValueError('Некорректный выбор компонентов')
                selected = [allowed[value] for value in values]
        choice = ui.select('1 остановить; 2 удалить сервисы, данные оставить; 3 удалить также данные; 0 назад', ['0', '1', '2', '3'], read=read)
        if choice == '0':
            return None
        result = plan_removal(inventory, selected, 'selected' if scope_choice == '1' else 'all',
                              {'1': 'stop', '2': 'remove', '3': 'purge'}[choice], nodes)
        ui.note('Это предварительный план. Владение не проверено независимо; резервирование и исполнитель ещё не подключены.')
        ui.note('Секретные пути/ID ресурсов остаются в приватной инвентаризации. Никакого удаления сейчас не происходит.')
        print(json.dumps(result['plan'], ensure_ascii=False, indent=2))
        return result['plan']
    except (EOFError, KeyboardInterrupt):
        return None
