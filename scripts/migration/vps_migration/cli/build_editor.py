from dataclasses import dataclass, replace
import json
import sys
import textwrap

from vps_migration.cli import console as ui
from vps_migration.core.catalog import CATALOG, PRESETS
from vps_migration.core.plans import preview_build

GROUPS = {
    'Amnezia': ('amnezia-awg', 'amnezia-xray', 'telegram'),
    'Резервные VPN': ('wireguard', 'openvpn', 'shadowsocks', 'hysteria2'),
    'Новые способы': ('selfsteal-tls', 'selfsteal-reality', 'selfsteal-xhttp', 'selfsteal-hysteria2', 'warp'),
    'Панели и выдача': ('panel-3xui', 'panel-3dp', 'delivery', 'sub-store'),
    'Зависимости и защита': ('security', 'docker', 'postgres'),
}
SUPPORT_LABELS = {'supported': 'поддерживается', 'compatibility': 'совместимость',
                  'experimental': 'экспериментальный', 'deprecated': 'устаревающий', 'removed': 'удалённый'}
COMPONENT_ORDER = tuple(name for names in GROUPS.values() for name in names)


@dataclass(frozen=True)
class Selection:
    preset: str = 'main'
    topology: str = 'single'
    requested: tuple[str, ...] = PRESETS['main']


def plan_for(selection):
    requested = selection.requested if selection.preset == 'custom' else None
    return preview_build(selection.preset, requested, selection.topology)


def select_preset(selection, preset):
    if preset not in ('main', 'full', 'custom'):
        raise ValueError('Неизвестная сборка')
    requested = selection.requested if preset == 'custom' else PRESETS[preset]
    candidate = replace(selection, preset=preset, requested=requested)
    plan_for(candidate)
    return candidate


def toggle_components(selection, text):
    parts = text.split(',') if isinstance(text, str) else []
    numbers = [part.strip() for part in parts]
    allowed = {str(index): name for index, name in enumerate(COMPONENT_ORDER, 1)}
    if not numbers or len(set(numbers)) != len(numbers) or any(number not in allowed for number in numbers):
        raise ValueError('Введите разные номера компонентов через запятую')
    current = set(selection.requested)
    effective = {row['id'] for row in plan_for(selection)['components']}
    for number in numbers:
        name = allowed[number]
        if name in current:
            current.remove(name)
        elif name in effective:
            raise ValueError('Автоматическую зависимость нельзя отключить: сначала уберите требующий её компонент')
        else:
            current.add(name)
    candidate = replace(selection, preset='custom', requested=tuple(sorted(current)))
    plan_for(candidate)
    return candidate


def group_change(selection, group, enabled):
    if group not in GROUPS or type(enabled) is not bool:
        raise ValueError('Неизвестная группа или действие')
    requested = set(selection.requested)
    if enabled:
        requested.update(GROUPS[group])
    else:
        requested.difference_update(GROUPS[group])
    candidate = replace(selection, preset='custom', requested=tuple(sorted(requested)))
    plan_for(candidate)
    return candidate


def component_info(selection, number):
    allowed = {str(index): name for index, name in enumerate(COMPONENT_ORDER, 1)}
    if number not in allowed:
        raise ValueError('Неизвестный номер компонента')
    name = allowed[number]
    effective = {row['id'] for row in plan_for(selection)['components']}
    return {'id': name, 'title': CATALOG[name].title, 'requires': list(CATALOG[name].requires),
            'required_by': sorted(item for item in effective if name in CATALOG[item].requires),
            'requirements': list(CATALOG[name].requirements), 'support': CATALOG[name].support,
            'explicit': name in selection.requested, 'enabled': name in effective}


def show_review(selection, section):
    plan = plan_for(selection)
    ui.section('Обзор / ' + section)
    if section == 'Состав':
        for row in plan['components']:
            kind = 'зависимость' if row['required_by_selection'] else 'явный выбор'
            ui.note('  ' + row['title'] + ': ' + kind, flush=True)
    elif section == 'Порты':
        ui.note('  Только модель all/relay; реальные порты сервера не опрашивались.', flush=True)
        for row in plan['bindings']:
            ui.note('  ' + row['node'] + ' / ' + row['component'] + ' / ' + row['address'] + ':' + str(row['port']) + '/' + row['protocol'], flush=True)
    else:
        for warning in plan['warnings']:
            ui.note('  ' + warning, flush=True)
        for row in plan['components']:
            for requirement in row['requirements']:
                ui.note('  ' + row['title'] + ': ' + requirement, flush=True)


def remember(selection, candidate, history):
    plan_for(candidate)
    if candidate != selection:
        history.append(selection)
        del history[:-50]
    return candidate


def show_components(selection, group=None, query='', status='all'):
    effective = {row['id'] for row in plan_for(selection)['components']}
    ui.section('Компоненты: [x] выбран, [+] обязательная зависимость, [ ] выключен')
    index = 0
    visible = 0
    for group_name, names in GROUPS.items():
        if group is None or group == group_name:
            ui.note('  ' + group_name, flush=True)
        for name in names:
            index += 1
            if group is not None and group != group_name:
                continue
            if query and query.casefold() not in (name + ' ' + CATALOG[name].title).casefold():
                continue
            if status == 'selected' and name not in effective:
                continue
            if status not in ('all', 'selected') and CATALOG[name].support != status:
                continue
            visible += 1
            if name in selection.requested:
                marker = 'x'
            elif name in effective:
                marker = '+'
            else:
                marker = ' '
            label = '[' + marker + '] ' + CATALOG[name].title + ' (' + name + ') — ' + SUPPORT_LABELS.get(CATALOG[name].support, 'статус неизвестен')
            lines = textwrap.wrap(label, ui.WIDTH - 10, break_long_words=False)
            print('    ' + str(index) + '. ' + lines[0], flush=True)
            for line in lines[1:]:
                print('        ' + line, flush=True)
    if not visible:
        ui.note('  Нет компонентов по выбранному фильтру. a — показать все.', flush=True)
    ui.note('  Группы: ' + '; '.join('g' + str(index) + ' ' + name for index, name in enumerate(GROUPS, 1)), flush=True)
    ui.note('  a все; s текст поиск; f статус; i номер сведения; +gN/-gN включить/убрать группу; u отменить шаг.', flush=True)
    ui.note('  Поддержка проектом не означает проверенность в вашей сети.', flush=True)
    ui.note('  0. Назад; изменения сохраняются. Несколько номеров: 1,4,8.', flush=True)


def run_editor(read=None):
    if read is None and not sys.stdin.isatty():
        raise ValueError('Редактор требует интерактивный терминал; используйте --preview-build для non-TTY')
    read = ui.prompt if read is None else read
    selection = Selection()
    page = 'main'
    history: list[Selection] = []
    group = None
    query = ''
    status = 'all'
    try:
        while True:
            if page == 'main':
                plan = plan_for(selection)
                topology = 'один VPS' if selection.topology == 'single' else 'relay + основной VPS'
                ui.menu('Локальный редактор: ' + selection.preset + ' / ' + topology + ' / компонентов: ' + str(len(plan['components'])),
                        [('1', 'Выбрать готовую сборку'), ('2', 'Изменить топологию'),
                         ('3', 'Изменить компоненты'), ('4', 'Завершить и вывести предварительный JSON'),
                         ('5', 'Обзор: состав, порты и ограничения'), ('6', 'Отменить последнее изменение'),
                         ('9', 'Справка по редактору'), ('r', 'Сбросить к main / один VPS'),
                         ('0', 'Отменить редактор')])
                ui.note('  Установка не запускается. Выборочный исполнитель ещё не подключён.', flush=True)
                choice = ui.select('Выберите действие', ['0', '1', '2', '3', '4', '5', '6', '9', 'r'], read=read)
                if choice == '0':
                    return None
                if choice == '4':
                    for warning in plan['warnings']:
                        ui.note('  Внимание: ' + warning, flush=True)
                    return plan
                if choice == '6':
                    if history:
                        selection = history.pop()
                    else:
                        ui.note('  История пуста.', flush=True)
                    continue
                if choice == 'r':
                    selection = remember(selection, Selection(), history)
                    continue
                if choice == '9':
                    ui.section('Справка / локальный редактор')
                    ui.note('  0 возвращает назад; изменения сохраняются. На главном экране 0 отменяет всё.', flush=True)
                    ui.note('  В компонентах: g1..g5 группа, a всё, s текст поиск, i N сведения.', flush=True)
                    ui.note('  +gN / -gN меняют явный выбор группы; необходимые зависимости могут остаться.', flush=True)
                    ui.note('  f all/selected/supported/compatibility/experimental/deprecated/removed фильтрует вид.', flush=True)
                    ui.note('  u или пункт 6 отменяет изменение. r сбрасывает выбор, сброс тоже можно отменить.', flush=True)
                    ui.note('  Сервер не меняется. Статусы поддержки не являются сетевыми тестами.', flush=True)
                    continue
                page = {'1': 'preset', '2': 'topology', '3': 'components', '5': 'review'}[choice]
            elif page == 'preset':
                ui.menu('Сборка', [('1', 'main — Amnezia, обе панели, выдача'),
                                 ('2', 'full — полный желаемый набор'),
                                 ('3', 'custom — сохранить состав и редактировать'), ('0', 'Назад без смены сборки')])
                choice = ui.select('Выберите сборку', ['0', '1', '2', '3'], read=read)
                if choice != '0':
                    try:
                        selection = remember(selection, select_preset(selection, {'1': 'main', '2': 'full', '3': 'custom'}[choice]), history)
                    except ValueError as error:
                        ui.error(str(error))
                        continue
                page = 'main'
            elif page == 'topology':
                ui.menu('Топология', [('1', 'Один VPS'), ('2', 'Relay + основной VPS'), ('0', 'Назад без изменения')])
                choice = ui.select('Выберите топологию', ['0', '1', '2'], read=read)
                if choice != '0':
                    candidate = replace(selection, topology='single' if choice == '1' else 'relay')
                    try:
                        plan_for(candidate)
                    except ValueError as error:
                        ui.error(str(error))
                        continue
                    selection = remember(selection, candidate, history)
                page = 'main'
            elif page == 'review':
                ui.menu('Обзор предварительного плана', [('1', 'Состав и зависимости'), ('2', 'Порты'), ('3', 'Ограничения и требования'), ('0', 'Назад')])
                choice = ui.select('Раздел обзора', ['0', '1', '2', '3'], read=read)
                if choice == '0':
                    page = 'main'
                else:
                    show_review(selection, {'1': 'Состав', '2': 'Порты', '3': 'Ограничения'}[choice])
            else:
                show_components(selection, group, query, status)
                text = read('Номера для переключения или 0 для возврата', None)
                if text == '0':
                    page = 'main'
                    continue
                try:
                    groups = {str(index): name for index, name in enumerate(GROUPS, 1)}
                    if text == 'a':
                        group, query, status = None, '', 'all'
                    elif text == 'u':
                        if history:
                            selection = history.pop()
                        else:
                            ui.note('  История пуста.', flush=True)
                    elif text.startswith('g') and text[1:] in groups:
                        group, query = groups[text[1:]], ''
                    elif text.startswith('s ') and 1 <= len(text[2:].strip()) <= 64:
                        query = text[2:].strip()
                    elif text.startswith('f ') and text[2:] in ('all', 'selected', *SUPPORT_LABELS):
                        status = text[2:]
                    elif text.startswith('i '):
                        information = component_info(selection, text[2:].strip())
                        ui.section(information['title'])
                        print(json.dumps(information, ensure_ascii=False, indent=2))
                    elif text[:2] in ('+g', '-g') and text[2:] in groups:
                        candidate = group_change(selection, groups[text[2:]], text[0] == '+')
                        selection = remember(selection, candidate, history)
                    else:
                        selection = remember(selection, toggle_components(selection, text), history)
                except ValueError as error:
                    ui.error(str(error))
    except (EOFError, KeyboardInterrupt):
        return None
