from vps_migration.core.catalog import CATALOG, CATALOG_VERSION, PRESETS, WILDCARD_IPV4, Component


def preview_build(preset, selected=None, topology='single', occupied=(), catalog=None):
    if preset not in ('main', 'full', 'custom'):
        raise ValueError('Неизвестная сборка')
    if topology not in ('single', 'relay'):
        raise ValueError('Неизвестная топология')
    if preset != 'custom' and selected is not None:
        raise ValueError('Список компонентов разрешён только для custom')
    if preset == 'custom' and (not isinstance(selected, (list, tuple)) or not selected):
        raise ValueError('Для custom нужен непустой список компонентов')
    if not isinstance(occupied, (list, tuple)):
        raise ValueError('Ожидается список занятых привязок')
    components = CATALOG if catalog is None else catalog
    requested = list(PRESETS[preset]) if preset != 'custom' else list(selected)
    if any(not isinstance(name, str) or name not in components for name in requested):
        raise ValueError('Неизвестный компонент; значения ввода скрыты')
    if len(set(requested)) != len(requested):
        raise ValueError('Компоненты не должны повторяться')
    resolved = []
    visiting = set()
    visited = set()
    def visit(name):
        if name in visiting:
            raise ValueError('Циклическая зависимость компонентов')
        if name in visited:
            return
        if name not in components or not isinstance(components[name], Component):
            raise ValueError('Каталог содержит неизвестную зависимость')
        if components[name].support not in ('supported', 'compatibility', 'experimental', 'deprecated', 'removed'):
            raise ValueError('Неизвестный статус поддержки компонента')
        if components[name].support == 'removed':
            raise ValueError('Удалённый компонент недоступен для новой сборки')
        visiting.add(name)
        for dependency in sorted(components[name].requires):
            visit(dependency)
        visiting.remove(name)
        visited.add(name)
        resolved.append(name)
    for name in sorted(requested):
        visit(name)
    bindings = []
    for name in resolved:
        for protocol, port, address in components[name].ports:
            bindings.append({'node': 'primary', 'component': name, 'protocol': protocol, 'port': port, 'address': address})
            if topology == 'relay' and address == WILDCARD_IPV4:
                bindings.append({'node': 'relay', 'component': name, 'protocol': protocol, 'port': port, 'address': address})
    for node in ('primary', 'relay') if topology == 'relay' else ('primary',):
        bindings.append({'node': node, 'component': 'ssh', 'protocol': 'tcp', 'port': 22, 'address': WILDCARD_IPV4})
    for binding in [*bindings, *occupied]:
        if (not isinstance(binding, dict) or set(binding) != {'node', 'component', 'protocol', 'port', 'address'}
                or binding['node'] not in ('primary', 'relay') or binding['protocol'] not in ('tcp', 'udp')
                or type(binding['port']) is not int or not 1 <= binding['port'] <= 65535
                or binding['address'] not in (WILDCARD_IPV4, '127.0.0.1')):
            raise ValueError('Недопустимое описание привязки порта')
    candidates = [*bindings, *occupied]
    for index, first in enumerate(candidates):
        for second in candidates[index + 1:]:
            if (first['node'] == second['node'] and first['protocol'] == second['protocol']
                    and first['port'] == second['port']
                    and (first['address'] == second['address'] or WILDCARD_IPV4 in (first['address'], second['address']))):
                raise ValueError('Конфликт портов в предварительном плане; значения ввода скрыты')
    warnings = [
        'Только предварительный план; выборочная установка ещё не реализована',
        'Адреса привязок отражают all; filtered и порты существующей копии требуют отдельного плана',
        'Занятость портов, DNS, ресурсы и состояние VPS не опрашивались',
        'Клиентская проверенность и доступность в конкретной сети неизвестны',
    ]
    if 'hysteria2' in resolved and 'selfsteal-hysteria2' in resolved:
        warnings.append('Оба Hysteria2 показаны как желаемые варианты; текущий установщик пропускает отдельный при Self-Steal')
    if topology == 'relay':
        warnings.append('Топология relay показана концептуально; конкретный профиль forwarding не рассчитывался')
    return {
        'schema_version': 1, 'catalog_version': CATALOG_VERSION, 'preview_only': True,
        'deployable': False, 'preset': preset, 'topology': topology,
        'requested': sorted(requested),
        'components': [{'id': name, 'title': components[name].title, 'support': components[name].support,
                        'evidence': 'not-assessed', 'required_by_selection': name not in requested,
                        'requirements': list(components[name].requirements)} for name in resolved],
        'bindings': sorted(bindings, key=lambda row: (row['node'], row['protocol'], row['port'], row['address'])),
        'external_registration': ['warp'] if 'warp' in resolved else [], 'warnings': warnings,
    }
