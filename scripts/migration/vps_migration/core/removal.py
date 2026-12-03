import copy
import hashlib
import json
from pathlib import PurePosixPath
import re

from vps_migration.core.catalog import CATALOG

PROTECTED = {'security', 'docker'}
KINDS = {'container', 'unit', 'volume', 'bind', 'network', 'image', 'firewall', 'certificate', 'registration'}
CRITICAL_UNITS = {'ssh', 'sshd', 'docker', 'containerd', 'systemd-networkd', 'NetworkManager',
                  'systemd-resolved', 'networking', 'nftables', 'ufw', 'fail2ban'}


def require(condition):
    if not condition:
        raise ValueError('Некорректная или противоречивая инвентаризация; значения скрыты')


def validate_inventory(inventory):
    require(isinstance(inventory, dict) and set(inventory) == {'format', 'components', 'resources'})
    require(type(inventory['format']) is int and inventory['format'] == 1)
    require(isinstance(inventory['components'], list) and 0 < len(inventory['components']) <= 128)
    require(isinstance(inventory['resources'], list) and len(inventory['resources']) <= 4096)
    try:
        encoded = json.dumps(inventory, sort_keys=True, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Инвентаризация должна содержать конечный JSON') from None
    require(len(encoded) <= 4 * 1024 ** 2)
    components = {}
    for row in inventory['components']:
        require(isinstance(row, dict) and set(row) == {'node', 'id', 'owned', 'record', 'requires', 'resources'})
        require(row['node'] in ('primary', 'relay') and isinstance(row['id'], str) and row['id'] in CATALOG)
        require(type(row['owned']) is bool)
        require(row['record'] is None or (isinstance(row['record'], str) and bool(re.fullmatch('[a-zA-Z0-9_-]{1,128}', row['record']))))
        require(not row['owned'] or row['record'] is not None)
        for field in ['requires', 'resources']:
            require(isinstance(row[field], list) and all(isinstance(item, str) for item in row[field]))
            require(len(set(row[field])) == len(row[field]))
        key = row['node'] + ':' + row['id']
        require(key not in components)
        components[key] = row
    resources = {}
    physical_targets = set()
    for row in inventory['resources']:
        fields = {'key', 'node', 'kind', 'target', 'record', 'fingerprint', 'consumers', 'external_consumers', 'owned', 'protected', 'root'}
        require(isinstance(row, dict) and set(row) == fields)
        require(isinstance(row['key'], str) and bool(re.fullmatch('[a-zA-Z0-9_-]{1,128}', row['key'])) and row['key'] not in resources)
        require(row['node'] in ('primary', 'relay') and isinstance(row['kind'], str) and row['kind'] in KINDS)
        require(type(row['owned']) is bool and type(row['protected']) is bool)
        require(type(row['external_consumers']) is int and 0 <= row['external_consumers'] <= 100000)
        require(isinstance(row['target'], str) and 0 < len(row['target']) <= 1024 and not any(char in row['target'] for char in ['\0', '\n', '\r']))
        require(isinstance(row['fingerprint'], str) and bool(re.fullmatch('[a-f0-9]{64}', row['fingerprint'])))
        require(row['record'] is None or (isinstance(row['record'], str) and bool(re.fullmatch('[a-zA-Z0-9_-]{1,128}', row['record']))))
        require(not row['owned'] or row['record'] is not None)
        require(isinstance(row['consumers'], list) and all(isinstance(item, str) and item in components for item in row['consumers']))
        require(len(set(row['consumers'])) == len(row['consumers']))
        if row['kind'] == 'bind':
            require(isinstance(row['root'], str))
            target, root = PurePosixPath(row['target']), PurePosixPath(row['root'])
            require(target.is_absolute() and root.is_absolute() and '..' not in target.parts and '..' not in root.parts)
            require(root not in [PurePosixPath('/opt'), PurePosixPath('/srv'), PurePosixPath('/var/lib')])
            require(any(root.is_relative_to(PurePosixPath(base)) for base in ['/opt', '/srv', '/var/lib']))
            require(not root.is_relative_to(PurePosixPath('/var/lib/docker')) and target.is_relative_to(root))
        else:
            require(row['root'] is None)
        if row['kind'] == 'unit':
            require(bool(re.fullmatch(r'[a-zA-Z0-9_.@-]{1,200}\.(service|timer|socket)', row['target'])))
        if row['kind'] in ('container', 'network'):
            require(bool(re.fullmatch('[a-f0-9]{64}', row['target'])))
        elif row['kind'] == 'image':
            require(bool(re.fullmatch('sha256:[a-f0-9]{64}', row['target'])))
        elif row['kind'] == 'volume':
            require(bool(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}', row['target'])))
        elif row['kind'] == 'certificate':
            target = PurePosixPath(row['target'])
            require(target.is_absolute() and '..' not in target.parts and len(target.parts) >= 5)
            require(target.is_relative_to(PurePosixPath('/etc/letsencrypt')))
        elif row['kind'] in ('firewall', 'registration'):
            require(bool(re.fullmatch('[a-zA-Z0-9_.:/-]{1,256}', row['target'])))
        target_key = str(PurePosixPath(row['target'])) if row['kind'] in ('bind', 'certificate') else row['target']
        physical_key = (row['node'], row['kind'], target_key)
        require(physical_key not in physical_targets)
        physical_targets.add(physical_key)
        resources[row['key']] = row
    for key, row in components.items():
        require(all(item in components and item != key for item in row['requires']))
        for resource in row['resources']:
            require(resource in resources and resources[resource]['node'] == row['node'])
            require(key in resources[resource]['consumers'])
    for key, row in resources.items():
        for consumer in row['consumers']:
            require(key in components[consumer]['resources'] and components[consumer]['node'] == row['node'])
            if row['owned']:
                require(components[consumer]['owned'] and components[consumer]['record'] == row['record'])
    return components, resources, hashlib.sha256(encoded).hexdigest()


def plan_removal(inventory, selected=None, scope='selected', action='remove', nodes=('primary', 'relay')):
    if scope not in ('selected', 'all') or action not in ('stop', 'remove', 'purge'):
        raise ValueError('Неизвестный режим удаления')
    if not isinstance(nodes, (list, tuple)) or not nodes or any(node not in ('primary', 'relay') for node in nodes) or len(set(nodes)) != len(nodes):
        raise ValueError('Неизвестные или повторные роли сервера')
    components, resources, digest = validate_inventory(inventory)
    eligible = {key for key, row in components.items() if row['owned'] and row['id'] not in PROTECTED and row['node'] in nodes}
    if scope == 'all':
        if selected is not None:
            raise ValueError('Для всего набора отдельный выбор не задаётся')
        chosen = eligible
    else:
        if not isinstance(selected, (list, tuple)) or not selected or any(not isinstance(item, str) for item in selected):
            raise ValueError('Нужен непустой список компонентов')
        if len(set(selected)) != len(selected) or not set(selected) <= eligible:
            raise ValueError('Неизвестный, чужой, защищённый или повторный компонент')
        chosen = set(selected)
    if not chosen:
        raise ValueError('Нет разрешённых компонентов в выбранной области')
    dependencies = {}
    for key, row in components.items():
        inferred = {row['node'] + ':' + item for item in CATALOG[row['id']].requires}
        dependencies[key] = set(row['requires']) | (inferred & components.keys())
    order: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()
    def visit(key):
        if key in visiting:
            raise ValueError('Циклические зависимости инвентаризации')
        if key in visited:
            return
        visiting.add(key)
        for dependency in sorted(dependencies[key]):
            visit(dependency)
        visiting.remove(key)
        visited.add(key)
        order.append(key)
    for key in sorted(components):
        visit(key)
    blockers = []
    for key in sorted(components.keys() - chosen):
        for dependency in sorted(dependencies[key] & chosen):
            blockers.append({'code': 'retained_dependency', 'component': key, 'required': dependency})
    public_resources, targets = [], []
    for index, key in enumerate(sorted(resources), 1):
        row = resources[key]
        touched = set(row['consumers']) & chosen
        kept = set(row['consumers']) - chosen
        operation, reason = 'preserve', 'outside_selection'
        critical = row['protected'] or (row['kind'] == 'unit' and row['target'].split('@', 1)[0].split('.', 1)[0] in CRITICAL_UNITS)
        if touched:
            if critical:
                reason = 'protected_resource'
            elif not row['owned']:
                reason = 'unowned_resource'
            elif kept or row['external_consumers']:
                reason = 'shared_resource'
            elif row['kind'] == 'registration':
                reason = 'external_registration_separate'
            elif action == 'stop':
                if row['kind'] in ('container', 'unit'):
                    operation, reason = 'stop', 'selected_service'
                else:
                    reason = 'stop_preserves_data_and_routes'
            elif row['kind'] in ('volume', 'bind', 'certificate') and action != 'purge':
                reason = 'data_preserved'
            else:
                operation, reason = 'remove', 'selected_exclusive_resource'
            if row['kind'] in ('container', 'unit') and operation == 'preserve':
                blockers.append({'code': 'service_resource_unavailable', 'components': sorted(touched), 'reason': reason})
        label = 'resource-' + str(index)
        public_resources.append({'ref': label, 'node': row['node'], 'kind': row['kind'], 'operation': operation, 'reason': reason})
        if operation != 'preserve':
            targets.append({'ref': label, **copy.deepcopy(row), 'operation': operation})
    actionable = {key for row in targets for key in row['consumers']}
    for key in sorted(chosen - actionable):
        blockers.append({'code': 'no_supported_resource_action', 'component': key})
    plan = {'schema_version': 1, 'source': 'supplied-inventory', 'evidence': 'not-independently-verified',
            'preview_only': True, 'executable': False, 'scope': scope, 'action': action,
            'nodes': sorted(nodes), 'components': sorted(chosen),
            'component_order': [key for key in reversed(order) if key in chosen],
            'status': 'blocked' if blockers else ('ready_for_confirmation' if action == 'stop' else 'ready_for_backup'),
            'requires_backup': action != 'stop', 'requires_separate_data_confirmation': action == 'purge',
            'blockers': blockers, 'resources': public_resources,
            'warnings': ['Это только локальный план; сервер не опрашивался и удаление не выполняется',
                         'Владение, потребители, подписи и реальные пути должны независимо проверяться перед применением',
                         'SSH, Docker, безопасность ОС и чужие приложения не входят в полное удаление',
                         'Внешняя WARP-регистрация не отзывается автоматически; полный rollback отсутствует']}
    return {'plan': plan, 'private': {'inventory': copy.deepcopy(inventory), 'inventory_sha256': digest, 'targets': targets}}


def verify_snapshot(envelope, current_inventory):
    if (not isinstance(envelope, dict) or set(envelope) != {'plan', 'private'}
            or not isinstance(envelope['plan'], dict) or not isinstance(envelope['private'], dict)
            or type(envelope['plan'].get('schema_version')) is not int
            or envelope['plan'].get('schema_version') != 1):
        raise ValueError('Неизвестный формат плана удаления')
    _, _, digest = validate_inventory(current_inventory)
    if envelope['private'].get('inventory_sha256') != digest:
        raise ValueError('Инвентаризация изменилась; нужен новый план')
    plan = envelope['plan']
    selected = plan.get('components') if plan.get('scope') == 'selected' else None
    expected = plan_removal(current_inventory, selected, plan.get('scope'), plan.get('action'), plan.get('nodes'))
    try:
        valid = json.dumps(expected, sort_keys=True, allow_nan=False) == json.dumps(envelope, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        valid = False
    if not valid:
        raise ValueError('План или его приватные цели изменены')
    return True
