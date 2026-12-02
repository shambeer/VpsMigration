import copy
import hashlib
import json
import re

from vps_migration.core import common as c
from vps_migration.core.catalog import CATALOG_VERSION
from vps_migration.core.selfsteal_options import validate as validate_options

SCHEMA_VERSION = 1
FIELDS = {
    'task', 'mode', 'ip', 'domain', 'camouflage', 'email', 'acme_agreed', 'ssh_port', 'ssh_server_port',
    'network_profile', 'fingerprint', 'warp_terms_accepted', 'low_memory', 'self_steal',
    'full_selfsteal', 'relay_ip', 'origin_ip', 'selfsteal_options', 'selfsteal_port',
    'selfsteal_reality_port', 'restore_shared_edge', 'has_selfsteal_http', 'extra_tcp_ports',
    'extra_udp_ports', 'reserved_binding_ports', 'site_sha256',
}
BOOLEAN_FIELDS = {'acme_agreed', 'warp_terms_accepted', 'low_memory', 'self_steal', 'full_selfsteal',
                  'restore_shared_edge', 'has_selfsteal_http'}


def canonical(value):
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(',', ':'))
        if json.loads(text) != value:
            raise ValueError('Не-JSON типы запрещены')
    except (TypeError, ValueError, RecursionError):
        raise ValueError('Ожидаются конечные JSON-данные legacy request') from None
    if len(text.encode('utf-8')) > 4 * 1024 * 1024:
        raise ValueError('Legacy request слишком большой')
    return text.encode('utf-8')


def validate_request(value):
    if not isinstance(value, dict) or set(value) - FIELDS or not {'mode', 'ip', 'domain', 'camouflage'} <= set(value):
        raise ValueError('Неподдерживаемые поля legacy request; значения скрыты')
    canonical(value)
    if value['mode'] not in ('fresh', 'restore', 'relay'):
        raise ValueError('Поддерживаются только legacy fresh/restore/relay')
    if 'task' in value and value['task'] not in ('os', 'cleanup'):
        raise ValueError('Неподдерживаемая вспомогательная legacy задача')
    try:
        c.validate_ip(value['ip'])
        for name in ['relay_ip', 'origin_ip']:
            if value.get(name) is not None:
                c.validate_ip(value[name])
        c.validate_domain(value['domain'])
        c.validate_domain(value['camouflage'])
        c.network_profile(value)
        c.fingerprint(value)
        options = validate_options(value.get('selfsteal_options'))
        c.selfsteal_port(value)
        c.selfsteal_reality_port(value)
    except (ValueError, TypeError, AttributeError, KeyError):
        raise ValueError('Недопустимые параметры legacy request; значения скрыты') from None
    for name in BOOLEAN_FIELDS:
        if name in value and type(value[name]) is not bool:
            raise ValueError('Legacy флаг должен быть true/false')
    for name in ['ssh_port', 'ssh_server_port']:
        if name in value and (type(value[name]) is not int or not 1 <= value[name] <= 65535):
            raise ValueError('Недопустимый legacy SSH-порт')
    for name in ['extra_tcp_ports', 'extra_udp_ports', 'reserved_binding_ports']:
        if name in value and (not isinstance(value[name], list) or len(value[name]) > 65535
                              or any(type(port) is not int or not 1 <= port <= 65535 for port in value[name])):
            raise ValueError('Недопустимый legacy список портов')
    if 'email' in value and (not isinstance(value['email'], str) or
            (value['email'] and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value['email']))):
        raise ValueError('Недопустимый legacy email')
    if 'site_sha256' in value and (not isinstance(value['site_sha256'], str) or not re.fullmatch('[a-f0-9]{64}', value['site_sha256'])):
        raise ValueError('Недопустимая контрольная сумма сайта')
    if value.get('full_selfsteal') and not value.get('self_steal'):
        raise ValueError('Полный Self-Steal требует self_steal')
    if value['mode'] == 'relay':
        if not value.get('origin_ip') or value['origin_ip'] == value['ip']:
            raise ValueError('Legacy relay требует отдельный origin')
    elif value.get('relay_ip') == value['ip']:
        raise ValueError('Relay и основной сервер должны различаться')
    for field, option in [('selfsteal_port', 'tls_port'), ('selfsteal_reality_port', 'reality_port')]:
        if field in value and option in options and value[field] != options[option]:
            raise ValueError('Противоречащие друг другу legacy настройки портов')
    return options


def convert_legacy_request(value):
    options = validate_request(value)
    original = copy.deepcopy(value)
    operation = value['mode']
    enabled = value.get('self_steal', False)
    full = value.get('full_selfsteal', False)
    components = []
    if operation == 'fresh':
        components = ['amnezia-awg', 'amnezia-xray', 'telegram', 'wireguard', 'openvpn', 'shadowsocks', 'panel-3dp']
        components += ['selfsteal-tls', 'selfsteal-xhttp', 'selfsteal-hysteria2'] if enabled else ['hysteria2']
        if full:
            if options['reality']:
                components.append('selfsteal-reality')
            if options['warp']:
                components.append('warp')
            if options['subscriptions']:
                components.append('delivery')
            if options['sub_store']:
                components.append('sub-store')
    plan = {
        'schema_version': SCHEMA_VERSION, 'catalog_version': CATALOG_VERSION,
        'source': 'legacy-request', 'preview_only': True, 'deployable': False,
        'operation': operation,
        'topology': 'relay' if operation == 'relay' or value.get('relay_ip') else 'single',
        'selection': {'strategy': 'legacy-defaults' if operation == 'fresh' else 'inventory-required',
                      'requested_components': sorted(components)},
        'settings': {'network_profile': c.network_profile(value), 'fingerprint': c.fingerprint(value),
                     'low_memory': value.get('low_memory', False), 'self_steal': enabled,
                     'full_selfsteal': full,
                     'effective_features': {key: bool(full and options[key]) for key in ['warp', 'reality', 'subscriptions', 'sub_store', 'xray_json']},
                     'warp_consent_recorded': value.get('warp_terms_accepted', False)},
        'bindings_assessed': False,
        'warnings': ['Исходный request сохранён отдельно; план не предназначен для deploy/resume',
                     'Порты и весь состав копии требуют отдельного расчёта; сервер не опрашивался'],
    }
    if plan['settings']['effective_features']['warp'] and not plan['settings']['warp_consent_recorded']:
        plan['warnings'].append('WARP запрошен в legacy настройках, но согласие на регистрацию не записано')
    return {'plan': plan, 'private': {'format': 1, 'request': original,
                                    'sha256': hashlib.sha256(canonical(original)).hexdigest()}}


def restore_legacy_request(envelope):
    if not isinstance(envelope, dict) or set(envelope) != {'plan', 'private'}:
        raise ValueError('Неизвестный формат контейнера плана')
    plan, private = envelope['plan'], envelope['private']
    if (not isinstance(plan, dict) or type(plan.get('schema_version')) is not int
            or plan.get('schema_version') != SCHEMA_VERSION or type(plan.get('catalog_version')) is not int
            or plan.get('catalog_version') != CATALOG_VERSION
            or not isinstance(private, dict) or set(private) != {'format', 'request', 'sha256'}
            or type(private['format']) is not int or private['format'] != 1):
        raise ValueError('Неподдерживаемая версия плана или приватных настроек')
    if hashlib.sha256(canonical(private['request'])).hexdigest() != private['sha256']:
        raise ValueError('Приватные legacy настройки изменены')
    expected = convert_legacy_request(private['request'])
    if canonical(plan) != canonical(expected['plan']):
        raise ValueError('План не соответствует приватным legacy настройкам')
    return copy.deepcopy(private['request'])
