import copy
import ipaddress
import json
import re
from urllib.parse import urlsplit
from typing import Any

from vps_migration.core import common as c


def validate_policy(value=None):
    value = copy.deepcopy({} if value is None else value)
    allowed = {'direct_domains', 'direct_networks', 'blocked_domains', 'dns_servers', 'reserve_profile', 'direct_ru', 'direct_bittorrent'}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError('Некорректная клиентская политика Xray JSON')
    result: dict[str, Any] = {'direct_domains': [], 'direct_networks': [], 'blocked_domains': [],
              'dns_servers': ['https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query'],
              'reserve_profile': None, 'direct_ru': True, 'direct_bittorrent': True}
    result.update(value)
    for key in ['direct_ru', 'direct_bittorrent']:
        if type(result[key]) is not bool:
            raise ValueError('Нужен bool: ' + key)
    for key in ['direct_domains', 'direct_networks', 'blocked_domains', 'dns_servers']:
        if not isinstance(result[key], list) or len(result[key]) > 100 or any(not isinstance(item, str) for item in result[key]):
            raise ValueError('Некорректный список клиентской политики: ' + key)
    for key in ['direct_domains', 'blocked_domains']:
        result[key] = sorted(set(c.validate_domain(item) for item in result[key]))
    result['direct_networks'] = sorted(set(str(ipaddress.ip_network(item, strict=True)) for item in result['direct_networks']))
    if not result['dns_servers']:
        raise ValueError('Нужен хотя бы один DoH DNS')
    for address in result['dns_servers']:
        parsed = urlsplit(address)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError('DNS должен быть HTTPS URL без учётных данных')
    reserve = result['reserve_profile']
    if reserve is not None and (not isinstance(reserve, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,80}', reserve)):
        raise ValueError('Резерв задаётся именем профиля своей роли')
    return result


def outbound(config):
    if not isinstance(config, dict) or not isinstance(config.get('outbounds'), list):
        raise ValueError('Нужен клиентский Xray JSON')
    items = config['outbounds']
    if len(items) != 1 or not isinstance(items[0], dict) or items[0].get('protocol') not in ['vless', 'vmess', 'trojan', 'shadowsocks']:
        raise ValueError('Поддерживается один конкретный Xray outbound без цепочки')
    item = copy.deepcopy(items[0])
    if item.get('proxySettings') or item.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy'):
        raise ValueError('Зависимая цепочка outbound требует отдельной адаптации')
    return item


def endpoint(item):
    settings = item.get('settings', {})
    peers = settings.get('vnext') or settings.get('servers') or []
    if len(peers) != 1 or not isinstance(peers[0].get('address'), str):
        raise ValueError('Не найден адрес VPN endpoint')
    return peers[0]['address'].casefold().rstrip('.')


def build(config, policy=None, reserve=None):
    options = validate_policy(policy)
    primary = outbound(config)
    endpoint(primary)
    primary['tag'] = 'client-primary'
    result: dict[str, Any] = copy.deepcopy(config)
    result['outbounds'] = [primary]
    target = {'outboundTag': 'client-primary'}
    if reserve is not None:
        backup = outbound(reserve)
        if endpoint(backup) == endpoint(primary):
            raise ValueError('Резерв должен иметь другой адрес; один VPS не даёт резерва сервера')
        backup['tag'] = 'client-reserve'
        result['outbounds'].append(backup)
        target = {'balancerTag': 'client-auto'}
        result['burstObservatory'] = {'subjectSelector': ['client-primary'], 'pingConfig': {
            'destination': 'https://www.gstatic.com/generate_204', 'interval': '60s',
            'timeout': '10s', 'sampling': 1, 'httpMethod': 'HEAD'}}
    result['outbounds'].extend([{'tag': 'client-direct', 'protocol': 'freedom'},
                               {'tag': 'client-block', 'protocol': 'blackhole'},
                               {'tag': 'client-dns-out', 'protocol': 'dns'}])
    result['dns'] = {'tag': 'client-dns', 'servers': options['dns_servers'], 'queryStrategy': 'UseIPv4',
                     'hosts': {'cloudflare-dns.com': ['1.1.1.1', '1.0.0.1'], 'dns.google': ['8.8.8.8', '8.8.4.4']}}
    rules: list[dict[str, Any]] = []
    if options['blocked_domains']:
        rules.append({'type': 'field', 'domain': ['domain:' + name for name in options['blocked_domains']], 'outboundTag': 'client-block'})
    rules.extend([{'type': 'field', 'inboundTag': ['client-dns'], **target},
                  {'type': 'field', 'network': 'tcp,udp', 'port': '53', 'outboundTag': 'client-dns-out'}])
    if options['direct_bittorrent']:
        rules.append({'type': 'field', 'protocol': ['bittorrent'], 'outboundTag': 'client-direct'})
        for inbound in result.get('inbounds', []):
            sniffing = inbound.setdefault('sniffing', {})
            sniffing.update(enabled=True, routeOnly=True, metadataOnly=False)
            sniffing.setdefault('destOverride', ['http', 'tls', 'quic'])
    if options['direct_ru']:
        rules.append({'type': 'field', 'domain': ['geosite:category-ru', 'regexp:\\.ru$', 'regexp:\\.su$', 'regexp:\\.xn--p1ai$'], 'outboundTag': 'client-direct'})
        rules.append({'type': 'field', 'ip': ['geoip:ru'], 'outboundTag': 'client-direct'})
    if options['direct_domains']:
        rules.append({'type': 'field', 'domain': ['domain:' + name for name in options['direct_domains']], 'outboundTag': 'client-direct'})
    if options['direct_networks']:
        rules.append({'type': 'field', 'ip': options['direct_networks'], 'outboundTag': 'client-direct'})
    rules.append({'type': 'field', 'network': 'tcp,udp', **target})
    result['routing'] = {'domainStrategy': 'IPIfNonMatch' if options['direct_ru'] or options['direct_networks'] else 'AsIs', 'rules': rules}
    if reserve is not None:
        result['routing']['balancers'] = [{'tag': 'client-auto', 'selector': ['client-primary'],
                                           'strategy': {'type': 'random'}, 'fallbackTag': 'client-reserve'}]
    return result


def export(directory, policy=None):
    options = validate_policy(policy)
    sources = directory / 'configurations'
    if directory.is_symlink() or sources.is_symlink():
        raise ValueError('Символическая ссылка вместо папки роли запрещена')
    profiles: dict[str, Any] = {}
    skipped = []
    for path in sorted(sources.glob('*.json')):
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError('Недопустимый путь клиентского профиля')
        config = json.loads(path.read_text(encoding='utf-8'))
        try:
            outbound(config)
        except ValueError:
            skipped.append(path.stem)
            continue
        profiles[path.stem] = config
    reserve_name = options['reserve_profile']
    if reserve_name is not None and reserve_name not in profiles:
        raise ValueError('Резервный Xray-профиль отсутствует в этой роли')
    collection = []
    for name, config in profiles.items():
        reserve = profiles[reserve_name] if reserve_name is not None and name != reserve_name else None
        profile = build(config, options, reserve)
        profile['remarks'] = name
        collection.append(profile)
    if not collection:
        raise ValueError('Нет поддерживаемых клиентских Xray JSON')
    c.write(directory / 'subscriptions/xray.json', collection)
    c.write(directory / 'subscriptions/xray-support.json', {'exported': list(profiles), 'separate_formats': skipped})
    return len(collection)
