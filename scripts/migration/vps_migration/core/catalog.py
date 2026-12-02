from dataclasses import dataclass


@dataclass(frozen=True)
class Component:
    title: str
    requires: tuple[str, ...] = ()
    ports: tuple[tuple[str, int, str], ...] = ()
    support: str = 'supported'
    requirements: tuple[str, ...] = ()


WILDCARD_IPV4 = '0.0.0.0'
CATALOG_VERSION = 1
CATALOG = {
    'security': Component('Ключевой SSH и Fail2ban'),
    'docker': Component('Docker', ('security',)),
    'amnezia-awg': Component('AmneziaWG', ('docker',), (('udp', 46872, WILDCARD_IPV4),)),
    'amnezia-xray': Component('Amnezia XRay', ('docker',), (('tcp', 443, WILDCARD_IPV4),)),
    'telegram': Component('Telegram-прокси', ('docker',), (('tcp', 50553, WILDCARD_IPV4),)),
    'wireguard': Component('WireGuard', ('docker',), (('udp', 51820, WILDCARD_IPV4),)),
    'openvpn': Component('OpenVPN', ('docker',), (('udp', 1194, WILDCARD_IPV4),)),
    'shadowsocks': Component('Shadowsocks', ('docker',), tuple((protocol, port, WILDCARD_IPV4) for port in (8388, 8389) for protocol in ('tcp', 'udp'))),
    'hysteria2': Component('Отдельный Hysteria2', ('docker',), (('udp', 2443, WILDCARD_IPV4),), requirements=('DNS и TLS',)),
    'selfsteal-tls': Component('Self-Steal TLS / Vision', ('docker',), (('tcp', 80, WILDCARD_IPV4), ('tcp', 8443, WILDCARD_IPV4)), requirements=('DNS и TLS',)),
    'selfsteal-reality': Component('Self-Steal REALITY / Vision', ('selfsteal-tls',), (('tcp', 8444, WILDCARD_IPV4),)),
    'selfsteal-xhttp': Component('Self-Steal XHTTP', ('selfsteal-tls',)),
    'selfsteal-hysteria2': Component('Self-Steal Hysteria2', ('selfsteal-tls',), (('udp', 8443, WILDCARD_IPV4),)),
    'warp': Component('Выход Cloudflare WARP', ('selfsteal-tls',), requirements=('Отдельное согласие на регистрацию WARP',)),
    'postgres': Component('PostgreSQL панели 3DP', ('docker',)),
    'panel-3xui': Component('Панель 3x-ui', ('docker',), (('tcp', 2053, '127.0.0.1'),)),
    'panel-3dp': Component('Панель 3DP', ('postgres', 'panel-3xui'), (('tcp', 6659, WILDCARD_IPV4),), requirements=('DNS и TLS',)),
    'delivery': Component('Общая клиентская выдача', ('selfsteal-tls',)),
    'sub-store': Component('Sub-Store', ('delivery',), requirements=('Свободный loopback TCP-порт 43000–43099; выбирается при установке',)),
}
PRESETS = {
    'main': ('amnezia-awg', 'amnezia-xray', 'telegram', 'panel-3dp', 'delivery', 'sub-store'),
    'full': ('amnezia-awg', 'amnezia-xray', 'telegram', 'wireguard', 'openvpn', 'shadowsocks',
             'hysteria2', 'selfsteal-reality', 'selfsteal-xhttp', 'selfsteal-hysteria2',
             'panel-3dp', 'delivery', 'sub-store'),
}
