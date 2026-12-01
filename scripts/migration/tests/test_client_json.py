from support import runtime_root
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.core import common as c
from vps_migration.core.selfsteal_options import validate
from vps_migration.server.selfsteal_features import client_json as module
from vps_migration.server.selfsteal_features import subscriptions


class ClientJsonTests(unittest.TestCase):
    def config(self, address='main.example.org'):
        return {'inbounds': [{'listen': '127.0.0.1', 'port': 10808, 'protocol': 'socks', 'settings': {'udp': True}}],
                'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': address, 'port': 443,
                    'users': [{'id': '00000000-0000-4000-8000-000000000001', 'encryption': 'none'}]}]},
                    'streamSettings': {'network': 'xhttp', 'security': 'tls', 'xhttpSettings': {'path': '/custom', 'extra': {'keep': 'unchanged'}}}}]}

    def test_user_policy_routes_ru_and_bittorrent_direct_without_ssh_bypass(self):
        source = self.config()
        original = copy.deepcopy(source)
        result = module.build(source)
        rules = result['routing']['rules']
        self.assertTrue(any(row.get('protocol') == ['bittorrent'] and row.get('outboundTag') == 'client-direct' for row in rules))
        self.assertTrue(any('geoip:ru' in row.get('ip', []) for row in rules))
        self.assertFalse(any(row.get('port') == '22' for row in rules))
        self.assertEqual(rules[-1]['outboundTag'], 'client-primary')
        self.assertTrue(result['inbounds'][0]['sniffing']['routeOnly'])
        self.assertEqual(result['outbounds'][0]['streamSettings'], source['outbounds'][0]['streamSettings'])
        self.assertEqual(source, original)
        self.assertFalse(any('remnawave' in key for key in result))

    def test_strict_tunnel_policy_is_available(self):
        result = module.build(self.config(), {'direct_ru': False, 'direct_bittorrent': False})
        self.assertFalse(any(row.get('outboundTag') == 'client-direct' for row in result['routing']['rules']))

    def test_reserve_is_concrete_and_not_a_second_transport_on_same_host(self):
        with self.assertRaises(ValueError):
            module.build(self.config(), reserve=self.config())
        result = module.build(self.config(), reserve=self.config('backup.example.org'))
        self.assertEqual(result['routing']['balancers'][0]['fallbackTag'], 'client-reserve')
        self.assertEqual(result['routing']['rules'][-1]['balancerTag'], 'client-auto')
        self.assertEqual(result['burstObservatory']['subjectSelector'], ['client-primary'])

    def test_block_has_priority_and_dns_is_proxied(self):
        result = module.build(self.config(), {'blocked_domains': ['blocked.example'], 'direct_domains': ['blocked.example']})
        self.assertEqual(result['routing']['rules'][0]['outboundTag'], 'client-block')
        self.assertEqual(result['routing']['rules'][1]['inboundTag'], ['client-dns'])
        self.assertEqual(result['routing']['rules'][1]['outboundTag'], 'client-primary')

    def test_bad_policy_is_rejected(self):
        for policy in [{'reserve_profile': '../shared/secret'}, {'dns_servers': ['http://example.org/dns']},
                       {'dns_servers': []}, {'direct_ru': 'true'}, {'direct_networks': ['bad']}, {'unknown': True}]:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                module.validate_policy(policy)

    def test_role_export_preserves_original_and_skips_non_xray_formats(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            role = Path(temporary).resolve()
            c.write(role / 'configurations/main.json', self.config())
            c.write(role / 'configurations/telegram.json', {'server': 'main.example.org'})
            original = (role / 'configurations/main.json').read_bytes()
            self.assertEqual(module.export(role), 1)
            result = json.loads((role / 'subscriptions/xray.json').read_text())
            self.assertEqual(len(result), 1)
            self.assertEqual((role / 'configurations/main.json').read_bytes(), original)
            self.assertEqual(json.loads((role / 'subscriptions/xray-support.json').read_text())['separate_formats'], ['telegram'])
            with self.assertRaises(ValueError):
                module.export(role, {'reserve_profile': 'missing'})

    def test_custom_whitelist_data_does_not_require_unavailable_standard_tags(self):
        options = validate({'guide_whitelist': True})
        routing = subscriptions.routing(options)
        self.assertIn('geoip:whitelist', routing['DirectIp'])
        self.assertNotIn('geoip:ru', routing['DirectIp'])
        self.assertNotIn('geosite:category-ru', routing['DirectSites'])
        self.assertTrue(any(value.startswith('regexp:') for value in routing['DirectSites']))

    def test_options_and_existing_routing_support_ru(self):
        options = validate({'xray_json': True})
        self.assertTrue(options['client_policy']['direct_ru'])
        self.assertIn('geoip:ru', subscriptions.routing(options)['DirectIp'])
        with self.assertRaises(ValueError):
            validate({'xray_json': True, 'subscriptions': False})


if __name__ == '__main__':
    unittest.main()
