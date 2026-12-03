from support import runtime_root
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.core import common as c
from vps_migration.core.removal import plan_removal, verify_snapshot
from vps_migration.cli import removal, home, wizard
from vps_migration.packaging.portable import LOCAL_FILES


class RemovalPlanTests(unittest.TestCase):
    def inventory(self):
        def component(name, resources=(), owned=True):
            return {'node': 'primary', 'id': name, 'owned': owned, 'record': 'run1' if owned else None,
                    'requires': [], 'resources': list(resources)}
        def resource(key, kind, target, consumers):
            return {'key': key, 'node': 'primary', 'kind': kind, 'target': target, 'record': 'run1',
                    'fingerprint': 'f' * 64, 'consumers': ['primary:' + name for name in consumers],
                    'external_consumers': 0, 'owned': True, 'protected': False, 'root': None}
        return {'format': 1, 'components': [component('security', owned=False), component('docker', owned=False),
                component('wireguard', ['wg', 'data']), component('openvpn', ['ovpn'])],
                'resources': [resource('wg', 'container', 'a' * 64, ['wireguard']),
                              resource('ovpn', 'container', 'b' * 64, ['openvpn']),
                              resource('data', 'volume', 'private-data-fixture', ['wireguard'])]}

    def test_snapshot_matches_and_changed_id_or_fingerprint_is_rejected(self):
        inventory = self.inventory()
        plan = plan_removal(inventory, scope='all')
        self.assertTrue(verify_snapshot(plan, inventory))
        for field in ['target', 'fingerprint']:
            changed = copy.deepcopy(inventory)
            changed['resources'][0][field] = 'c' * 64
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'изменилась'):
                verify_snapshot(plan, changed)

    def test_tampered_targets_and_boolean_version_are_rejected(self):
        inventory = self.inventory()
        for part in ['target', 'version', 'executable']:
            plan = plan_removal(inventory, ['primary:wireguard'])
            if part == 'target':
                plan['private']['targets'][0]['target'] = 'c' * 64
            elif part == 'version':
                plan['plan']['schema_version'] = True
            else:
                plan['plan']['executable'] = True
            with self.subTest(part=part), self.assertRaises(ValueError):
                verify_snapshot(plan, inventory)

    def test_plan_is_deterministic_for_selection_order(self):
        inventory = self.inventory()
        first = plan_removal(inventory, ['primary:wireguard', 'primary:openvpn'])
        second = plan_removal(inventory, ['primary:openvpn', 'primary:wireguard'])
        self.assertEqual(first, second)

    def test_selective_remove_preserves_data_and_source(self):
        inventory = self.inventory()
        original = copy.deepcopy(inventory)
        result = plan_removal(inventory, ['primary:wireguard'])
        self.assertEqual(inventory, original)
        self.assertEqual(result['plan']['status'], 'ready_for_backup')
        decisions = {row['ref']: row['operation'] for row in result['plan']['resources']}
        self.assertEqual(sum(value == 'remove' for value in decisions.values()), 1)
        self.assertTrue(result['plan']['requires_backup'])
        self.assertFalse(result['plan']['executable'])
        self.assertNotIn('private-data-fixture', json.dumps(result['plan']))
        self.assertNotIn('a' * 64, json.dumps(result['plan']))
        self.assertNotIn('f' * 64, json.dumps(result['plan']))
        result['private']['inventory']['components'].clear()
        self.assertEqual(inventory, original)

    def test_all_excludes_system_and_foreign_components(self):
        inventory = self.inventory()
        inventory['components'][3]['owned'] = False
        inventory['components'][3]['record'] = None
        inventory['resources'][1].update(owned=False, record=None)
        result = plan_removal(inventory, scope='all')['plan']
        self.assertEqual(result['components'], ['primary:wireguard'])
        self.assertNotIn('primary:docker', result['component_order'])

    def test_purge_is_distinct_and_requires_data_confirmation(self):
        result = plan_removal(self.inventory(), ['primary:wireguard'], action='purge')['plan']
        self.assertTrue(result['requires_separate_data_confirmation'])
        self.assertEqual(sum(row['operation'] == 'remove' for row in result['resources']), 2)
        self.assertFalse(result['executable'])

    def test_stop_preserves_volumes_and_requires_no_deletion_backup(self):
        result = plan_removal(self.inventory(), ['primary:wireguard'], action='stop')['plan']
        self.assertEqual(result['status'], 'ready_for_confirmation')
        self.assertFalse(result['requires_backup'])
        self.assertEqual(sum(row['operation'] == 'stop' for row in result['resources']), 1)
        self.assertTrue(all(row['operation'] == 'preserve' for row in result['resources'] if row['kind'] == 'volume'))

    def test_invalid_selection_and_roles_are_rejected(self):
        for selected in [[], ['primary:security'], ['primary:wireguard'] * 2, ['secret-test-input'], [None]]:
            with self.subTest(selected=selected), self.assertRaises(ValueError) as caught:
                plan_removal(self.inventory(), selected)
            self.assertNotIn('secret-test-input', str(caught.exception))
        for nodes in [[], ['unknown'], ['primary', 'primary']]:
            with self.subTest(nodes=nodes), self.assertRaises(ValueError):
                plan_removal(self.inventory(), scope='all', nodes=nodes)
        with self.assertRaises(ValueError):
            plan_removal(self.inventory(), ['primary:wireguard'], scope='all')

    def test_inferred_dependency_cannot_be_omitted_to_remove_database(self):
        inventory = self.inventory()
        panel = {'node': 'primary', 'id': 'panel-3dp', 'owned': True, 'record': 'run1', 'requires': [], 'resources': []}
        database = {**panel, 'id': 'postgres'}
        inventory['components'] += [panel, database]
        result = plan_removal(inventory, ['primary:postgres'])['plan']
        self.assertEqual(result['status'], 'blocked')
        self.assertTrue(any(row['code'] == 'retained_dependency' and row['component'] == 'primary:panel-3dp' for row in result['blockers']))

    def test_dependents_are_removed_before_dependencies(self):
        inventory = self.inventory()
        inventory['components'][2]['requires'] = ['primary:openvpn']
        result = plan_removal(inventory, scope='all')['plan']
        self.assertLess(result['component_order'].index('primary:wireguard'), result['component_order'].index('primary:openvpn'))

    def test_cycles_and_dangling_dependencies_fail(self):
        for dependencies in [['primary:absent'], ['primary:openvpn']]:
            inventory = self.inventory()
            inventory['components'][2]['requires'] = dependencies
            inventory['components'][3]['requires'] = ['primary:wireguard']
            with self.subTest(dependencies=dependencies), self.assertRaises(ValueError):
                plan_removal(inventory, scope='all')

    def test_shared_container_blocks_transport_removal(self):
        inventory = self.inventory()
        inventory['components'][3]['resources'] = ['wg']
        inventory['resources'][0]['consumers'].append('primary:openvpn')
        inventory['resources'] = [row for row in inventory['resources'] if row['key'] != 'ovpn']
        result = plan_removal(inventory, ['primary:wireguard'])['plan']
        self.assertEqual(result['status'], 'blocked')
        self.assertTrue(any(row['reason'] == 'shared_resource' for row in result['resources']))

    def test_shared_or_foreign_data_is_retained_even_for_purge(self):
        for kind in ['external', 'foreign', 'protected']:
            inventory = self.inventory()
            resource = inventory['resources'][2]
            if kind == 'external':
                resource['external_consumers'] = 1
            elif kind == 'foreign':
                resource.update(owned=False, record=None)
            else:
                resource['protected'] = True
            result = plan_removal(inventory, ['primary:wireguard'], action='purge')['plan']
            self.assertTrue(all(row['operation'] == 'preserve' for row in result['resources'] if row['kind'] == 'volume'))

    def test_unowned_or_protected_service_blocks_plan(self):
        for kind in ['unowned', 'protected', 'external']:
            inventory = self.inventory()
            row = inventory['resources'][0]
            if kind == 'unowned':
                row.update(owned=False, record=None)
            elif kind == 'protected':
                row['protected'] = True
            else:
                row['external_consumers'] = 1
            self.assertEqual(plan_removal(inventory, ['primary:wireguard'])['plan']['status'], 'blocked')

    def test_ownership_record_consumer_and_resource_aliases_fail(self):
        cases = []
        inventory = self.inventory()
        inventory['resources'][0]['record'] = 'another'
        cases.append(inventory)
        inventory = self.inventory()
        inventory['resources'][0]['consumers'] = []
        cases.append(inventory)
        inventory = self.inventory()
        inventory['resources'].append({**inventory['resources'][0], 'key': 'alias'})
        cases.append(inventory)
        for inventory in cases:
            with self.subTest(case=len(inventory['resources'])), self.assertRaises(ValueError):
                plan_removal(inventory, scope='all')

    def test_bind_paths_are_confined_and_unsafe_targets_rejected(self):
        for target, root in [('/root/.ssh', '/root'), ('/opt/other/data', '/opt/vpn'),
                             ('/opt/vpn/../../root', '/opt/vpn'), ('/var/lib/docker/data', '/var/lib/docker')]:
            inventory = self.inventory()
            inventory['resources'][2].update(kind='bind', target=target, root=root)
            with self.subTest(target=target), self.assertRaises(ValueError):
                plan_removal(inventory, scope='all', action='purge')
        inventory = self.inventory()
        inventory['resources'][2].update(kind='bind', target='/opt/vpn/data', root='/opt/vpn')
        self.assertEqual(plan_removal(inventory, ['primary:wireguard'], action='purge')['plan']['status'], 'ready_for_backup')

    def test_critical_ssh_units_cannot_be_stopped_even_with_claimed_ownership(self):
        for target in ['ssh.service', 'sshd@22.service', 'ssh.socket', 'docker.service']:
            inventory = self.inventory()
            inventory['resources'][0].update(kind='unit', target=target)
            with self.subTest(target=target):
                self.assertEqual(plan_removal(inventory, ['primary:wireguard'], action='stop')['plan']['status'], 'blocked')

    def test_external_registration_is_not_revoked_and_no_action_is_blocked(self):
        inventory = self.inventory()
        inventory['resources'][0].update(kind='registration', target='warp-device')
        inventory['components'][2]['resources'] = ['wg']
        inventory['resources'].pop(2)
        result = plan_removal(inventory, ['primary:wireguard'], action='purge')['plan']
        self.assertEqual(result['status'], 'blocked')
        self.assertTrue(any(row['reason'] == 'external_registration_separate' for row in result['resources']))

    def test_node_scope_and_cross_node_dependency_are_respected(self):
        inventory = self.inventory()
        for row in inventory['components']:
            row['node'] = 'relay'
        for row in inventory['resources']:
            row['node'] = 'relay'
            row['consumers'] = [key.replace('primary:', 'relay:') for key in row['consumers']]
        self.assertTrue(all(key.startswith('relay:') for key in plan_removal(inventory, scope='all', nodes=['relay'])['plan']['components']))
        with self.assertRaises(ValueError):
            plan_removal(inventory, scope='all', nodes=['primary'])

    def test_schema_boolean_version_unknown_fields_and_bad_target_fail(self):
        for change in ['format', 'field', 'target', 'owned']:
            inventory = self.inventory()
            if change == 'format':
                inventory['format'] = True
            elif change == 'field':
                inventory['secret-field'] = 'secret-test-input'
            elif change == 'target':
                inventory['resources'][0]['target'] = 'not-an-immutable-id'
            else:
                inventory['components'][2]['owned'] = 1
            with self.subTest(change=change), self.assertRaises(ValueError) as caught:
                plan_removal(inventory, scope='all')
            self.assertNotIn('secret-test-input', str(caught.exception))


class RemovalInterfaceTests(unittest.TestCase):
    def setUp(self):
        runtime_root().mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'inventory.json'
        self.path.write_text(json.dumps(RemovalPlanTests().inventory()), encoding='utf-8')

    def test_cli_prints_only_public_plan_without_session_connection_or_write(self):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['migrate.py', '--preview-removal', str(self.path), '--removal-scope', 'all']), \
             patch.object(wizard, 'Connection') as connect, patch.object(wizard.session, 'Session') as session, \
             patch.object(c, 'write') as write, contextlib.redirect_stdout(output):
            wizard.main()
        result = json.loads(output.getvalue())
        self.assertFalse(result['executable'])
        self.assertNotIn('private-data-fixture', output.getvalue())
        connect.assert_not_called()
        session.assert_not_called()
        write.assert_not_called()

    def test_cli_scope_parameters_and_mixed_modes_fail(self):
        cases = [['--removal-action', 'purge'], ['--preview-removal', str(self.path), '--check'],
                 ['--preview-removal', str(self.path), '--preview-build', 'main']]
        for args in cases:
            with self.subTest(args=args), patch.object(sys, 'argv', ['migrate.py', *args]), self.assertRaises(ValueError):
                wizard.main()

    def test_home_menu_group_preview_and_back_do_not_execute_removal(self):
        iterator = iter(['14', str(self.path), '1', '1', '2', '2', '2', '0'])
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(c, 'run') as execute, patch.object(c, 'api') as api:
            self.assertIsNone(home.run_home(lambda: None, read=lambda question, default=None: next(iterator)))
        execute.assert_not_called()
        api.assert_not_called()
        self.assertIn('ready_for_backup', output.getvalue())
        self.assertNotIn('private-data-fixture', output.getvalue())

    def test_cancel_non_tty_and_module_packaging(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(removal.run_removal(read=lambda question, default=None: '0'))
        with patch.object(removal.sys.stdin, 'isatty', return_value=False), self.assertRaises(ValueError):
            removal.run_removal()
        for name in ['core/removal.py', 'cli/removal.py']:
            self.assertIn('vps_migration/' + name, LOCAL_FILES)


if __name__ == '__main__':
    unittest.main()
