from support import runtime_root
import contextlib
import copy
import io
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.cli import wizard, build_editor, home
from vps_migration.core import common as c
from vps_migration.core.legacy_plan import convert_legacy_request, restore_legacy_request
from vps_migration.core.catalog import CATALOG, Component, PRESETS, WILDCARD_IPV4
from vps_migration.core.plans import preview_build
from vps_migration.packaging.portable import LOCAL_FILES


class BuildPreviewTests(unittest.TestCase):
    def test_main_keeps_amnezia_both_panels_and_delivery(self):
        plan = preview_build('main')
        ids = {row['id'] for row in plan['components']}
        self.assertTrue({'amnezia-awg', 'amnezia-xray', 'telegram', 'panel-3xui', 'panel-3dp', 'postgres', 'delivery', 'sub-store'} <= ids)
        self.assertTrue(plan['preview_only'])
        self.assertFalse(plan['deployable'])
        self.assertEqual(plan['external_registration'], [])

    def test_full_keeps_standalone_variants_and_reports_hysteria_executor_gap(self):
        plan = preview_build('full')
        ids = {row['id'] for row in plan['components']}
        self.assertTrue({'wireguard', 'openvpn', 'shadowsocks', 'hysteria2', 'selfsteal-hysteria2'} <= ids)
        self.assertTrue(any('Hysteria2' in message for message in plan['warnings']))
        self.assertNotIn('warp', ids)

    def test_dependencies_are_before_dependents_and_emitted_once(self):
        plan = preview_build('custom', ['panel-3dp', 'postgres'])
        ids = [row['id'] for row in plan['components']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertLess(ids.index('postgres'), ids.index('panel-3dp'))
        self.assertLess(ids.index('panel-3xui'), ids.index('panel-3dp'))
        self.assertTrue(next(row for row in plan['components'] if row['id'] == 'docker')['required_by_selection'])

    def test_order_does_not_change_plan_and_input_is_unchanged(self):
        selected = ['wireguard', 'openvpn']
        before = copy.deepcopy(selected)
        first = preview_build('custom', selected)
        self.assertEqual(first, preview_build('custom', list(reversed(selected))))
        self.assertEqual(selected, before)

    def test_bad_selection_is_rejected_without_echoing_input(self):
        cases = [('unknown', None), ('custom', []), ('custom', 'wireguard'),
                 ('custom', ['private-fixture-token']), ('custom', ['wireguard', 'wireguard']),
                 ('main', ['wireguard']), ('custom', [None])]
        for preset, selected in cases:
            with self.subTest(preset=preset), self.assertRaises(ValueError) as caught:
                preview_build(preset, selected)
            self.assertNotIn('private-fixture-token', str(caught.exception))

    def test_unknown_topology_is_rejected(self):
        with self.assertRaises(ValueError):
            preview_build('main', topology='other')

    def test_cycle_missing_dependency_and_removed_component_are_rejected(self):
        catalogs = [{'a': Component('A', ('a',))}, {'a': Component('A', ('b',))},
                    {'a': Component('A', support='removed')}, {'a': Component('A', support='unknown')}]
        for catalog in catalogs:
            with self.subTest(catalog=catalog), self.assertRaises(ValueError):
                preview_build('custom', ['a'], catalog=catalog)

    def test_deprecated_stays_visible_without_claiming_client_evidence(self):
        plan = preview_build('custom', ['a'], catalog={'a': Component('A', support='deprecated')})
        self.assertEqual(plan['components'][0]['support'], 'deprecated')
        self.assertEqual(plan['components'][0]['evidence'], 'not-assessed')

    def test_tcp_udp_same_port_do_not_conflict(self):
        catalog = {'a': Component('A', ports=(('tcp', 8443, WILDCARD_IPV4), ('udp', 8443, WILDCARD_IPV4)))}
        self.assertEqual(len(preview_build('custom', ['a'], catalog=catalog)['bindings']), 3)

    def test_wildcard_and_loopback_conflict_is_detected(self):
        catalog = {'a': Component('A', ports=(('tcp', 2053, WILDCARD_IPV4),)),
                   'b': Component('B', ports=(('tcp', 2053, '127.0.0.1'),))}
        with self.assertRaisesRegex(ValueError, 'Конфликт'):
            preview_build('custom', ['a', 'b'], catalog=catalog)

    def test_known_occupied_port_and_ssh_collision_are_rejected(self):
        occupied = [{'node': 'primary', 'component': 'existing', 'protocol': 'tcp', 'port': 443, 'address': '127.0.0.1'}]
        with self.assertRaisesRegex(ValueError, 'Конфликт'):
            preview_build('main', occupied=occupied)
        with self.assertRaisesRegex(ValueError, 'Конфликт'):
            preview_build('custom', ['a'], catalog={'a': Component('A', ports=(('tcp', 22, WILDCARD_IPV4),))})

    def test_invalid_binding_and_generator_are_rejected(self):
        for occupied in [[{'port': 1}], [{'node': 'primary', 'component': 'x', 'protocol': 'tcp', 'port': True, 'address': WILDCARD_IPV4}], iter(())]:
            with self.subTest(occupied=type(occupied)), self.assertRaises(ValueError):
                preview_build('main', occupied=occupied)

    def test_relay_does_not_forward_loopback_panel_and_has_own_ssh(self):
        plan = preview_build('main', topology='relay')
        self.assertTrue(any(row['node'] == 'relay' and row['component'] == 'ssh' for row in plan['bindings']))
        self.assertFalse(any(row['node'] == 'relay' and row['port'] == 2053 for row in plan['bindings']))
        self.assertTrue(any(row['node'] == 'relay' and row['port'] == 443 for row in plan['bindings']))

    def test_explicit_warp_requires_registration_and_has_no_public_listener(self):
        plan = preview_build('custom', ['warp'])
        self.assertEqual(plan['external_registration'], ['warp'])
        self.assertFalse(any(row['component'] == 'warp' for row in plan['bindings']))

    def test_cli_preview_does_not_prompt_connect_write_or_create_session(self):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['migrate.py', '--preview-build', 'main']), \
             patch.object(wizard, 'Connection') as connect, patch.object(wizard, 'ask') as ask, \
             patch.object(wizard.session, 'Session') as session, patch.object(c, 'write') as write, \
             contextlib.redirect_stdout(output):
            wizard.main()
        self.assertEqual(json.loads(output.getvalue())['preset'], 'main')
        connect.assert_not_called()
        ask.assert_not_called()
        session.assert_not_called()
        write.assert_not_called()

    def test_cli_custom_relay_and_option_conflicts(self):
        cases = [['--preview-build', 'main', '--check'], ['--preview-build', 'main', '--low-memory'],
                 ['--preview-topology', 'relay'], ['--preview-build', 'main', '--resume', 'private.json'],
                 ['--preview-build', 'main', '--options', 'private.json']]
        for arguments in cases:
            with self.subTest(arguments=arguments), patch.object(sys, 'argv', ['migrate.py', *arguments]), self.assertRaises(ValueError):
                wizard.main()
        output = io.StringIO()
        with patch.object(sys, 'argv', ['migrate.py', '--preview-build', 'custom', '--preview-components', 'wireguard', '--preview-topology', 'relay']), contextlib.redirect_stdout(output):
            wizard.main()
        self.assertEqual(json.loads(output.getvalue())['topology'], 'relay')

    def test_catalogue_is_unchanged_by_resolution_and_packaged(self):
        before = copy.deepcopy(CATALOG)
        for preset in PRESETS:
            preview_build(preset)
        self.assertEqual(CATALOG, before)
        for name in ['catalog.py', 'plans.py']:
            self.assertIn('vps_migration/core/' + name, LOCAL_FILES)


class LegacyPlanTests(unittest.TestCase):
    def request(self, **changes):
        return {'mode': 'fresh', 'ip': '8.8.8.8', 'domain': 'example.org',
                'camouflage': 'www.example.org', **changes}

    def test_auxiliary_maintenance_task_is_preserved_without_changing_operation(self):
        for task in ['os', 'cleanup']:
            request = self.request(task=task)
            converted = convert_legacy_request(request)
            self.assertEqual(converted['plan']['operation'], 'fresh')
            self.assertEqual(restore_legacy_request(converted)['task'], task)

    def test_roundtrip_preserves_every_original_value_without_mutation(self):
        original = self.request(task='os', self_steal=True, full_selfsteal=True,
            relay_ip='1.1.1.1', network_profile='filtered', fingerprint='safari',
            ssh_port=2222, ssh_server_port=2222, low_memory=True, email='owner@example.org',
            warp_terms_accepted=False, selfsteal_port=9443, selfsteal_reality_port=9444,
            selfsteal_options={'warp': False, 'tls_port': 9443, 'reality_port': 9444,
                              'xhttp': {'headers': {'X-Test': 'secret-test-value'}, 'path': '/secret-test-path'}},
            reserved_binding_ports=[6659, 1194], extra_tcp_ports=[6659], extra_udp_ports=[1194],
            site_sha256='a' * 64, restore_shared_edge=False, has_selfsteal_http=True, acme_agreed=True)
        before = copy.deepcopy(original)
        converted = convert_legacy_request(original)
        encoded = json.loads(json.dumps(converted))
        self.assertEqual(restore_legacy_request(encoded), before)
        self.assertEqual(original, before)
        converted['private']['request']['email'] = 'another@example.org'
        self.assertEqual(original, before)

    def test_public_plan_never_contains_private_values_or_secret_digest(self):
        original = self.request(email='owner@example.org', selfsteal_options={'xhttp': {'headers': {'X-Test': 'secret-test-value'}}})
        converted = convert_legacy_request(original)
        public = json.dumps(converted['plan'])
        for marker in ['8.8.8.8', 'example.org', 'owner@', 'secret-test-value', converted['private']['sha256']]:
            self.assertNotIn(marker, public)
        self.assertFalse(converted['plan']['deployable'])

    def test_restore_does_not_invent_inventory_and_preserves_mode(self):
        converted = convert_legacy_request(self.request(mode='restore', self_steal=True))
        self.assertEqual(converted['plan']['selection'], {'strategy': 'inventory-required', 'requested_components': []})
        self.assertEqual(restore_legacy_request(converted)['mode'], 'restore')

    def test_default_fresh_and_full_features_match_legacy_flags(self):
        plain = convert_legacy_request(self.request())['plan']
        self.assertIn('hysteria2', plain['selection']['requested_components'])
        self.assertNotIn('delivery', plain['selection']['requested_components'])
        full = convert_legacy_request(self.request(self_steal=True, full_selfsteal=True,
            selfsteal_options={'warp': False, 'reality': False, 'subscriptions': False}))['plan']
        ids = full['selection']['requested_components']
        self.assertIn('selfsteal-xhttp', ids)
        self.assertNotIn('hysteria2', ids)
        self.assertNotIn('warp', ids)
        self.assertNotIn('selfsteal-reality', ids)
        self.assertNotIn('delivery', ids)

    def test_warp_consent_is_not_invented(self):
        plan = convert_legacy_request(self.request(self_steal=True, full_selfsteal=True))['plan']
        self.assertTrue(plan['settings']['effective_features']['warp'])
        self.assertFalse(plan['settings']['warp_consent_recorded'])
        self.assertTrue(any('согласие' in warning for warning in plan['warnings']))

    def test_relay_request_preserves_origin_and_no_inventory_claim(self):
        original = self.request(mode='relay', origin_ip='1.1.1.1', relay_ip='8.8.8.8')
        converted = convert_legacy_request(original)
        self.assertEqual(converted['plan']['topology'], 'relay')
        self.assertEqual(converted['plan']['selection']['strategy'], 'inventory-required')
        self.assertEqual(restore_legacy_request(converted), original)

    def test_omitted_values_are_not_added_to_original_request(self):
        original = self.request()
        self.assertEqual(restore_legacy_request(convert_legacy_request(original)), original)
        self.assertNotIn('network_profile', restore_legacy_request(convert_legacy_request(original)))

    def test_unknown_top_level_and_nested_fields_are_rejected_without_values(self):
        for original in [self.request(unknown='secret-test-value'),
                         self.request(selfsteal_options={'unknown': 'secret-test-value'})]:
            with self.subTest(original=original), self.assertRaises(ValueError) as caught:
                convert_legacy_request(original)
            self.assertNotIn('secret-test-value', str(caught.exception))

    def test_invalid_values_and_ambiguous_ports_are_rejected(self):
        cases = [self.request(task='unknown'), self.request(ip=None), self.request(low_memory=1), self.request(ssh_port=True),
                 self.request(network_profile='unknown'), self.request(extra_tcp_ports=[True]),
                 self.request(full_selfsteal=True), self.request(mode='relay'),
                 self.request(relay_ip='8.8.8.8'), self.request(site_sha256='invalid'),
                 self.request(selfsteal_port=9443, selfsteal_options={'tls_port': 9553})]
        for original in cases:
            with self.subTest(original=original), self.assertRaises(ValueError):
                convert_legacy_request(original)

    def test_bad_json_values_and_oversized_input_are_rejected(self):
        cases = [self.request(email=float('nan')), self.request(email=Path('secret-test-value')),
                 self.request(email=('not', 'json')),
                 self.request(email='x' * (4 * 1024 ** 2))]
        for original in cases:
            with self.subTest(value_type=type(original['email'])), self.assertRaises(ValueError):
                convert_legacy_request(original)

    def test_unsupported_versions_and_changed_plan_or_private_values_fail(self):
        original = convert_legacy_request(self.request())
        cases = []
        for section, key, value in [('plan', 'schema_version', 2), ('plan', 'schema_version', True),
                                    ('plan', 'catalog_version', True), ('private', 'format', 2),
                                    ('plan', 'operation', 'restore'), ('private', 'sha256', 'x')]:
            item = copy.deepcopy(original)
            item[section][key] = value
            cases.append(item)
        item = copy.deepcopy(original)
        item['private']['request']['domain'] = 'changed.example.org'
        cases.append(item)
        for item in cases:
            with self.subTest(item=item), self.assertRaises(ValueError):
                restore_legacy_request(item)

    def test_restore_returns_independent_copy(self):
        envelope = convert_legacy_request(self.request())
        restored = restore_legacy_request(envelope)
        restored['domain'] = 'changed.example.org'
        self.assertEqual(envelope['private']['request']['domain'], 'example.org')

    def test_legacy_cli_prints_only_public_plan_without_session_or_write(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'request.json'
            path.write_text(json.dumps(self.request(email='owner@example.org')), encoding='utf-8')
            output = io.StringIO()
            with patch.object(sys, 'argv', ['migrate.py', '--preview-request', str(path)]), \
                 patch.object(wizard, 'Connection') as connect, patch.object(wizard.session, 'Session') as session, \
                 patch.object(c, 'write') as write, contextlib.redirect_stdout(output):
                wizard.main()
            self.assertEqual(json.loads(output.getvalue())['source'], 'legacy-request')
            self.assertNotIn('owner@example.org', output.getvalue())
            connect.assert_not_called()
            session.assert_not_called()
            write.assert_not_called()

    def test_legacy_cli_rejects_mixed_modes_before_reading_file(self):
        for extra in [['--preview-build', 'main'], ['--resume', 'old.json'], ['--check'], ['--low-memory']]:
            with self.subTest(extra=extra), patch.object(sys, 'argv', ['migrate.py', '--preview-request', 'missing.json', *extra]), self.assertRaisesRegex(ValueError, 'совмещать'):
                wizard.main()

    def test_legacy_cli_hides_path_and_invalid_file_contents(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'secret-test-value.json'
            path.write_text('secret-test-value', encoding='utf-8')
            with patch.object(sys, 'argv', ['migrate.py', '--preview-request', str(path)]), self.assertRaises(ValueError) as caught:
                wizard.main()
            self.assertNotIn('secret-test-value', str(caught.exception))


class BuildEditorTests(unittest.TestCase):
    def command(self, name):
        return str(build_editor.COMPONENT_ORDER.index(name) + 1)

    def run_script(self, answers):
        iterator = iter(answers)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            plan = build_editor.run_editor(read=lambda question, default=None: next(iterator))
        return plan, output.getvalue()

    def test_grouped_menu_covers_catalog_once(self):
        self.assertEqual(set(build_editor.COMPONENT_ORDER), set(CATALOG))
        self.assertEqual(len(build_editor.COMPONENT_ORDER), len(CATALOG))

    def test_switching_preset_preserves_topology_and_custom_preserves_selection(self):
        selection = build_editor.Selection(topology='relay')
        full = build_editor.select_preset(selection, 'full')
        self.assertEqual(full.topology, 'relay')
        custom = build_editor.select_preset(full, 'custom')
        self.assertEqual(custom.requested, full.requested)
        self.assertEqual(selection.preset, 'main')

    def test_multiple_toggles_are_atomic_and_switch_to_custom(self):
        selection = build_editor.Selection()
        changed = build_editor.toggle_components(selection, self.command('wireguard') + ', ' + self.command('openvpn'))
        self.assertEqual(changed.preset, 'custom')
        self.assertTrue({'wireguard', 'openvpn'} <= set(changed.requested))
        self.assertNotIn('wireguard', selection.requested)

    def test_invalid_input_never_changes_selection_or_echoes_values(self):
        selection = build_editor.Selection()
        cases = ['', '999', '1,1', 'secret-test-input', self.command('wireguard') + ',secret-test-input']
        for text in cases:
            with self.subTest(text=text), self.assertRaises(ValueError) as caught:
                build_editor.toggle_components(selection, text)
            self.assertNotIn('secret-test-input', str(caught.exception))
            self.assertEqual(selection, build_editor.Selection())

    def test_dependency_cannot_be_disabled_and_empty_selection_is_rejected(self):
        selection = build_editor.Selection()
        with self.assertRaisesRegex(ValueError, 'зависимость'):
            build_editor.toggle_components(selection, self.command('postgres'))
        only = build_editor.Selection(preset='custom', requested=('wireguard',))
        with self.assertRaises(ValueError):
            build_editor.toggle_components(only, self.command('wireguard'))
        self.assertEqual(only.requested, ('wireguard',))

    def test_preset_topology_and_component_back_keep_state(self):
        plan, text = self.run_script(['1', '2', '2', '2', '3', self.command('warp'), '0', '1', '0', '2', '0', '4'])
        self.assertEqual(plan['preset'], 'custom')
        self.assertEqual(plan['topology'], 'relay')
        self.assertIn('warp', plan['requested'])
        self.assertIn('wireguard', plan['requested'])
        self.assertFalse(plan['deployable'])
        self.assertIn('Установка не запускается', text)

    def test_invalid_component_input_recovers_on_same_page(self):
        plan, text = self.run_script(['3', 'secret-test-input', self.command('wireguard'), '0', '4'])
        self.assertIn('wireguard', plan['requested'])
        self.assertNotIn('secret-test-input', text)
        self.assertIn('Ошибка', text)

    def test_invalid_main_menu_choice_recovers(self):
        plan, text = self.run_script(['unexpected', '4'])
        self.assertEqual(plan['preset'], 'main')
        self.assertIn('Выберите один', text)

    def test_failed_topology_validation_does_not_commit_new_state(self):
        original = build_editor.plan_for
        def validate(selection):
            if selection.topology == 'relay':
                raise ValueError('topology fixture conflict')
            return original(selection)
        with patch.object(build_editor, 'plan_for', side_effect=validate):
            plan, text = self.run_script(['2', '2', '0', '4'])
        self.assertEqual(plan['topology'], 'single')
        self.assertIn('topology fixture conflict', text)

    def test_cancellation_eof_and_interrupt_never_produce_a_plan(self):
        plan, _ = self.run_script(['0'])
        self.assertIsNone(plan)
        for error in [EOFError(), KeyboardInterrupt()]:
            with self.subTest(error=type(error)), contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(build_editor.run_editor(read=lambda question, default=None, error=error: self.raise_error(error)))

    def raise_error(self, error):
        raise error

    def test_non_tty_refuses_before_prompt(self):
        with patch.object(build_editor.sys.stdin, 'isatty', return_value=False), patch.object(build_editor.ui, 'prompt') as prompt:
            with self.assertRaisesRegex(ValueError, 'non-TTY'):
                build_editor.run_editor()
        prompt.assert_not_called()

    def test_cli_editor_does_not_connect_write_or_create_session(self):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['migrate.py', '--configure-build']), \
             patch.object(build_editor.sys.stdin, 'isatty', return_value=True), \
             patch.object(build_editor.ui, 'prompt', return_value='4'), \
             patch.object(wizard, 'Connection') as connect, patch.object(wizard.session, 'Session') as session, \
             patch.object(c, 'write') as write, contextlib.redirect_stdout(output):
            wizard.main()
        self.assertIn('"preview_only": true', output.getvalue())
        connect.assert_not_called()
        session.assert_not_called()
        write.assert_not_called()

    def test_cli_cancel_and_mixed_modes(self):
        with patch.object(sys, 'argv', ['migrate.py', '--configure-build']), \
             patch.object(build_editor, 'run_editor', return_value=None), contextlib.redirect_stdout(io.StringIO()) as output:
            wizard.main()
        self.assertIn('отменён', output.getvalue())
        for arguments in [['--check'], ['--preview-build', 'main'], ['--preview-request', 'private.json'], ['--preview-components', ''], ['--resume', 'old.json']]:
            with self.subTest(arguments=arguments), patch.object(sys, 'argv', ['migrate.py', '--configure-build', *arguments]), self.assertRaises(ValueError):
                wizard.main()

    def test_editor_is_in_portable_package(self):
        self.assertIn('vps_migration/cli/build_editor.py', LOCAL_FILES)


class ExpandedEditorTests(unittest.TestCase):
    def run_script(self, answers):
        iterator = iter(answers)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            plan = build_editor.run_editor(read=lambda question, default=None: next(iterator))
        return plan, output.getvalue()

    def test_catalogue_and_help_lines_fit_console_layout(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            build_editor.show_components(build_editor.Selection())
            build_editor.show_review(build_editor.Selection(), 'Ограничения')
        for line in output.getvalue().splitlines():
            self.assertLessEqual(len(line), home.ui.WIDTH + 2)
        iterator = iter(['11', '0'])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            home.run_home(lambda: None, read=lambda question, default=None: next(iterator))
        for line in output.getvalue().splitlines():
            self.assertLessEqual(len(line), home.ui.WIDTH + 2)

    def test_group_enable_disable_and_required_dependencies_are_visible(self):
        original = build_editor.Selection()
        enabled = build_editor.group_change(original, 'Резервные VPN', True)
        self.assertIn('openvpn', enabled.requested)
        disabled = build_editor.group_change(enabled, 'Резервные VPN', False)
        self.assertNotIn('openvpn', disabled.requested)
        self.assertEqual(original.preset, 'main')
        without_amnezia = build_editor.group_change(original, 'Amnezia', False)
        self.assertNotIn('amnezia-xray', without_amnezia.requested)
        self.assertIn('docker', {row['id'] for row in build_editor.plan_for(without_amnezia)['components']})

    def test_bad_group_and_empty_result_do_not_change_source(self):
        only = build_editor.Selection(preset='custom', requested=('wireguard',))
        for group in ['unknown', 'Резервные VPN']:
            with self.subTest(group=group), self.assertRaises(ValueError):
                build_editor.group_change(only, group, False)
        self.assertEqual(only.requested, ('wireguard',))

    def test_component_details_explain_dependency_and_requirements(self):
        number = str(build_editor.COMPONENT_ORDER.index('postgres') + 1)
        details = build_editor.component_info(build_editor.Selection(), number)
        self.assertIn('panel-3dp', details['required_by'])
        self.assertTrue(details['enabled'])
        self.assertFalse(details['explicit'])
        with self.assertRaises(ValueError):
            build_editor.component_info(build_editor.Selection(), 'unknown')

    def test_filtering_search_and_details_do_not_change_selection(self):
        number = str(build_editor.COMPONENT_ORDER.index('postgres') + 1)
        plan, text = self.run_script(['3', 'g4', 's PostgreSQL', 'f selected', 'i ' + number, 'a', '0', '4'])
        self.assertEqual(plan, build_editor.plan_for(build_editor.Selection()))
        self.assertIn('required_by', text)
        self.assertIn('Нет компонентов', text)

    def test_group_commands_and_undo_restore_previous_selection(self):
        plan, _ = self.run_script(['3', '+g2', 'u', '0', '4'])
        self.assertEqual(plan['preset'], 'main')
        self.assertNotIn('wireguard', plan['requested'])

    def test_reset_can_be_undone_and_topology_is_restored(self):
        plan, _ = self.run_script(['2', '2', 'r', '6', '4'])
        self.assertEqual(plan['topology'], 'relay')

    def test_history_is_bounded_and_noop_is_not_recorded(self):
        selection = build_editor.Selection()
        history: list[build_editor.Selection] = []
        build_editor.remember(selection, selection, history)
        self.assertEqual(history, [])
        for index in range(70):
            candidate = build_editor.replace(selection, topology='relay' if index % 2 == 0 else 'single')
            selection = build_editor.remember(selection, candidate, history)
        self.assertEqual(len(history), 50)

    def test_review_and_help_keep_plan_and_show_limits(self):
        plan, text = self.run_script(['5', '1', '2', '3', '0', '9', '4'])
        self.assertEqual(plan['preset'], 'main')
        self.assertIn('реальные порты сервера не опрашивались', text)
        self.assertIn('Справка', text)

    def test_group_view_keeps_global_component_numbers(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            build_editor.show_components(build_editor.Selection(), group='Резервные VPN')
        text = output.getvalue()
        number = str(build_editor.COMPONENT_ORDER.index('wireguard') + 1)
        self.assertIn(number + '. [ ] WireGuard', text)
        self.assertNotIn('. [x] Amnezia', text)


class HomeNavigationTests(unittest.TestCase):
    def run_script(self, answers, check=None):
        iterator = iter(answers)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = home.run_home(check or (lambda: None), read=lambda question, default=None: next(iterator))
        return result, output.getvalue()

    def test_all_server_operations_route_without_connecting(self):
        for mode in ['1', '2', '3', '4', '5']:
            with self.subTest(mode=mode), patch.object(wizard, 'Connection') as connect, patch.object(c, 'write') as write:
                result, _ = self.run_script([mode])
            self.assertEqual(result['operation'], mode)
            connect.assert_not_called()
            write.assert_not_called()

    def test_local_editor_preview_help_check_and_back_return_home(self):
        checks = []
        result, text = self.run_script(['6', '0', '7', '1', '2', '10', '11', '0'], check=lambda: checks.append(True))
        self.assertIsNone(result)
        self.assertEqual(checks, [True])
        self.assertIn('"topology": "relay"', text)
        self.assertTrue('выборочный deploy не реализован' in ' '.join(text.split()), 'Не показано ограничение выборочного deploy')

    def test_back_from_preview_and_file_sections_has_no_effect(self):
        result, _ = self.run_script(['7', '0', '8', '0', '9', '0', '12', '0', '1'])
        self.assertEqual(result['operation'], '1')
        self.assertIsNone(result['options'])

    def test_legacy_preview_does_not_expose_private_fields(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'request.json'
            request = {'mode': 'fresh', 'ip': '8.8.8.8', 'domain': 'example.org', 'camouflage': 'www.example.org'}
            path.write_text(json.dumps(request), encoding='utf-8')
            result, text = self.run_script(['8', str(path), '0'])
        self.assertIsNone(result)
        self.assertIn('legacy-request', text)
        self.assertNotIn('8.8.8.8', text)
        self.assertNotIn('example.org', text)

    def test_resume_routes_existing_path_without_loading_or_changing_it(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'session.json'
            path.write_text('{}', encoding='utf-8')
            result, _ = self.run_script(['9', str(path)])
            self.assertEqual(result['resume'], path)
            self.assertEqual(path.read_text(encoding='utf-8'), '{}')
            self.assertIsNone(result['operation'])

    def test_advanced_options_and_low_memory_reach_installation(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'options.json'
            path.write_text('{"warp": false}', encoding='utf-8')
            result, _ = self.run_script(['12', '1', str(path), '12', '2', '2'])
            self.assertEqual(result['options'], path)
            self.assertTrue(result['low_memory'])
            self.assertEqual(result['operation'], '2')

    def test_parameters_are_not_silently_ignored_by_backup_or_resume(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'session.json'
            path.write_text('{}', encoding='utf-8')
            result, text = self.run_script(['12', '2', '3', '9', str(path), '12', '3', '9', str(path)])
            self.assertEqual(result['resume'], path)
            self.assertFalse(result['low_memory'])
            self.assertIn('неприменимы', text)

    def test_invalid_files_and_json_never_echo_path_or_contents(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as name:
            path = Path(name) / 'private-fixture-value.json'
            path.write_text('private-fixture-value', encoding='utf-8')
            result, text = self.run_script(['8', str(path), '12', '1', str(path), '0'])
        self.assertIsNone(result)
        self.assertNotIn('private-fixture-value', text)
        self.assertIn('Ошибка', text)

    def test_home_cancel_eof_and_non_tty_have_no_session(self):
        result, _ = self.run_script(['0'])
        self.assertIsNone(result)
        with patch.object(home.sys.stdin, 'isatty', return_value=False), patch.object(home.ui, 'prompt') as prompt:
            with self.assertRaisesRegex(ValueError, 'non-TTY'):
                home.run_home(lambda: None)
            prompt.assert_not_called()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(home.run_home(lambda: None, read=lambda question, default=None: self.eof()))

    def eof(self):
        raise EOFError()

    def test_default_cli_exit_happens_before_session_and_network(self):
        with patch.object(sys, 'argv', ['migrate.py']), patch.object(home, 'run_home', return_value=None), \
             patch.object(wizard.session, 'Session') as session, patch.object(wizard, 'Connection') as connect:
            wizard.main()
        session.assert_not_called()
        connect.assert_not_called()

    def test_default_cli_records_operation_for_resume_without_repeating_home(self):
        created = []
        original = wizard.session.Session
        def create(path):
            state = original(path)
            created.append(state)
            return state
        navigation = {'operation': '1', 'resume': None, 'options': None, 'low_memory': False}
        with patch.object(sys, 'argv', ['migrate.py']), patch.object(home, 'run_home', return_value=navigation), \
             patch.object(wizard.session, 'Session', side_effect=create), patch.object(wizard, 'execute_wizard') as execute, \
             patch.object(c, 'write') as write:
            wizard.main()
        self.assertEqual(created[0].state['operation'], '1')
        execute.assert_called_once()
        write.assert_not_called()

    def test_chosen_operation_skips_legacy_prompt_and_routes_maintenance(self):
        from vps_migration.cli import maintenance
        state = SimpleNamespace(state={'operation': '4'})
        with patch.object(wizard.session, 'ACTIVE', state), patch.object(wizard.shutil, 'which', return_value='fixture-tool'), \
             patch.object(wizard, 'choose_output_directory', return_value=Path('fixture-output')), \
             patch.object(maintenance, 'run') as maintain, patch.object(wizard, 'ask') as ask, \
             contextlib.redirect_stdout(io.StringIO()):
            wizard.execute_wizard(SimpleNamespace(check=False))
        maintain.assert_called_once()
        ask.assert_not_called()

    def test_home_module_is_packaged(self):
        self.assertIn('vps_migration/cli/home.py', LOCAL_FILES)


if __name__ == '__main__':
    unittest.main()
