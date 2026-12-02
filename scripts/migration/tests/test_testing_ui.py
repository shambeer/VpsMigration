from support import runtime_root
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.cli import testing, home
from vps_migration.core import common as c
from vps_migration.packaging import portable


class TestingInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / 'results'

    def process(self, payload, code=0):
        def execute(command, **kwargs):
            kwargs['stdout'].write(payload)
            return SimpleNamespace(returncode=code)
        return execute

    def run_menu(self, answers):
        iterator = iter(answers)
        text = io.StringIO()
        with patch.object(testing, 'result_root', return_value=self.output), contextlib.redirect_stdout(text):
            testing.run_testing(read=lambda question, default=None: next(iterator))
        return text.getvalue()

    def fixture_result(self):
        return {'kind': 'local', 'module': None, 'status': 'passed', 'exit_code': 0, 'seconds': 1, 'run_id': 'a' * 32}

    def test_all_local_test_modules_are_selectable_and_packaged(self):
        expected = sorted(path.relative_to(testing.ROOT).as_posix() for directory in ['scripts/migration/tests', 'scripts/qa']
                          for path in (testing.ROOT / directory).glob('test_*.py'))
        self.assertEqual(sorted(testing.test_modules()), expected)
        self.assertTrue(set(expected) <= set(portable.FILES))

    def test_package_uses_the_audited_source_snapshot(self):
        sys.path.insert(0, str(testing.ROOT / 'scripts/qa'))
        import audit
        from vps_migration.packaging.build import build
        sources = audit.public_sources()
        sources['README.md'] += '\nAudited snapshot fixture.\n'
        destination = self.output / 'package'
        with patch.object(audit, 'public_sources', return_value=sources):
            build(destination)
        with zipfile.ZipFile(destination / 'vps-migration.pyz') as package:
            self.assertEqual(package.read('payload/README.md'), sources['README.md'].encode('utf-8'))

    def test_commands_use_allowlisted_groups_without_server_or_publication(self):
        for kind in testing.SUITES:
            with self.subTest(kind=kind):
                command = testing.command_for(kind, allow_network=True)
                self.assertEqual(command[0], sys.executable)
                self.assertNotIn('--publish', command)
                self.assertNotIn('--allow-server', command)
                self.assertNotIn('--approve', command)

    def test_unknown_module_and_network_without_consent_are_rejected(self):
        for kind, module in [('unknown', None), ('module', '../../private.py'), ('local', 'test.py')]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                testing.command_for(kind, module)
        with self.assertRaisesRegex(ValueError, 'согласия'):
            testing.command_for('dependencies')
        command = testing.command_for('dependencies', allow_network=True)
        self.assertIn('--allow-network', command)
        self.assertIn('--audit-environment', command)

    def test_success_and_private_output_are_saved_without_echoing_log(self):
        payload = b'private-fixture-output\n{"success": true}\n'
        with patch.object(testing.subprocess, 'run', side_effect=self.process(payload)) as execute:
            result = testing.run_suite('local', output=self.output)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(testing.read_last(self.output), result)
        self.assertEqual((self.output / result['run_id'] / 'console.log').read_bytes(), payload)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            testing.show_result(result, self.output)
        self.assertNotIn('private-fixture-output', captured.getvalue())
        execute.assert_called_once()
        self.assertEqual(execute.call_args.kwargs['stdin'], subprocess.DEVNULL)

    def test_json_failure_and_missing_json_cannot_be_success(self):
        for payload, code, status in [(b'{"success": false}', 0, 'failed'), (b'invalid', 0, 'error'),
                                      (b'{"success": false}', 1, 'failed'),
                                      (b'{"success": false, "problems": [{"status": "blocked"}]}', 1, 'blocked'), (b'{"success": true}', 1, 'failed')]:
            with self.subTest(payload=payload), patch.object(testing.subprocess, 'run', side_effect=self.process(payload, code)):
                self.assertEqual(testing.run_suite('docs', output=self.output)['status'], status)

    def test_empty_unittest_discovery_is_not_success(self):
        module = testing.test_modules()[0]
        with patch.object(testing.subprocess, 'run', side_effect=self.process(b'Ran 0 tests in 0s\nOK')):
            result = testing.run_suite('module', module, output=self.output)
        self.assertEqual(result['status'], 'error')

    def test_timeout_launch_error_interrupt_and_no_replay(self):
        cases = [(subprocess.TimeoutExpired(['private-fixture-command'], 1), 'timeout'),
                 (OSError('private-fixture-command'), 'error'), (KeyboardInterrupt(), 'cancelled')]
        for error, status in cases:
            with self.subTest(status=status), patch.object(testing.subprocess, 'run', side_effect=error) as execute:
                result = testing.run_suite('local', output=self.output)
            self.assertEqual(result['status'], status)
            self.assertNotIn('private-fixture-command', json.dumps(result))
            execute.assert_called_once()

    def test_output_inside_program_is_refused_before_execution(self):
        with patch.object(testing.subprocess, 'run') as execute, self.assertRaises(ValueError):
            testing.run_suite('local', output=testing.ROOT / 'not-a-real-report')
        execute.assert_not_called()

    def test_last_result_rejects_bad_schema_and_path_traversal(self):
        self.output.mkdir()
        values = [{'secret': 'private-fixture-output'}, {**self.fixture_result(), 'run_id': '../secret'},
                  {**self.fixture_result(), 'seconds': float('nan')}, {**self.fixture_result(), 'exit_code': True}]
        for value in values:
            c.write(self.output / 'last-result.json', value)
            self.assertIsNone(testing.read_last(self.output))

    def test_all_suite_menu_choices_route_without_actual_execution(self):
        for number, kind in [('1', 'local'), ('2', 'quick'), ('3', 'docs'), ('4', 'smoke'),
                             ('6', 'lint'), ('7', 'security'), ('8', 'offline')]:
            with self.subTest(kind=kind), patch.object(testing, 'run_suite', return_value=self.fixture_result()) as run:
                self.run_menu([number, '0'])
            self.assertEqual(run.call_args.args[0], kind)
            self.assertFalse(run.call_args.args[2])

    def test_module_menu_selects_known_module(self):
        with patch.object(testing, 'run_suite', return_value=self.fixture_result()) as run:
            self.run_menu(['5', '1', '0'])
        self.assertEqual(run.call_args.args[:2], ('module', testing.test_modules()[0]))

    def test_network_menu_requires_explicit_audit_token(self):
        with patch.object(testing, 'run_suite', return_value=self.fixture_result()) as run:
            self.run_menu(['9', '0', '0'])
            run.assert_not_called()
            self.run_menu(['9', 'AUDIT', '0'])
        self.assertEqual(run.call_args.args[:3], ('dependencies', None, True))

    def test_report_and_server_info_do_not_run_tests(self):
        with patch.object(testing, 'run_suite') as run:
            text = self.run_menu(['10', '11', '0'])
        run.assert_not_called()
        self.assertIn('пока не подключён', ' '.join(text.split()))

    def test_home_testing_section_returns_without_session_or_network(self):
        iterator = iter(['13', '0', '0'])
        with patch.object(testing, 'result_root', return_value=self.output), \
             contextlib.redirect_stdout(io.StringIO()), patch.object(testing, 'run_suite') as run:
            self.assertIsNone(home.run_home(lambda: None, read=lambda question, default=None: next(iterator)))
        run.assert_not_called()

    def test_cancel_eof_and_non_tty_have_no_execution(self):
        with patch.object(testing, 'run_suite') as run:
            self.run_menu(['0'])
            with patch.object(testing.sys.stdin, 'isatty', return_value=False), self.assertRaises(ValueError):
                testing.run_testing()
            with contextlib.redirect_stdout(io.StringIO()):
                testing.run_testing(read=lambda question, default=None: self.eof())
        run.assert_not_called()

    def eof(self):
        raise EOFError()


if __name__ == '__main__':
    unittest.main()
