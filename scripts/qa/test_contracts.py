import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import audit


spec = importlib.util.spec_from_file_location('qa_contract_runner', Path(__file__).with_name('run.py'))
if spec is None or spec.loader is None:
    raise RuntimeError('Test module loader unavailable')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
if runner.__file__ is None:
    raise RuntimeError('Runner path unavailable')
RUNNER_PATH = Path(runner.__file__)


class DocumentationTests(unittest.TestCase):
    def test_public_documents_and_source_paths_are_clean(self):
        result = audit.audit(audit.public_sources())
        self.assertEqual(result['findings'], [])

    def test_every_test_module_has_a_documented_purpose(self):
        sources = audit.public_sources()
        matrix = sources['docs/check-matrix.md']
        for name in sources:
            path = Path(name)
            if path.name.startswith('test_') and path.suffix == '.py':
                relative = '../' + name
                with self.subTest(module=name):
                    self.assertTrue('](' + relative + ')' in matrix, 'Модуль отсутствует в матрице: ' + name)

    def test_docs_group_exercises_documentation_regressions(self):
        steps = [step for step in runner.built_in_steps() if step['group'] == 'docs']
        self.assertTrue(any('test_contracts.py' in step['command'] for step in steps))
        self.assertTrue(all(step['kind'] == 'local' for step in steps))

    def test_all_discovered_test_modules_are_published(self):
        sources = audit.public_sources()
        for directory in ['scripts/qa', 'scripts/migration/tests']:
            for path in (audit.ROOT / directory).glob('test_*.py'):
                with self.subTest(module=path.name):
                    self.assertIn(path.relative_to(audit.ROOT).as_posix(), sources)

    def test_missing_target_is_reported(self):
        result = audit.markdown_findings({'README.md': '[Manual](docs/missing.md)'})
        self.assertEqual(result[0]['rule'], 'missing_link_target')

    def test_relative_parent_and_unicode_anchor_work(self):
        sources = {'docs/index.md': '[Intro](../README.md#начало)', 'README.md': '# Начало'}
        self.assertEqual(audit.markdown_findings(sources), [])

    def test_missing_anchor_is_reported(self):
        result = audit.markdown_findings({'README.md': '# Start\n[Link](#missing)'})
        self.assertEqual(result[0]['rule'], 'missing_anchor')

    def test_headings_inside_code_do_not_create_anchors(self):
        self.assertEqual(audit.heading_ids('```bash\n# hidden\n```\n# Visible'), {'visible'})

    def test_duplicate_headings_receive_suffixes(self):
        self.assertEqual(audit.heading_ids('# Start\n# Start'), {'start', 'start-1'})

    def test_external_links_are_not_requested(self):
        self.assertEqual(audit.markdown_findings({'README.md': '[Site](https://example.org/)'}), [])

    def test_encoded_paths_work_and_escape_is_rejected(self):
        sources = {'README.md': '[Good](docs/a%20b.md)\n[Bad](../outside.md)', 'docs/a b.md': '# Manual'}
        findings = audit.markdown_findings(sources)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['target'], '../outside.md')


class PrivacyTests(unittest.TestCase):
    def test_private_root_and_personal_exports_cannot_be_published(self):
        for name in ['.private-root', '.mcp.json', 'private-vpn/profile.json', '../key.txt', 'session.json']:
            with self.subTest(name=name):
                self.assertTrue(audit.privacy_findings({name: 'placeholder'}))

    def test_key_detection_never_returns_key_content(self):
        content = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----' + '\nconfidential-test-value'
        result = audit.privacy_findings({'README.md': content})
        self.assertEqual(result, [{'file': 'README.md', 'rule': 'private_key'}])
        self.assertNotIn('confidential-test-value', json.dumps(result))

    def test_tokens_are_reported_without_their_value(self):
        token = 'ghp_' + 'x' * 36
        result = audit.privacy_findings({'README.md': token})
        self.assertEqual(result[0]['rule'], 'github_token')
        self.assertNotIn(token, json.dumps(result))

    def test_machine_path_and_fingerprint_are_rejected(self):
        machine = 'C:' + chr(92) + 'Users' + chr(92) + 'sampleperson'
        fingerprint = 'SHA256:' + 'A' * 43
        findings = audit.privacy_findings({'README.md': machine + '\n' + fingerprint})
        self.assertEqual({row['rule'] for row in findings}, {'machine_path', 'ssh_fingerprint'})

    def test_generic_examples_and_public_addresses_are_allowed(self):
        self.assertEqual(audit.privacy_findings({'README.md': '/path/to/config.json https://example.org'}), [])


class RunnerContractTests(unittest.TestCase):
    def step(self, **changes):
        return {'id': 'probe', 'kind': 'local', 'group': 'local', 'command': [sys.executable], **changes}

    def test_invalid_plans_are_rejected_before_execution(self):
        cases = [[], [None], [self.step(id='../escape')], [self.step(), self.step()],
                 [self.step(kind='unknown')], [self.step(command='shell text')],
                 [self.step(timeout=True)], [self.step(timeout=0)], [self.step(depends_on=['later'])]]
        for steps in cases:
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                runner.validate_steps(steps)

    def test_approval_cannot_be_reused_from_failed_only_report(self):
        steps = [self.step(kind='mutating')]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            first = runner.execute(steps, directory)
            with patch.object(runner, 'run_step') as execute:
                second = runner.execute(steps, directory, previous=first)
            self.assertEqual(second['blocked'], 1)
            execute.assert_not_called()

    def test_allow_server_does_not_authorize_publication(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, 'run_step') as execute:
            result = runner.execute([self.step(kind='publish')], Path(temporary), allow_server=True)
            self.assertEqual(result['blocked'], 1)
            execute.assert_not_called()

    def test_incomplete_previous_report_is_rejected(self):
        steps = [self.step()]
        previous = {'plan_sha256': runner.signature(steps), 'results': []}
        with tempfile.TemporaryDirectory() as temporary, self.assertRaises(ValueError):
            runner.execute(steps, Path(temporary), previous=previous)

    def test_completed_report_does_not_reexecute_commands(self):
        steps = [self.step()]
        previous = {'plan_sha256': runner.signature(steps), 'results': [{'id': 'probe', 'status': 'passed'}]}
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, 'run_step') as execute:
            result = runner.execute(steps, Path(temporary), previous=previous)
            self.assertEqual((result['executed'], result['reused']), (0, 1))
            execute.assert_not_called()

    def test_document_change_invalidates_previous_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = root / 'README.md'
            document.write_text('first', encoding='utf-8')
            with patch.object(runner, 'ROOT', root):
                before = runner.signature([])
                document.write_text('second', encoding='utf-8')
                self.assertNotEqual(before, runner.signature([]))

    def test_nonzero_exit_is_captured_without_dumping_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = runner.run_step(self.step(command=[sys.executable, '-c',
                                     'print("sensitive-fixture"); raise SystemExit(7)']), Path(temporary))
            self.assertEqual(record['exit_code'], 7)
            self.assertEqual(record['status'], 'failed')
            self.assertNotIn('sensitive-fixture', json.dumps(record))
            self.assertIn('sensitive-fixture', Path(record['log']).read_text())

    def test_missing_program_has_short_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = str(Path(temporary) / 'nonexistent-executable')
            result = runner.run_step(self.step(command=[path]), Path(temporary))
            self.assertEqual(result['reason'], 'launch_error')

    def test_cli_emits_single_json_and_keeps_command_output_private(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            plan = directory / 'plan.json'
            plan.write_text(json.dumps({'steps': [self.step(command=[sys.executable, '-c',
                            'print("private-fixture"); raise SystemExit(9)'])]}), encoding='utf-8')
            process = subprocess.run([sys.executable, str(RUNNER_PATH), '--plan', str(plan),
                                     '--output', str(directory / 'logs')], capture_output=True, text=True)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(len(process.stdout.splitlines()), 1)
            result = json.loads(process.stdout)
            self.assertEqual(result['failed'], 1)
            self.assertEqual(result['problems'][0]['id'], 'probe')
            self.assertEqual(result['problems'][0]['exit_code'], 9)
            self.assertNotIn('private-fixture', process.stdout + process.stderr)

    def test_cli_rejects_malformed_json_without_traceback(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan = Path(temporary) / 'plan.json'
            plan.write_text('{broken', encoding='utf-8')
            process = subprocess.run([sys.executable, str(RUNNER_PATH), '--plan', str(plan)],
                                     capture_output=True, text=True)
            self.assertEqual(process.returncode, 2)
            self.assertFalse(json.loads(process.stdout)['success'])
            self.assertNotIn('Traceback', process.stdout + process.stderr)


if __name__ == '__main__':
    unittest.main()
