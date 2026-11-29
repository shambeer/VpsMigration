from typing import Any
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import audit
import test_contracts

runner = test_contracts.runner


class ResultIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.steps = [{'id': 'check', 'group': 'local', 'kind': 'local', 'command': [sys.executable]}]

    def rejected(self, previous):
        with patch.object(runner, 'run_step') as execute, self.assertRaises(ValueError):
            runner.execute(self.steps, self.directory, previous=previous)
        execute.assert_not_called()

    def test_non_object_report_is_rejected(self):
        self.rejected([])

    def test_results_must_be_a_list(self):
        self.rejected({'results': {}})

    def test_non_object_row_is_rejected(self):
        self.rejected({'results': ['broken']})

    def test_unknown_status_is_rejected(self):
        self.rejected({'results': [{'id': 'check', 'status': 'success'}]})

    def test_missing_id_is_rejected(self):
        self.rejected({'results': [{'status': 'passed'}]})

    def test_duplicate_results_cannot_hide_an_error(self):
        self.rejected({'results': [{'id': 'check', 'status': 'failed'}, {'id': 'check', 'status': 'passed'}]})

    def test_extra_results_are_rejected(self):
        previous = {'plan_sha256': runner.signature(self.steps),
                    'results': [{'id': 'check', 'status': 'passed'}, {'id': 'extra', 'status': 'passed'}]}
        self.rejected(previous)

    def test_approval_for_another_step_does_not_allow_mutation(self):
        self.steps[0]['kind'] = 'mutating'
        with patch.object(runner, 'run_step') as execute:
            result = runner.execute(self.steps, self.directory, approved=['another'])
        self.assertEqual(result['blocked'], 1)
        execute.assert_not_called()

    def test_failed_dependency_blocks_even_approved_mutation(self):
        steps = [self.steps[0], {'id': 'change', 'kind': 'mutating', 'group': 'local',
                 'command': [sys.executable], 'depends_on': ['check']}]
        with patch.object(runner, 'run_step', return_value={'id': 'check', 'status': 'failed'}) as execute:
            result = runner.execute(steps, self.directory, approved=['change'])
        self.assertEqual(result['results'][1]['reason'], 'dependency_failed')
        self.assertEqual(execute.call_count, 1)


class ExtendedPublicAuditTests(unittest.TestCase):
    def test_windows_absolute_public_path_is_rejected(self):
        self.assertEqual(audit.privacy_findings({'C:/data/key.txt': ''})[0]['rule'], 'private_path')

    def test_backslash_private_path_is_rejected(self):
        name = 'private-vpn' + chr(92) + 'key.txt'
        self.assertEqual(audit.privacy_findings({name: ''})[0]['rule'], 'private_path')

    def test_encrypted_private_key_header_is_rejected(self):
        header = '-----BEGIN ' + 'ENCRYPTED PRIVATE KEY-----'
        self.assertEqual(audit.privacy_findings({'README.md': header})[0]['rule'], 'private_key')

    def test_openai_token_is_not_echoed(self):
        token = 'sk-proj-' + 'x' * 30
        findings = audit.privacy_findings({'README.md': token})
        self.assertEqual(findings[0]['rule'], 'openai_token')
        self.assertNotIn(token, json.dumps(findings))

    def test_unix_user_home_is_rejected(self):
        path = '/home/' + 'fixtureperson/config'
        self.assertEqual(audit.privacy_findings({'README.md': path})[0]['rule'], 'unix_home')

    def test_link_with_query_keeps_the_correct_file(self):
        sources = {'README.md': '[Guide](docs/a.md?plain=1#section)', 'docs/a.md': '# Section'}
        self.assertEqual(audit.markdown_findings(sources), [])

    def test_encoded_hash_is_part_of_the_filename(self):
        sources = {'README.md': '[Guide](docs/a%23b.md)', 'docs/a#b.md': '# Guide'}
        self.assertEqual(audit.markdown_findings(sources), [])

    def test_encoded_escape_is_rejected(self):
        findings = audit.markdown_findings({'README.md': '[Bad](%2e%2e/private.md)'})
        self.assertEqual(findings[0]['rule'], 'missing_link_target')

    def test_unicode_anchor_decodes_correctly(self):
        sources = {'README.md': '# Начало\n[Go](#%D0%BD%D0%B0%D1%87%D0%B0%D0%BB%D0%BE)'}
        self.assertEqual(audit.markdown_findings(sources), [])


class ReleasePreflightTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.directory = self.root / 'dist/migration'
        self.directory.mkdir(parents=True)
        location = Path(__file__).resolve().parents[1] / 'release'
        with patch.object(sys, 'path', [str(location), *sys.path]):
            spec = importlib.util.spec_from_file_location('release_preflight', location / 'publish.py')
            if spec is None or spec.loader is None:
                raise RuntimeError('Test module loader unavailable')
            self.publisher = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.publisher)
        package = b'nonsecret-package-fixture'
        self.digest = hashlib.sha256(package).hexdigest()
        self.release: dict[str, Any] = {'repository': 'shambeer/VpsMigration', 'sha256': self.digest,
                        'release_assets': ['vps-migration.pyz', 'vps-migration.pyz.sha256', 'run.sh', 'run.ps1']}
        (self.directory / 'vps-migration.pyz').write_bytes(package)
        (self.directory / 'vps-migration.pyz.sha256').write_text(self.digest + '  vps-migration.pyz')
        for name in ['run.sh', 'run.ps1']:
            (self.directory / name).write_text('fixture ' + self.digest)
        self.save_manifest()

    def save_manifest(self):
        (self.directory / 'release.json').write_text(json.dumps(self.release), encoding='utf-8')

    def invoke(self):
        with patch.object(self.publisher, 'ROOT', self.root), patch.object(self.publisher, 'public_sources', return_value={}), \
             patch.object(sys, 'argv', ['publish.py']), patch.object(self.publisher, 'credentials') as credentials, \
             patch.object(self.publisher, 'api') as network, contextlib.redirect_stdout(io.StringIO()) as output:
            try:
                self.publisher.main()
            finally:
                credentials.assert_not_called()
                network.assert_not_called()
        return json.loads(output.getvalue())

    def test_valid_dry_run_needs_no_credentials_or_network(self):
        self.assertEqual(self.invoke()['repository'], self.release['repository'])

    def test_wrong_repository_is_rejected_before_authentication(self):
        self.release['repository'] = 'someone/another'
        self.save_manifest()
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_tampered_package_is_rejected_before_authentication(self):
        (self.directory / 'vps-migration.pyz').write_bytes(b'tampered')
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_unexpected_asset_list_is_rejected(self):
        self.release['release_assets'].append('private-backup.tar')
        self.save_manifest()
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_missing_launcher_is_rejected(self):
        (self.directory / 'run.sh').unlink()
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_wrong_checksum_file_is_rejected(self):
        (self.directory / 'vps-migration.pyz.sha256').write_text('0' * 64)
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_empty_checksum_file_is_rejected(self):
        (self.directory / 'vps-migration.pyz.sha256').write_text('')
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_launcher_with_old_hash_is_rejected(self):
        (self.directory / 'run.ps1').write_text('fixture ' + '0' * 64)
        with self.assertRaises(RuntimeError):
            self.invoke()


if __name__ == '__main__':
    unittest.main()
