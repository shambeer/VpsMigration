from support import runtime_root
import copy
import errno
import os
from typing import Any
import json
import tarfile
from pathlib import Path
import platform
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.core import common as c
from vps_migration.server import snapshot


class SnapshotValidationTests(unittest.TestCase):
    def manifest(self) -> dict[str, Any]:
        names = ['amnezia-awg2', 'amnezia-xray', 'amnezia-telemt', '3x-ui',
                 '3dp-postgres', '3dp-backend', '3dp-frontend']
        return {'format': 1, 'architecture': platform.machine(), 'required_unpacked_bytes': 1,
                'source_ip': '8.8.8.8', 'source_domain': 'old.example.org',
                'containers': [{'Name': '/' + name, 'Config': {}, 'HostConfig': {'NetworkMode': 'bridge', 'RestartPolicy': {'Name': 'always'}},
                                'Mounts': [], 'NetworkSettings': {'Networks': {'bridge': {}}}} for name in names],
                'snapshot_images': {name: 'image-' + name for name in names},
                'volumes': {}, 'networks': {}, 'host_roots': ['/opt/vpn']}

    def test_invalid_nested_container_fields_stop_before_creation(self):
        cases = [('Config', 'Env', ['no-separator']), ('Config', 'ExposedPorts', []),
                 ('HostConfig', 'NetworkMode', None), ('HostConfig', 'PortBindings', []), ('HostConfig', 'RestartPolicy', {}),
                 ('HostConfig', 'PortBindings', {'443/tcp': [{'HostPort': 'bad'}]}),
                 ('NetworkSettings', 'Networks', {'bridge': {'Aliases': [5]}}),
                 ('NetworkSettings', 'Networks', {'bridge': {'IPAddress': 0}})]
        for section, key, value in cases:
            manifest = self.manifest()
            manifest['containers'][1][section][key] = value
            with self.subTest(section=section, key=key), patch.object(c, 'api') as api:
                with self.assertRaises((RuntimeError, ValueError)):
                    snapshot.validate_manifest(manifest)
                with self.assertRaises((RuntimeError, ValueError)):
                    snapshot.restore_containers(manifest, {'ip': '1.1.1.1', 'domain': 'new.example.org'})
                api.assert_not_called()

    def test_bad_mounts_stop_before_creation(self):
        for mount in [None, {'Type': 'bind', 'Source': '/opt/vpn', 'Destination': '../escape', 'RW': True},
                      {'Type': 'volume', 'Name': '../escape', 'Destination': '/data', 'RW': True},
                      {'Type': 'bind', 'Source': 'relative', 'Destination': '/data', 'RW': True}]:
            manifest = self.manifest()
            manifest['containers'][1]['Mounts'] = [mount]
            with self.subTest(mount=mount), patch.object(c, 'api') as api:
                with self.assertRaises(RuntimeError):
                    snapshot.restore_containers(manifest, {})
                api.assert_not_called()

    def test_host_archive_links_are_confined_to_declared_roots(self):
        cases = [('opt/vpn/link', '../../etc/passwd', tarfile.SYMTYPE, False),
                 ('opt/vpn/link', 'etc/passwd', tarfile.LNKTYPE, False),
                 ('opt/vpn/link', 'opt/vpn/data', tarfile.LNKTYPE, True),
                 ('etc/letsencrypt/live/a/cert.pem', '../../archive/a/cert1.pem', tarfile.SYMTYPE, True)]
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            for index, (name, destination, kind, allowed) in enumerate(cases):
                archive = Path(temporary) / (str(index) + '.tar')
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = destination
                with tarfile.open(archive, 'w') as output:
                    output.addfile(member)
                with self.subTest(destination=destination):
                    if allowed:
                        snapshot.validate_host_archive(archive, ['/opt/vpn', '/etc/letsencrypt'])
                    else:
                        with self.assertRaises(RuntimeError):
                            snapshot.validate_host_archive(archive, ['/opt/vpn'])

    def test_partial_container_creation_records_ids_and_blocks_replay(self):
        manifest = self.manifest()
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            job = Path(temporary).resolve()
            request = {'ip': '1.1.1.1', 'domain': 'new.example.org'}
            with patch.object(c, 'api', side_effect=[{'Id': 'created-first'}, RuntimeError('lost response')]):
                with self.assertRaisesRegex(RuntimeError, 'lost response'):
                    snapshot.restore_containers(manifest, request, job)
            progress = json.loads((job / 'container-restore-progress.json').read_text())
            self.assertEqual(progress['created'], [{'name': 'amnezia-awg2', 'id': 'created-first'}])
            self.assertEqual(progress['stage'], 'create-container:amnezia-xray')
            self.assertFalse(progress['complete'])
            with patch.object(c, 'api') as api:
                with self.assertRaisesRegex(RuntimeError, 'уже начиналось'):
                    snapshot.restore_containers(manifest, request, job)
                api.assert_not_called()

    def test_null_optional_docker_fields_are_normalized(self):
        manifest = self.manifest()
        manifest['containers'] = manifest['containers'][:1]
        manifest['containers'][0]['Config'] = {'Env': None, 'ExposedPorts': None}
        with patch.object(c, 'api', return_value={'Id': 'one'}) as api:
            snapshot.restore_containers(manifest, {'ip': '1.1.1.1', 'domain': 'new.example.org'})
        payload = api.call_args.args[2]
        self.assertEqual(payload['Env'], [])
        self.assertEqual(payload['ExposedPorts'], {})

    def test_volume_archive_links_cannot_escape_volume_root(self):
        cases = [('data/link', '../../outside', tarfile.SYMTYPE, False),
                 ('data/link', '../outside', tarfile.LNKTYPE, False),
                 ('data/link', '/etc/passwd', tarfile.SYMTYPE, False),
                 ('data/link', '../wal', tarfile.SYMTYPE, True),
                 ('data/link', 'data/value', tarfile.LNKTYPE, True)]
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            for index, (name, destination, kind, allowed) in enumerate(cases):
                archive = Path(temporary) / (str(index) + '.tar')
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = destination
                with tarfile.open(archive, 'w') as output:
                    output.addfile(member)
                with self.subTest(destination=destination):
                    if allowed:
                        snapshot.validate_host_archive(archive, ['/'])
                    else:
                        with self.assertRaises(RuntimeError):
                            snapshot.validate_host_archive(archive, ['/'])

    def test_valid_manifest_is_accepted_without_docker(self):
        with patch.object(c, 'api') as api:
            snapshot.validate_manifest(self.manifest())
        api.assert_not_called()

    def test_corrupt_fields_are_rejected_before_docker(self):
        cases: list[Any] = [None, [], {}, {'format': True}, {'required_unpacked_bytes': -1},
                 {'required_unpacked_bytes': True}, {'required_unpacked_bytes': '1'},
                 {'containers': [None]}, {'containers': []}, {'volumes': {'../escape': {}}},
                 {'networks': {'bad': {}}}, {'host_roots': ['/root/.ssh/key']},
                 {'host_roots': ['/opt/vpn', '/opt/vpn/config']},
                 {'host_roots': ['/opt/vpn', '/opt//vpn']}, {'host_roots': 'wrong'},
                 {'snapshot_images': {}}, {'source_ip': 'bad-address'}, {'source_domain': None}]
        for changes in cases:
            candidate = self.manifest()
            if isinstance(changes, dict):
                candidate.update(changes)
                if not changes:
                    candidate = {}
            else:
                candidate = changes
            with self.subTest(changes=changes), patch.object(c, 'api') as api:
                with self.assertRaises(RuntimeError):
                    snapshot.validate_manifest(candidate)
                api.assert_not_called()

    def test_duplicate_container_is_rejected(self):
        manifest = self.manifest()
        manifest['containers'].append(copy.deepcopy(manifest['containers'][0]))
        with self.assertRaises(RuntimeError):
            snapshot.validate_manifest(manifest)

    def test_symlink_ancestor_is_rejected_without_following_it(self):
        target = MagicMock()
        parent = MagicMock()
        target.is_symlink.return_value = False
        target.is_junction.return_value = False
        target.parents = [parent]
        parent.is_symlink.return_value = True
        with self.assertRaisesRegex(RuntimeError, 'Ссылка'):
            snapshot.reject_restore_links(target)

    def test_real_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            root = Path(temporary).resolve()
            (root / 'outside').mkdir()
            try:
                (root / 'link').symlink_to(root / 'outside', target_is_directory=True)
            except OSError:
                self.skipTest('Directory symlinks unavailable')
            with self.assertRaisesRegex(RuntimeError, 'Ссылка'):
                snapshot.reject_restore_links(root / 'link' / 'new')
            self.assertFalse((root / 'outside/new').exists())

    def test_missing_host_payload_rejects_before_docker_changes(self):
        manifest = {'volumes': {}, 'networks': {}, 'host_roots': ['/opt/missing-vpn']}
        target = MagicMock()
        target.is_absolute.return_value = True
        target.parts = ('/', 'opt', 'missing-vpn')
        target.is_relative_to.side_effect = lambda base: str(base).replace('\\', '/').endswith('/opt')
        actual_path = Path
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            job = Path(temporary).resolve()
            with patch.object(snapshot, 'load_bundle', return_value=(job, manifest)), \
                 patch.object(snapshot, 'Path', side_effect=lambda value: target if value == '/opt/missing-vpn' else actual_path(value)), \
                 patch.object(snapshot, 'reject_restore_links'), \
                 patch.object(snapshot, 'validate_host_archive'), patch.object(c, 'safe_extract'), \
                 patch.object(c, 'api', side_effect=[{'Volumes': []}, []]) as api, \
                 patch.object(c, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'В архиве отсутствует'):
                    snapshot.restore(job / 'bundle', job)
            run.assert_not_called()
            self.assertEqual(api.call_count, 2)
            self.assertFalse((job / 'restore-progress.json').exists())


    def test_move_completed_before_journal_failure_requires_filesystem_reconciliation(self):
        self.check_host_transfer_boundary('after-move')

    def test_final_journal_failure_preserves_completed_paths_without_false_success(self):
        self.check_host_transfer_boundary('final-journal')

    def test_cross_device_copy_failure_preserves_source_and_partial_destination(self):
        self.check_host_transfer_boundary('partial-copy')

    def check_host_transfer_boundary(self, failure):
        manifest = {'volumes': {}, 'networks': {}, 'host_roots': ['/opt/restore-first']}
        actual_path = Path
        actual_write = c.write
        actual_move = snapshot.shutil.move
        actual_rename = os.rename
        actual_copytree = snapshot.shutil.copytree
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            job = Path(temporary).resolve()
            source = job / 'host-stage/opt/restore-first'
            source.mkdir(parents=True)
            (source / 'payload.txt').write_text('preserved payload', encoding='utf-8')
            destination = job / 'restored'
            target = MagicMock()
            target.configure_mock(**{'__str__.return_value': str(destination)})
            target.is_absolute.return_value = True
            target.parts = ('/', 'opt', 'restore-first')
            target.is_relative_to.side_effect = lambda base: str(base).replace('\\', '/').endswith('/opt')
            target.exists.return_value = False
            def write(path, value):
                fail_after_move = failure == 'after-move' and value.get('stage') == 'host-path-restored:/opt/restore-first'
                fail_final = failure == 'final-journal' and value.get('stage') == 'complete'
                if fail_after_move or fail_final:
                    raise OSError('journal unavailable after move')
                actual_write(path, value)
            def rename(source_path, target_path):
                if failure == 'partial-copy':
                    raise OSError(errno.EXDEV, 'cross-device fixture')
                return actual_rename(source_path, target_path)
            def copytree(source_path, target_path, **kwargs):
                if failure == 'partial-copy':
                    actual_path(target_path).mkdir()
                    (actual_path(target_path) / 'payload.txt').write_text('partial', encoding='utf-8')
                    raise OSError(errno.ENOSPC, 'copy interrupted')
                return actual_copytree(source_path, target_path, **kwargs)
            with patch.object(snapshot, 'load_bundle', return_value=(job, manifest)), \
                 patch.object(snapshot, 'Path', side_effect=lambda value: target if value == '/opt/restore-first' else actual_path(value)), \
                 patch.object(snapshot, 'reject_restore_links'), \
                 patch.object(snapshot, 'validate_host_archive'), patch.object(c, 'safe_extract'), \
                 patch.object(c, 'api', side_effect=[{'Volumes': []}, []]), \
                 patch.object(c, 'run', return_value=SimpleNamespace(returncode=0)), \
                 patch.object(c, 'write', side_effect=write), \
                 patch.object(snapshot.shutil, 'move', side_effect=actual_move), \
                 patch.object(os, 'rename', side_effect=rename), \
                 patch.object(snapshot.shutil, 'copytree', side_effect=copytree):
                with self.assertRaises(OSError):
                    snapshot.restore(job / 'bundle', job)
            progress = json.loads((job / 'restore-progress.json').read_text())
            expected_stage = 'host-path-restored:/opt/restore-first' if failure == 'final-journal' else 'restore-host-path:/opt/restore-first'
            self.assertEqual(progress['stage'], expected_stage)
            self.assertEqual(progress['restored_host_paths'], manifest['host_roots'] if failure == 'final-journal' else [])
            self.assertFalse(progress['complete'])
            self.assertEqual(source.exists(), failure == 'partial-copy')
            expected_payload = 'partial' if failure == 'partial-copy' else 'preserved payload'
            self.assertEqual((destination / 'payload.txt').read_text(encoding='utf-8'), expected_payload)
            if failure == 'partial-copy':
                self.assertEqual((source / 'payload.txt').read_text(encoding='utf-8'), 'preserved payload')
            with patch.object(snapshot, 'load_bundle') as load:
                with self.assertRaisesRegex(RuntimeError, 'уже начинался'):
                    snapshot.restore(job / 'bundle', job)
                load.assert_not_called()

    def test_partial_host_move_records_completed_paths_and_blocks_replay(self):
        self.check_host_move_failure(False)

    def test_journal_failure_before_next_host_move_prevents_that_move(self):
        self.check_host_move_failure(True)

    def check_host_move_failure(self, fail_journal):
        names = ['/opt/restore-first', '/opt/restore-second']
        manifest = {'volumes': {}, 'networks': {}, 'host_roots': names}
        targets = {}
        for name in names:
            target = MagicMock()
            target.configure_mock(**{'__str__.return_value': name})
            target.is_absolute.return_value = True
            target.parts = ('/', 'opt', name.rsplit('/', 1)[-1])
            target.is_relative_to.side_effect = lambda base: str(base).replace('\\', '/').endswith('/opt')
            target.exists.return_value = False
            targets[name] = target
        actual_path = Path
        actual_write = c.write
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            job = Path(temporary).resolve()
            for name in names:
                (job / 'host-stage' / name.lstrip('/')).mkdir(parents=True)
            def write(path, value):
                if fail_journal and value.get('stage') == 'restore-host-path:' + names[1]:
                    raise OSError('journal unavailable')
                actual_write(path, value)
            moves = [None] if fail_journal else [None, OSError('move unavailable')]
            with patch.object(snapshot, 'load_bundle', return_value=(job, manifest)), \
                 patch.object(snapshot, 'Path', side_effect=lambda value: targets.get(value, actual_path(value))), \
                 patch.object(snapshot, 'reject_restore_links'), \
                 patch.object(snapshot, 'validate_host_archive'), patch.object(c, 'safe_extract'), \
                 patch.object(c, 'api', side_effect=[{'Volumes': []}, []]), \
                 patch.object(c, 'run', return_value=SimpleNamespace(returncode=0)), \
                 patch.object(c, 'write', side_effect=write), \
                 patch.object(snapshot.shutil, 'move', side_effect=moves) as move:
                with self.assertRaises(OSError):
                    snapshot.restore(job / 'bundle', job)
            progress = json.loads((job / 'restore-progress.json').read_text())
            self.assertEqual(progress['restored_host_paths'], [names[0]])
            expected_stage = 'host-path-restored:' + names[0] if fail_journal else 'restore-host-path:' + names[1]
            self.assertEqual(progress['stage'], expected_stage)
            self.assertFalse(progress['complete'])
            self.assertEqual(move.call_count, 1 if fail_journal else 2)
            with patch.object(snapshot, 'load_bundle') as load, patch.object(c, 'api') as api:
                with self.assertRaisesRegex(RuntimeError, 'уже начинался'):
                    snapshot.restore(job / 'bundle', job)
                load.assert_not_called()
                api.assert_not_called()

    def test_partial_restore_records_resources_and_rejects_blind_retry(self):
        manifest = {'volumes': {}, 'host_roots': [], 'networks': {
            'first': {'Internal': False, 'IPAM': {}},
            'second': {'Internal': False, 'IPAM': {}}}}
        with tempfile.TemporaryDirectory(dir=runtime_root()) as temporary:
            job = Path(temporary).resolve()
            responses = [{'Volumes': []}, [], {'Id': 'first-id'}, RuntimeError('second create failed')]
            with patch.object(snapshot, 'load_bundle', return_value=(job, manifest)), \
                 patch.object(snapshot, 'validate_host_archive'), patch.object(c, 'safe_extract'), \
                 patch.object(c, 'run', return_value=SimpleNamespace(returncode=0)), \
                 patch.object(c, 'api', side_effect=responses):
                with self.assertRaisesRegex(RuntimeError, 'second create failed'):
                    snapshot.restore(job / 'bundle', job)
            progress = json.loads((job / 'restore-progress.json').read_text())
            self.assertEqual(progress['created'], ['network:first'])
            self.assertEqual(progress['stage'], 'create-network:second')
            self.assertFalse(progress['complete'])
            with patch.object(c, 'api') as api, patch.object(snapshot, 'load_bundle') as load:
                with self.assertRaisesRegex(RuntimeError, 'уже начинался'):
                    snapshot.restore(job / 'bundle', job)
            api.assert_not_called()
            load.assert_not_called()


if __name__ == '__main__':
    unittest.main()
