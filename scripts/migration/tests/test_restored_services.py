from support import runtime_root
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.core import common as c
from vps_migration.server import worker


class RestoredServicesTests(unittest.TestCase):
    def setUp(self):
        runtime_root().mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(self.temporary.cleanup)
        self.job = Path(self.temporary.name).resolve()

    def manifest(self, names):
        return {'containers': [{'Name': '/' + name, 'HostConfig': {'RestartPolicy': {'Name': 'always'}}}
                               for name in names]}

    def test_database_not_ready_blocks_backend_and_records_stage(self):
        manifest = self.manifest(['3dp-postgres', '3dp-backend'])
        def run(arguments, **kwargs):
            return SimpleNamespace(returncode=1 if arguments[:2] == ['docker', 'exec'] else 0)
        with patch.object(c, 'run', side_effect=run) as execute, \
             patch.object(c, 'docker_json', return_value=[{'State': {'Running': True}}]), \
             patch.object(worker.time, 'sleep'), patch.object(worker, 'rewrite_database') as rewrite:
            with self.assertRaisesRegex(RuntimeError, 'база не готова'):
                worker.start_restored(manifest, {}, self.job)
        self.assertNotIn(['docker', 'start', '3dp-backend'], [call.args[0] for call in execute.call_args_list])
        rewrite.assert_not_called()
        progress = json.loads((self.job / 'service-restore-progress.json').read_text())
        self.assertEqual(progress['stage'], 'database-ready')
        self.assertFalse(progress['complete'])

    def test_container_exited_or_unhealthy_blocks_remaining_services(self):
        for state in [{'Running': False}, {'Running': True, 'Restarting': True},
                      {'Running': True, 'Health': {'Status': 'unhealthy'}}]:
            with self.subTest(state=state), \
                 patch.object(c, 'run', return_value=SimpleNamespace(returncode=0)) as run, \
                 patch.object(c, 'docker_json', return_value=[{'State': state}]):
                with self.assertRaisesRegex(RuntimeError, 'не работает'):
                    worker.start_restored(self.manifest(['amnezia-xray', 'amnezia-awg2']), {})
                run.assert_called_once_with(['docker', 'start', 'amnezia-xray'])

    def test_start_timeout_preserves_prior_running_state_and_blocks_replay(self):
        manifest = self.manifest(['amnezia-xray', 'amnezia-awg2'])
        def run(arguments, **kwargs):
            if arguments == ['docker', 'start', 'amnezia-awg2']:
                raise subprocess.TimeoutExpired(arguments, 600)
            return SimpleNamespace(returncode=0)
        with patch.object(c, 'run', side_effect=run), \
             patch.object(c, 'docker_json', return_value=[{'State': {'Running': True}}]):
            with self.assertRaises(subprocess.TimeoutExpired):
                worker.start_restored(manifest, {}, self.job)
        progress = json.loads((self.job / 'service-restore-progress.json').read_text())
        self.assertEqual(progress['running'], ['amnezia-xray'])
        self.assertEqual(progress['stage'], 'start:amnezia-awg2')
        self.assertFalse(progress['complete'])
        with patch.object(c, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'уже начинался'):
                worker.start_restored(manifest, {}, self.job)
            run.assert_not_called()

    def test_successful_start_records_completion_and_original_restart_policy(self):
        manifest = self.manifest(['3dp-postgres', '3dp-backend'])
        with patch.object(c, 'run', return_value=SimpleNamespace(returncode=0)) as run, \
             patch.object(c, 'docker_json', return_value=[{'State': {'Running': True}}]), \
             patch.object(worker, 'rewrite_database') as rewrite:
            worker.start_restored(manifest, {}, self.job)
        rewrite.assert_called_once()
        progress = json.loads((self.job / 'service-restore-progress.json').read_text())
        self.assertTrue(progress['complete'])
        self.assertEqual(progress['running'], ['3dp-postgres', '3dp-backend'])
        self.assertIn(['docker', 'update', '--restart=always', '3dp-backend'], [call.args[0] for call in run.call_args_list])

    def test_journal_write_failure_prevents_first_start(self):
        with patch.object(c, 'write', side_effect=OSError('disk unavailable')), patch.object(c, 'run') as run:
            with self.assertRaises(OSError):
                worker.start_restored(self.manifest(['amnezia-xray']), {}, self.job)
            run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
