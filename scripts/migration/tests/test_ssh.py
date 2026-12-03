from support import runtime_root
import hashlib
import io
import contextlib
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.cli import wizard, session


class SshTransportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / "local key"
        self.key.write_text("FAKE_TEST_KEY")
        self.host = wizard.Connection("8.8.8.8", 22, self.key)
        self.target = self.root / "backup"
        self.target.write_bytes(b"previous")

    def test_connection_has_keepalive_connect_timeout_and_key_only_auth(self):
        for value in [
            "ConnectTimeout=15",
            "ServerAliveInterval=20",
            "ServerAliveCountMax=6",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "IdentitiesOnly=yes",
            "ForwardAgent=no",
        ]:
            self.assertIn(value, self.host.options)

    def test_ssh_is_bounded_and_preserves_captured_bytes(self):
        with patch.object(
            wizard.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=b"ready"),
        ) as run:
            self.assertEqual(self.host.ssh("read-only command", capture=True), b"ready")
        self.assertEqual(run.call_args.kwargs["timeout"], 600)
        run.assert_called_once()

    def test_nonzero_exit_is_not_silently_accepted_or_replayed(self):
        with patch.object(
            wizard.subprocess, "run", return_value=SimpleNamespace(returncode=37)
        ) as run:
            with self.assertRaises(RuntimeError):
                self.host.ssh("operation")
        run.assert_called_once()

    def test_timeout_does_not_echo_command_or_automatically_replay_it(self):
        error = subprocess.TimeoutExpired(["ssh", "confidential-fixture"], 1)
        with patch.object(wizard.subprocess, "run", side_effect=error) as run:
            with self.assertRaises(RuntimeError) as caught:
                self.host.ssh("operation", timeout=1)
        self.assertNotIn("confidential-fixture", str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)
        run.assert_called_once()

    def test_connection_reset_is_normalized(self):
        with patch.object(wizard.subprocess, "run", side_effect=ConnectionResetError()):
            with self.assertRaises(RuntimeError):
                self.host.ssh("operation")

    def test_missing_ssh_program_is_normalized(self):
        with patch.object(wizard.subprocess, "run", side_effect=FileNotFoundError()):
            with self.assertRaises(RuntimeError):
                self.host.ssh("operation")

    def test_proxyjump_has_independent_auth_and_timeout_restrictions(self):
        relay = wizard.Connection("1.1.1.1", 2222, self.key)
        self.host.use_jump(relay, self.root)
        text = Path(self.host.options[1]).read_text()
        for setting in [
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PreferredAuthentications publickey",
            "ConnectTimeout 15",
            "ServerAliveInterval 20",
            "ServerAliveCountMax 6",
            "ForwardAgent no",
        ]:
            self.assertIn(setting, text)
        self.assertNotIn("FAKE_TEST_KEY", text)

    def test_upload_timeout_does_not_complete_checkpoint(self):
        source = self.root / "source"
        source.write_bytes(b"fixture")
        journal = session.Session()
        with (
            session.active(journal),
            patch.object(self.host, "ssh") as verify,
            patch.object(
                wizard.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired("scp", 1),
            ),
        ):
            (self.root / "session").mkdir()
            journal.attach(self.root / "session")
            with self.assertRaises(RuntimeError):
                self.host.upload(source, "/root/archive", timeout=1)
            self.assertFalse(
                any(row.get("done") for row in journal.state["steps"].values())
            )
            verify.assert_not_called()

    def test_scp_failure_is_normalized_without_arguments(self):
        source = self.root / "source"
        source.write_bytes(b"fixture")
        with patch.object(
            wizard.subprocess,
            "run",
            side_effect=subprocess.CalledProcessError(1, ["scp", "private-fixture"]),
        ):
            with self.assertRaises(RuntimeError) as caught:
                self.host.upload(source, "/root/archive")
        self.assertNotIn("private-fixture", str(caught.exception))

    def test_invalid_checksum_stops_before_scp(self):
        for value in [b"", b"abc archive", b"\xff"]:
            with (
                self.subTest(value=value),
                patch.object(self.host, "ssh", return_value=value),
                patch.object(wizard.subprocess, "run") as run,
            ):
                with self.assertRaises(RuntimeError):
                    self.host.download("/root/archive", self.target)
                run.assert_not_called()
                self.assertEqual(self.target.read_bytes(), b"previous")

    def test_download_timeout_keeps_complete_target(self):
        partial = self.target.with_name("backup.download-part")

        def interrupt(*args, **kwargs):
            partial.write_bytes(b"partial")
            raise subprocess.TimeoutExpired("scp", 1)

        with (
            patch.object(self.host, "ssh", return_value=b"a" * 64),
            patch.object(wizard.subprocess, "run", side_effect=interrupt) as run,
        ):
            with self.assertRaises(RuntimeError):
                self.host.download("/root/archive", self.target, timeout=1)
        self.assertEqual(run.call_args.kwargs["timeout"], 1)
        self.assertEqual(self.target.read_bytes(), b"previous")

    def test_checksum_mismatch_never_promotes_partial_download(self):
        def transfer(*args, **kwargs):
            self.target.with_name("backup.download-part").write_bytes(b"tampered")

        with (
            patch.object(self.host, "ssh", return_value=b"a" * 64),
            patch.object(wizard.subprocess, "run", side_effect=transfer),
        ):
            with self.assertRaises(RuntimeError):
                self.host.download("/root/archive", self.target)
        self.assertEqual(self.target.read_bytes(), b"previous")

    def test_verified_download_replaces_target_atomically(self):
        content = b"verified fixture"
        digest = hashlib.sha256(content).hexdigest().upper().encode()

        def transfer(*args, **kwargs):
            self.target.with_name("backup.download-part").write_bytes(content)

        with (
            patch.object(self.host, "ssh", return_value=digest + b" archive"),
            patch.object(wizard.subprocess, "run", side_effect=transfer) as run,
        ):
            self.host.download("/root/archive", self.target)
        self.assertEqual(self.target.read_bytes(), content)
        self.assertFalse(self.target.with_name("backup.download-part").exists())
        self.assertEqual(run.call_args.kwargs["timeout"], 3600)

    def test_poll_timeout_reattaches_same_claimed_systemd_job(self):
        responses = [
            SimpleNamespace(returncode=0),
            subprocess.TimeoutExpired("ssh", 60),
            SimpleNamespace(returncode=0),
            SimpleNamespace(returncode=0, stdout=b'{"success":true}'),
        ]
        with (
            patch.object(wizard.subprocess, "run", side_effect=responses) as run,
            patch.object(wizard.time, "sleep"),
            patch("sys.stdout", new_callable=io.StringIO),
        ):
            wizard.background_action(
                self.host, "/root/vps-transfer/job", "deploy", "deploy-result.json"
            )
        calls = run.call_args_list
        self.assertEqual(calls[0].args[0], calls[2].args[0])
        self.assertIn("flock", calls[0].args[0][-1])
        self.assertTrue(all(call.kwargs["timeout"] == 60 for call in calls))


if __name__ == "__main__":
    unittest.main()


class SshPortInterfaceTests(unittest.TestCase):
    def setUp(self):
        runtime_root().mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = self.root / 'key'
        self.key.write_text('FAKE_TEST_KEY')

    def test_public_host_keys_are_bound_to_new_endpoint_without_tofu(self):
        from vps_migration.cli.ssh_port import known_hosts_text
        result = known_hosts_text('8.8.8.8', 22222, 'ssh-ed25519 QUJD comment\n')
        self.assertEqual(result, '[8.8.8.8]:22222 ssh-ed25519 QUJD\n')
        for value in ['', 'unknown QUJD', 'ssh-ed25519 QUJD;reboot']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                known_hosts_text('8.8.8.8', 22222, value)

    def test_cancel_does_not_prepare_upload_or_change_server(self):
        from vps_migration.cli.ssh_port import run_port_change
        host = SimpleNamespace(port=22, address='8.8.8.8')
        with patch.object(wizard, 'connection', return_value=host), patch.object(wizard, 'prepare') as prepare, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(run_port_change(read=lambda question, default=None: '0'))
        prepare.assert_not_called()

    def test_new_port_is_verified_before_commit_and_results_are_saved(self):
        from unittest.mock import Mock
        from vps_migration.cli.ssh_port import run_port_change
        host = Mock(address='8.8.8.8', port=22, key=self.key, options=[])
        host.ssh.return_value = b'ssh-ed25519 QUJD test\n'
        new = Mock(options=[])
        new.ssh.return_value = b'0\n'
        events = []
        def execute(connection, job, action):
            if action == 'ssh-port-switch':
                self.assertEqual(new.ssh.call_count, 1)
                self.assertIs(connection, new)
            if action == 'ssh-port-commit':
                self.assertEqual(new.ssh.call_count, 2)
                self.assertIs(connection, new)
            events.append(action)
        def read(question, default=None):
            if question.startswith('Новый'):
                self.assertEqual(default, '22222')
                return '23456'
            return 'SSH 8.8.8.8'
        with patch.object(wizard, 'connection', return_value=host), patch.object(wizard, 'Connection', return_value=new) as factory, \
             patch.object(wizard, 'choose_output_directory', return_value=self.root), \
             patch.object(wizard, 'prepare', return_value='/root/vps-transfer/test') as prepare, \
             patch.object(wizard, 'action_command', side_effect=execute), contextlib.redirect_stdout(io.StringIO()):
            result = run_port_change(read=read)
        self.assertTrue(result['confirmed'])
        factory.assert_called_once_with(host.address, 23456, self.key)
        self.assertEqual(prepare.call_args.args[1]['ssh_new_port'], 23456)
        self.assertEqual(events, ['ssh-port-prepare', 'ssh-port-switch', 'ssh-port-commit'])
        self.assertEqual(new.options[:2], ['-o', 'StrictHostKeyChecking=yes'])
        self.assertEqual(new.ssh.call_count, 2)
        self.assertTrue((self.root / 'ssh-connect.txt').is_file())

    def test_failed_new_login_never_commits_or_claims_success(self):
        from unittest.mock import Mock
        from vps_migration.cli.ssh_port import run_port_change
        host = Mock(address='8.8.8.8', port=22, key=self.key, options=[])
        host.ssh.return_value = b'ssh-ed25519 QUJD test\n'
        new = Mock(options=[])
        new.ssh.side_effect = RuntimeError('unreachable')
        def read(question, default=None):
            return '22222' if question.startswith('Новый') else 'SSH 8.8.8.8'
        with patch.object(wizard, 'connection', return_value=host), patch.object(wizard, 'Connection', return_value=new), \
             patch.object(wizard, 'choose_output_directory', return_value=self.root), \
             patch.object(wizard, 'prepare', return_value='/root/vps-transfer/test'), \
             patch.object(wizard, 'action_command') as execute, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
            run_port_change(read=read)
        self.assertEqual([call.args[2] for call in execute.call_args_list], ['ssh-port-prepare'])
        self.assertFalse((self.root / 'ssh-connect.txt').exists())

    def test_port_modules_are_in_remote_and_local_payloads(self):
        from vps_migration.packaging.portable import SERVER_FILES, LOCAL_FILES
        self.assertIn('vps_migration/server/ssh_port.py', SERVER_FILES)
        self.assertIn('vps_migration/cli/ssh_port.py', LOCAL_FILES)


class SshRecoveryTests(unittest.TestCase):
    def setUp(self):
        from vps_migration.cli import ssh_recovery
        self.recovery = ssh_recovery

    def test_ranges_are_bounded_and_do_not_accept_commands(self):
        self.assertEqual(self.recovery.parse_range('22222'), [22222])
        self.assertEqual(self.recovery.parse_range('22-24'), [22, 23, 24])
        for value in ['0', '65536', '30-22', '1-2-3', '22;reboot', '1-999999999', '22,23']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.recovery.parse_range(value)

    def test_saved_confirmed_and_pending_results_are_only_historical_hints(self):
        record = {'host': '8.8.8.8', 'old_port': 22, 'new_port': 22222, 'confirmed': True}
        self.assertEqual(self.recovery.saved_ports(record)['ports'], [22222])
        record['confirmed'] = False
        self.assertEqual(self.recovery.saved_ports(record)['ports'], [22, 22222])
        record['new_port'] = True
        with self.assertRaises(ValueError):
            self.recovery.saved_ports(record)

    def test_fragmented_banner_is_found_without_sending_credentials(self):
        from unittest.mock import MagicMock
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [b'notice\r\nSSH-', b'2.0-OpenSSH_test\r\n']
        with patch.object(self.recovery.socket, 'create_connection', return_value=connection):
            row = self.recovery.probe('8.8.8.8', 22222, 1)
        self.assertEqual(row, {'port': 22222, 'status': 'ssh-candidate'})
        connection.send.assert_not_called()
        connection.sendall.assert_called_once_with(b'SSH-2.0-VpsMigrationProbe\r\n')
        self.assertNotIn('OpenSSH_test', repr(row))

    def test_http_and_silent_open_ports_are_not_claimed_as_ssh(self):
        from unittest.mock import MagicMock
        for reply in [b'HTTP/1.1 200 OK\r\n', b'']:
            connection = MagicMock()
            connection.__enter__.return_value = connection
            connection.recv.return_value = reply
            with self.subTest(reply=reply), patch.object(self.recovery.socket, 'create_connection', return_value=connection):
                self.assertEqual(self.recovery.probe('8.8.8.8', 443, 1)['status'], 'open-no-ssh-banner')
        with patch.object(self.recovery.socket, 'create_connection', side_effect=TimeoutError):
            self.assertEqual(self.recovery.probe('8.8.8.8', 22, 1)['status'], 'unreachable')

    def test_probe_limits_total_banner_read(self):
        from unittest.mock import MagicMock
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.return_value = b'x' * 512
        with patch.object(self.recovery.socket, 'create_connection', return_value=connection):
            self.assertEqual(self.recovery.probe('8.8.8.8', 22222, 1)['status'], 'open-no-ssh-banner')
        self.assertLessEqual(connection.recv.call_count, 8)

    def test_scan_classifies_results_and_never_authenticates(self):
        def probe(address, port, timeout):
            return {'port': port, 'status': {22: 'ssh-candidate', 443: 'open-no-ssh-banner', 22222: 'unreachable'}[port]}
        with patch.object(self.recovery, 'probe', side_effect=probe) as probe_mock:
            row = self.recovery.scan_ports('8.8.8.8', [22, 443, 22222], workers=2)
        self.assertEqual(probe_mock.call_count, 3)
        self.assertEqual(row['ssh_candidates'], [22])
        self.assertEqual(row['open_without_ssh_banner'], [443])
        self.assertEqual(row['checked'], 3)
        self.assertTrue(row['complete'])
        self.assertFalse(row['authenticated'])

    def test_invalid_scan_scope_limits_and_private_ip_fail_before_network(self):
        cases = [('8.8.8.8', [], 8, 1), ('8.8.8.8', [True], 8, 1), ('8.8.8.8', [22, 22], 8, 1),
                 ('8.8.8.8', [22], 1000, 1), ('8.8.8.8', [22], True, 1), ('8.8.8.8', [22], 8, 0),
                 ('8.8.8.8', [22], 8, float('nan')), ('127.0.0.1', [22], 8, 1)]
        with patch.object(self.recovery, 'probe') as probe_mock:
            for address, ports, workers, timeout in cases:
                with self.subTest(ports=ports, workers=workers, timeout=timeout), self.assertRaises(ValueError):
                    self.recovery.scan_ports(address, ports, workers=workers, timeout=timeout)
        probe_mock.assert_not_called()

    def test_interruption_returns_incomplete_result_instead_of_success(self):
        with patch.object(self.recovery, 'probe', side_effect=KeyboardInterrupt):
            row = self.recovery.scan_ports('8.8.8.8', [22], workers=1)
        self.assertFalse(row['complete'])
        self.assertEqual(row['checked'], 0)

    def test_ui_cancel_and_help_do_not_start_network_or_create_output(self):
        for choice in ['0', '5']:
            with self.subTest(choice=choice), patch.object(self.recovery, 'scan_ports') as scan, \
                 patch.object(wizard, 'choose_output_directory') as output, contextlib.redirect_stdout(io.StringIO()):
                self.recovery.run_recovery(read=lambda question, default=None, selected=choice: selected)
            scan.assert_not_called()
            output.assert_not_called()
        iterator = iter(['2', '8.8.8.8', 'cancel'])
        with patch.object(self.recovery, 'scan_ports') as scan, contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(self.recovery.run_recovery(read=lambda question, default=None: next(iterator)))
        scan.assert_not_called()

    def test_full_scan_has_exact_scope_and_requires_confirmation(self):
        from vps_migration.core import common as c
        iterator = iter(['4', '8.8.8.8', 'SCAN 8.8.8.8'])
        def scan(address, ports, **kwargs):
            self.assertEqual(address, '8.8.8.8')
            self.assertEqual(len(ports), 65535)
            self.assertEqual(set(ports), set(range(1, 65536)))
            self.assertEqual(ports[:len(self.recovery.COMMON_PORTS)], self.recovery.COMMON_PORTS)
            return {'complete': True, 'ssh_candidates': [], 'open_without_ssh_banner': []}
        with patch.object(self.recovery, 'scan_ports', side_effect=scan), \
             patch.object(wizard, 'choose_output_directory', return_value=Path('fixture-output')), \
             patch.object(c, 'write') as write, contextlib.redirect_stdout(io.StringIO()):
            result = self.recovery.run_recovery(read=lambda question, default=None: next(iterator))
        self.assertTrue(result['complete'])
        self.assertEqual(write.call_args.args[0], Path('fixture-output/ssh-recovery-result.json'))

    def test_home_dispatch_and_portable_module(self):
        from vps_migration.cli import home
        from vps_migration.packaging.portable import LOCAL_FILES
        iterator = iter(['16', '0'])
        with patch.object(self.recovery, 'run_recovery') as recovery, contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(home.run_home(lambda: None, read=lambda question, default=None: next(iterator)))
        recovery.assert_called_once()
        self.assertIn('vps_migration/cli/ssh_recovery.py', LOCAL_FILES)


    def test_real_loopback_probe_reads_banner_without_sending_authentication(self):
        import socket
        import threading
        errors: list[str] = []
        received: list[bytes] = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            def serve():
                try:
                    connection, _ = listener.accept()
                    with connection:
                        connection.settimeout(3)
                        connection.sendall(b'SSH-2.0-local_fixture\r\n')
                        received.append(connection.recv(32))
                except OSError as error:
                    errors.append(type(error).__name__)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            row = self.recovery.probe('127.0.0.1', port, 3)
            thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        self.assertEqual(row, {'port': port, 'status': 'ssh-candidate'})
        self.assertEqual(received, [b'SSH-2.0-VpsMigrationProbe\r\n'])


    def test_silent_intermediary_gets_only_one_identification_without_authentication(self):
        from unittest.mock import MagicMock
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [b'SSH-2.0-delayed_fixture\r\n']
        with patch.object(self.recovery.socket, 'create_connection', return_value=connection):
            row = self.recovery.probe('8.8.8.8', 22222, 1)
        self.assertEqual(row['status'], 'ssh-candidate')
        connection.sendall.assert_called_once_with(b'SSH-2.0-VpsMigrationProbe\r\n')
        connection.send.assert_not_called()

    def test_second_timeout_does_not_repeat_identification(self):
        from unittest.mock import MagicMock
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = TimeoutError()
        with patch.object(self.recovery.socket, 'create_connection', return_value=connection):
            row = self.recovery.probe('8.8.8.8', 22222, 1)
        self.assertEqual(row['status'], 'open-no-ssh-banner')
        connection.sendall.assert_called_once()
        self.assertEqual(connection.recv.call_count, 1)

    def test_real_loopback_proxy_waiting_for_client_identification_is_detected(self):
        import socket
        import threading
        errors: list[str] = []
        received: list[bytes] = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            def serve():
                try:
                    connection, _ = listener.accept()
                    with connection:
                        connection.settimeout(3)
                        received.append(connection.recv(128))
                        connection.sendall(b'SSH-2.0-proxy_fixture\r\n')
                except OSError as error:
                    errors.append(type(error).__name__)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            row = self.recovery.probe('127.0.0.1', port, 3)
            thread.join(4)
        self.assertFalse(errors)
        self.assertFalse(thread.is_alive())
        self.assertEqual(row['status'], 'ssh-candidate')
        self.assertEqual(received, [b'SSH-2.0-VpsMigrationProbe\r\n'])


class SshRestoreInterfaceTests(unittest.TestCase):
    def setUp(self):
        import json
        runtime_root().mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = self.root / 'key'
        self.key.write_text('FAKE_TEST_KEY')
        self.record = {'host': '8.8.8.8', 'old_port': 22, 'new_port': 22222,
                       'job': '/root/vps-transfer/original', 'confirmed': True}
        self.path = self.root / 'ssh-port-result.json'
        self.path.write_text(json.dumps(self.record), encoding='utf-8')

    def test_default_port_known_hosts_uses_plain_host_and_checks_bounds(self):
        from vps_migration.cli.ssh_port import known_hosts_text
        self.assertEqual(known_hosts_text('8.8.8.8', 22, 'ssh-ed25519 QUJD'), '8.8.8.8 ssh-ed25519 QUJD\n')
        for port in [True, 0, 65536]:
            with self.subTest(port=port), self.assertRaises(ValueError):
                known_hosts_text('8.8.8.8', port, 'ssh-ed25519 QUJD')

    def test_source_record_rejects_unconfirmed_foreign_paths_and_restore_chain(self):
        from vps_migration.cli.ssh_restore import validate_record
        changes: list[dict[str, object]] = [{'confirmed': False}, {'operation': 'restore'}, {'job': '/etc/ssh'},
                                                   {'job': '/root/vps-transfer/../other'}, {'old_port': True}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_record({**self.record, **change})

    def test_cancel_does_not_connect_or_prepare(self):
        from vps_migration.cli.ssh_restore import run_restore
        with patch.object(wizard, 'connection') as connection, patch.object(wizard, 'prepare') as prepare, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(run_restore(read=lambda question, default=None: '0'))
        connection.assert_not_called()
        prepare.assert_not_called()

    def test_restore_saves_backup_and_verifies_original_port_before_commit(self):
        from unittest.mock import Mock
        from vps_migration.cli.ssh_restore import run_restore
        host = Mock(address='8.8.8.8', port=22222, key=self.key, options=[])
        host.ssh.side_effect = [b'{"test":"source backup"}', b'ssh-ed25519 QUJD comment\n']
        restored = Mock(options=[])
        restored.ssh.return_value = b'0\n'
        choices = iter([str(self.path), 'RESTORE SSH 8.8.8.8'])
        def action(connection, job, name):
            if name == 'ssh-restore-commit':
                self.assertIs(connection, restored)
                self.assertEqual(restored.ssh.call_count, 1)
        with patch.object(wizard, 'connection', return_value=host), patch.object(wizard, 'Connection', return_value=restored), \
             patch.object(wizard, 'choose_output_directory', return_value=self.root), \
             patch.object(wizard, 'prepare', return_value='/root/vps-transfer/restore') as prepare, \
             patch.object(wizard, 'action_command', side_effect=action) as execute, contextlib.redirect_stdout(io.StringIO()):
            result = run_restore(read=lambda question, default=None: next(choices))
        self.assertTrue(result['confirmed'])
        self.assertEqual(prepare.call_args.args[1]['ssh_source_job'], self.record['job'])
        self.assertEqual([call.args[2] for call in execute.call_args_list], ['ssh-restore-prepare', 'ssh-restore-commit'])
        self.assertTrue((self.root / 'source-ssh-port-backup.sha256').is_file())
        self.assertEqual((self.root / 'restored-port-known-hosts').read_text(), '8.8.8.8 ssh-ed25519 QUJD\n')

    def test_home_dispatch_and_restore_payload(self):
        from vps_migration.cli import home, ssh_restore
        from vps_migration.packaging.portable import LOCAL_FILES
        iterator = iter(['17', '0'])
        with patch.object(ssh_restore, 'run_restore') as restore, contextlib.redirect_stdout(io.StringIO()):
            home.run_home(lambda: None, read=lambda question, default=None: next(iterator))
        restore.assert_called_once()
        self.assertIn('vps_migration/cli/ssh_restore.py', LOCAL_FILES)
