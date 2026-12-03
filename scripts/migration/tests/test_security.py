from typing import Any
from support import runtime_root
import json
import os
import base64
import contextlib
import io
import subprocess
import tarfile
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vps_migration.core import common as c
from vps_migration.server import relay, worker, ssh_port as port_server
from vps_migration.server.selfsteal_features import substore, subscriptions
from vps_migration.server.maintenance import apt as system_apt


class SecurityTests(unittest.TestCase):
    def setUp(self):
        parent = runtime_root()
        parent.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=parent)
        self.directory = Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def test_subscription_tokens_are_passed_over_stdin_not_process_arguments(self):
        tokens = {'personal': 'a' * 64, 'shared': 'b' * 64}
        c.write(self.directory / 'config/selfsteal-features/state.json', {'subscription_tokens': tokens})
        for role in tokens:
            c.write(self.directory / 'exports' / role / 'subscriptions/base64.txt', b'fixture-subscription')
        with patch.object(c, 'ROOT', self.directory), \
             patch.object(c, 'run', return_value=SimpleNamespace(stdout=b'fixture-subscription')) as run:
            subscriptions.verify({'domain': 'example.org'})
        self.assertEqual(run.call_count, 2)
        for call, token in zip(run.call_args_list, tokens.values(), strict=True):
            self.assertNotIn(token, repr(call.args[0]))
            self.assertIn('--config', call.args[0])
            self.assertIn(token.encode(), call.kwargs['content'])

    def test_nonzero_command_output_stays_in_private_log_not_public_error(self):
        marker = b'synthetic-sensitive-private-output'
        process = SimpleNamespace(returncode=1, stdout=marker, stderr=b'')
        with patch.object(c, 'JOB', self.directory), patch.object(c.subprocess, 'run', return_value=process):
            with self.assertRaises(RuntimeError) as caught:
                c.run(['tool'])
        self.assertNotIn(marker.decode(), str(caught.exception))
        self.assertEqual((self.directory / 'last-command-error.log').read_bytes(), marker)

    def test_command_timeout_does_not_expose_arguments_or_captured_output(self):
        marker = 'synthetic-sensitive-command-fixture'
        error = subprocess.TimeoutExpired(['tool', marker], 7, output=marker.encode(), stderr=marker.encode())
        with patch.object(c.subprocess, 'run', side_effect=error) as run:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                c.run(['tool', marker], content=marker.encode(), timeout=7)
        public_error = caught.exception
        self.assertNotIn(marker, str(public_error))
        self.assertNotIn(marker, repr(public_error.cmd))
        self.assertIsNone(public_error.output)
        self.assertIsNone(public_error.stderr)
        self.assertTrue(public_error.__suppress_context__)
        self.assertEqual(public_error.timeout, 7)
        run.assert_called_once()

    def test_command_launch_failure_does_not_echo_os_error(self):
        marker = 'synthetic-sensitive-launch-fixture'
        with patch.object(c.subprocess, 'run', side_effect=OSError(marker)) as run:
            with self.assertRaises(RuntimeError) as caught:
                c.run(['tool', marker])
        self.assertNotIn(marker, str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)
        run.assert_called_once()

    def test_worker_timeout_output_and_error_json_do_not_expose_secret(self):
        marker = 'synthetic-sensitive-worker-fixture'
        error = subprocess.TimeoutExpired(['tool', marker], 7, output=marker.encode(), stderr=marker.encode())
        output = io.StringIO()
        with patch.object(c, 'JOB', self.directory), \
             patch.object(sys, 'argv', ['remote.py', 'deploy']), \
             patch.object(worker, 'main', side_effect=lambda: c.run(['tool', marker])), \
             patch.object(c.subprocess, 'run', side_effect=error), contextlib.redirect_stderr(output):
            with self.assertRaises(SystemExit) as caught:
                worker.run()
        self.assertEqual(caught.exception.code, 1)
        self.assertNotIn(marker, output.getvalue())
        result = json.loads((self.directory / 'deploy-error.json').read_text(encoding='utf-8'))
        self.assertFalse(result['success'])
        self.assertNotIn(marker, json.dumps(result))

    @unittest.skipUnless(os.name == 'posix', 'POSIX directory modes required')
    def test_directory_modes_survive_private_umask_during_real_extraction(self):
        archive = self.directory / 'directory-modes.tar'
        with tarfile.open(archive, 'w') as output:
            for name, mode in [('public', 0o755), ('private', 0o700)]:
                member = tarfile.TarInfo(name)
                member.type = tarfile.DIRTYPE
                member.mode = mode
                if sys.platform != 'win32':
                    member.uid = os.getuid()
                    member.gid = os.getgid()
                output.addfile(member)
        previous = os.umask(0o077)
        try:
            c.safe_extract(archive, self.directory / 'restored')
        finally:
            os.umask(previous)
        self.assertEqual((self.directory / 'restored/public').stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.directory / 'restored/private').stat().st_mode & 0o777, 0o700)

    def test_archive_directory_filter_preserves_safe_traversal_permissions(self):
        from unittest.mock import MagicMock
        for original_mode, expected_mode in [(0o755, 0o755), (0o700, 0o700), (0o7755, 0o755)]:
            member = tarfile.TarInfo('directory')
            member.type = tarfile.DIRTYPE
            member.mode = original_mode
            source = MagicMock()
            with self.subTest(mode=original_mode), patch.object(c.tarfile, 'open') as opening:
                opening.return_value.__enter__.return_value = source
                c.safe_extract(self.directory / 'archive.tar', self.directory / 'out')
            checked = source.extractall.call_args.kwargs['filter']
            restored = checked(member, str(self.directory / 'out'))
            self.assertEqual(restored.mode, expected_mode)

    def test_sql_text_keeps_injection_payload_inside_base64_literal(self):
        payload = "'; DROP TABLE setting; --\nПривет\\value"
        expression = worker.sql_text(payload)
        self.assertTrue(expression.startswith("convert_from(decode('"))
        self.assertTrue(expression.endswith("','base64'),'UTF8')"))
        encoded = expression.split("'")[1]
        self.assertEqual(base64.b64decode(encoded, validate=True).decode(), payload)
        self.assertNotIn('DROP TABLE', expression)
        self.assertEqual(expression.count("'"), 6)

    def test_sql_identifier_cannot_close_quoted_name(self):
        self.assertEqual(worker.identifier('node";DROP TABLE setting;--'),
                         '"node"";DROP TABLE setting;--"')

    def test_archive_special_files_and_escaping_hardlinks_are_rejected(self):
        for kind in [tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.LNKTYPE]:
            with self.subTest(kind=kind):
                archive = self.directory / ('unsafe-' + kind.decode() + '.tar')
                member = tarfile.TarInfo('entry')
                member.type = kind
                member.linkname = '../../outside'
                with tarfile.open(archive, 'w') as output:
                    output.addfile(member)
                with self.assertRaises((ValueError, tarfile.FilterError, KeyError)):
                    c.safe_extract(archive, self.directory / 'out')
                self.assertFalse((self.directory.parent / 'outside').exists())

    def test_substore_checksum_failure_preserves_existing_file(self):
        destination = self.directory / 'download.js'
        destination.write_bytes(b'previous verified content')
        with patch.object(substore.urllib.request, 'urlopen') as opening:
            opening.return_value.__enter__.return_value.read.return_value = b'changed content'
            with self.assertRaises(RuntimeError):
                substore.download(substore.BACKEND_URL, substore.BACKEND_SHA, destination)
        self.assertEqual(destination.read_bytes(), b'previous verified content')

    def test_subprocess_keeps_shell_metacharacters_as_plain_argument(self):
        payload = '$(echo injected); & | > < `echo test`'
        process = c.run([sys.executable, '-c', 'import sys;sys.stdout.write(sys.argv[1])', payload])
        self.assertEqual(process.stdout.decode(), payload)

    def test_real_relay_result_allows_hardening_and_verified_commit(self):
        job = self.directory / 'job'
        job.mkdir()
        request = {'mode': 'relay', 'ip': '1.1.1.1', 'origin_ip': '8.8.8.8', 'network_profile': 'all'}
        paths = {name: self.directory / 'system' / name.lstrip('/') for name in [
            '/etc/ssh/sshd_config', '/etc/ssh/vps-stack-key-only.conf',
            '/etc/fail2ban/jail.d/90-vps-stack.local', '/etc/systemd/system/vps-relay.service']}
        actual_write = c.write
        actual_write(paths['/etc/ssh/sshd_config'], 'Port 2222\n')
        def write(path, content):
            destination = paths.get(str(path), Path(path)).resolve()
            self.assertTrue(destination.is_relative_to(self.directory))
            actual_write(destination, content)
        effective = (b'passwordauthentication no\nkbdinteractiveauthentication no\n'
                     b'pubkeyauthentication yes\nauthenticationmethods publickey\n')
        def run(arguments, *args, **kwargs):
            output = effective if arguments[:2] == ['/usr/sbin/sshd', '-T'] else b'0\n'
            return SimpleNamespace(returncode=0, stdout=output, stderr=b'')
        with patch.object(relay, 'preflight'), patch.object(relay, 'DIRECTORY', self.directory / 'installed'), \
             patch.object(system_apt, 'apply_approved'), \
             patch.object(relay, 'CONFIG', self.directory / 'relay.json'), \
             patch.object(c, 'write', side_effect=write), patch.object(c, 'run', side_effect=run) as execute, \
             patch.object(worker, 'Path', side_effect=lambda value: paths.get(str(value), Path(value))), \
             patch.dict(worker.os.environ, {'SSH_CONNECTION': '8.8.4.4 50000 1.1.1.1 2222'}):
            relay.install(request, job)
            self.assertTrue((job / 'relay-result.json').exists())
            self.assertFalse((job / 'deploy-result.json').exists())
            worker.security_prepare(request, job)
            state = json.loads((job / 'security-state.json').read_text())
            self.assertFalse(state['committed'])
            commands = [call.args[0] for call in execute.call_args_list]
            self.assertTrue(any(command[0] == 'systemd-run' and '--on-active=180s' in command for command in commands))
            self.assertNotIn(['systemctl', 'stop', state['unit'] + '.timer'], commands)
            worker.rollback_ssh(job)
            self.assertTrue(json.loads((job / 'security-state.json').read_text())['rolled_back'])
            worker.security_prepare(request, job)
            self.assertFalse(json.loads((job / 'security-state.json').read_text()).get('rolled_back', False))
            worker.security_commit(job)
            self.assertTrue(json.loads((job / 'security-state.json').read_text())['committed'])
            self.assertIn('PasswordAuthentication no', paths['/etc/ssh/vps-stack-key-only.conf'].read_text())
            self.assertIn('port = 2222', paths['/etc/fail2ban/jail.d/90-vps-stack.local'].read_text())

    def test_only_successful_result_for_the_current_role_is_accepted(self):
        for mode, expected, other in [('relay', 'relay-result.json', 'deploy-result.json'),
                                      ('fresh', 'deploy-result.json', 'relay-result.json'),
                                      ('restore', 'deploy-result.json', 'relay-result.json')]:
            cases: list[Any] = [None, {'success': False}, {'success': 'true'}, [], 'broken-json']
            for index, data in enumerate(cases):
                with self.subTest(mode=mode, data=data):
                    job = self.directory / (mode + '-' + str(index))
                    job.mkdir()
                    c.write(job / other, {'success': True})
                    if data is not None:
                        c.write(job / expected, data)
                    with patch.object(c, 'run') as run, patch.object(c, 'write') as write:
                        with self.assertRaises(RuntimeError):
                            worker.security_prepare({'mode': mode}, job)
                    run.assert_not_called()
                    write.assert_not_called()

    def test_main_server_results_still_require_an_authenticated_ssh_context(self):
        for mode in ['fresh', 'restore']:
            job = self.directory / mode
            job.mkdir()
            c.write(job / 'deploy-result.json', {'success': True})
            with patch.dict(worker.os.environ, {'SSH_CONNECTION': ''}), patch.object(c, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'SSH_CONNECTION'):
                    worker.security_prepare({'mode': mode}, job)
            run.assert_not_called()

    def test_backup_mode_cannot_trigger_hardening_with_a_deployment_result(self):
        c.write(self.directory / 'deploy-result.json', {'success': True})
        with patch.object(c, 'run') as run, patch.object(c, 'write') as write:
            with self.assertRaisesRegex(RuntimeError, 'режима'):
                worker.security_prepare({'mode': 'backup'}, self.directory)
        run.assert_not_called()
        write.assert_not_called()


if __name__ == '__main__':
    unittest.main()


class SshPortChangeTests(unittest.TestCase):
    def setUp(self):
        runtime_root().mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=runtime_root())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.job = self.root / 'job'
        self.job.mkdir()
        for name in ['MAIN', 'INCLUDE', 'SOCKET', 'JAIL', 'PENDING']:
            patcher = patch.object(port_server, name, self.root / name)
            patcher.start()
            self.addCleanup(patcher.stop)
        port_server.MAIN.write_text('Port 22\nPasswordAuthentication no\n')
        environment_patch = patch.dict(os.environ, {'SSH_CONNECTION': '203.0.113.1 51000 203.0.113.2 22'})
        environment_patch.start()
        self.addCleanup(environment_patch.stop)
        self.commands: list[list[str]] = []
        self.fail_apply = False
        self.socket_active = False
        self.rules = ''
        self.docker_ports = ''
        def execute(args, **kwargs):
            self.commands.append(args)
            if args[:2] == ['env', 'LC_ALL=C']:
                output = 'Status: active' if args[-1] == 'status' else self.rules
            elif args[:2] == ['systemctl', 'show']:
                output = 'process'
            elif args[:2] == ['docker', 'ps']:
                output = self.docker_ports
            elif args[:2] == ['/usr/sbin/sshd', '-T']:
                if port_server.INCLUDE.exists():
                    output = port_server.INCLUDE.read_text().lower()
                else:
                    output = 'port 22\n'
            elif args[:3] == ['systemctl', 'is-active', '--quiet']:
                return SimpleNamespace(stdout=b'', returncode=0 if self.socket_active else 3)
            else:
                output = ''
            if self.fail_apply and args == ['/usr/sbin/sshd', '-t'] and port_server.INCLUDE.exists():
                raise RuntimeError('invalid config')
            return SimpleNamespace(stdout=output.encode(), returncode=0)
        command_patch = patch.object(c, 'run', side_effect=execute)
        command_patch.start()
        self.addCleanup(command_patch.stop)
        def listening():
            if port_server.INCLUDE.exists():
                return {int(line.split()[1]) for line in port_server.INCLUDE.read_text().splitlines()}
            return {22}
        listening_patch = patch.object(port_server, 'listening_ports', side_effect=listening)
        listening_patch.start()
        self.addCleanup(listening_patch.stop)

    def test_port_validation_rejects_reserved_boolean_and_command_input(self):
        for value in [True, 22, 1023, 65536, '22222', '22222;reboot', None]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                port_server.validate_port(value)
        self.assertEqual(port_server.validate_port(22222), 22222)
        self.assertEqual(port_server.validate_port(65535), 65535)

    def test_prepare_arms_rollback_before_firewall_and_retains_old_listener(self):
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        timer = next(i for i, args in enumerate(self.commands) if args[0] == 'systemd-run')
        firewall = self.commands.index(['ufw', 'allow', '22222/tcp'])
        self.assertLess(timer, firewall)
        self.assertEqual(port_server.INCLUDE.read_text(), 'Port 22\nPort 22222\n')
        self.assertIn('PasswordAuthentication no', port_server.MAIN.read_text())
        self.assertNotIn('\nPort 22', port_server.MAIN.read_text())
        self.assertEqual(port_server.JAIL.read_text(), '[sshd]\nport = 22,22222\n')

    def test_apply_failure_restores_original_config_and_removes_added_rule(self):
        self.fail_apply = True
        with self.assertRaisesRegex(RuntimeError, 'invalid config'):
            port_server.prepare({'ssh_new_port': 22222}, self.job)
        self.assertEqual(port_server.MAIN.read_text(), 'Port 22\nPasswordAuthentication no\n')
        self.assertFalse(port_server.INCLUDE.exists())
        self.assertTrue(port_server.read_state(self.job)['rolled_back'])
        self.assertIn(['ufw', '--force', 'delete', 'allow', '22222/tcp'], self.commands)

    def test_existing_commented_firewall_rule_is_not_deleted_on_rollback(self):
        self.rules = "ufw allow 22222/tcp comment 'existing rule'"
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        port_server.rollback(self.job)
        self.assertFalse(any(args[:3] == ['ufw', '--force', 'delete'] for args in self.commands))

    def test_commit_requires_fresh_connection_on_new_port(self):
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        with self.assertRaisesRegex(RuntimeError, 'новое SSH'):
            port_server.commit(self.job)
        self.assertFalse(port_server.read_state(self.job)['committed'])
        with patch.dict(os.environ, {'SSH_CONNECTION': '203.0.113.1 51000 203.0.113.2 22222'}):
            with self.assertRaises(RuntimeError):
                port_server.commit(self.job)
            port_server.switch(self.job)
            self.assertFalse(port_server.read_state(self.job)['committed'])
            port_server.commit(self.job)
        self.assertEqual(port_server.INCLUDE.read_text(), 'Port 22222\n')
        self.assertTrue(port_server.read_state(self.job)['committed'])
        self.assertFalse(port_server.PENDING.exists())
        port_server.rollback(self.job)
        self.assertEqual(port_server.INCLUDE.read_text(), 'Port 22222\n')

    def test_socket_activation_sets_explicit_listeners_and_restores_dropin(self):
        self.socket_active = True
        port_server.SOCKET.write_text('[Socket]\nBacklog=128\n')
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        self.assertIn('ListenStream=\nListenStream=22\nListenStream=22222', port_server.SOCKET.read_text())
        self.assertIn(['systemctl', 'restart', 'ssh.socket'], self.commands)
        port_server.rollback(self.job)
        self.assertEqual(port_server.SOCKET.read_text(), '[Socket]\nBacklog=128\n')

    def test_parallel_or_repeated_job_and_container_port_conflict_fail_closed(self):
        self.docker_ports = '0.0.0.0:22220-22225->8000-8005/tcp'
        with patch.object(port_server.shutil, 'which', return_value='/usr/bin/docker'), self.assertRaisesRegex(ValueError, 'контейнером'):
            port_server.prepare({'ssh_new_port': 22222}, self.job)
        self.assertFalse(port_server.PENDING.exists())
        self.docker_ports = ''
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        with self.assertRaises(RuntimeError):
            port_server.prepare({'ssh_new_port': 22222}, self.job)
        another = self.root / 'another'
        another.mkdir()
        with self.assertRaisesRegex(RuntimeError, 'незавершённая'):
            port_server.prepare({'ssh_new_port': 22223}, another)

    def test_match_block_ports_are_not_silently_removed(self):
        content = 'Port 22\nMatch User test\n  AllowTcpForwarding no\n'
        cleaned = port_server.clean_main(content)
        self.assertNotIn('Port 22', cleaned)
        self.assertIn('Match User test\n  AllowTcpForwarding no', cleaned)

    def test_effective_extra_ports_abort_before_timer_or_mutation(self):
        with patch.object(port_server, 'effective_ports', return_value={22, 2222}), self.assertRaises(RuntimeError):
            port_server.prepare({'ssh_new_port': 22222}, self.job)
        self.assertFalse(any(args[0] == 'systemd-run' for args in self.commands))
        self.assertFalse(port_server.PENDING.exists())


    def test_failed_confirmation_after_switch_still_allows_timer_rollback(self):
        port_server.prepare({'ssh_new_port': 22222}, self.job)
        with patch.dict(os.environ, {'SSH_CONNECTION': '203.0.113.1 51000 203.0.113.2 22222'}):
            port_server.switch(self.job)
        self.assertFalse(port_server.read_state(self.job)['committed'])
        port_server.rollback(self.job)
        self.assertEqual(port_server.MAIN.read_text(), 'Port 22\nPasswordAuthentication no\n')
        self.assertTrue(port_server.read_state(self.job)['rolled_back'])
