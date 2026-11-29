from support import runtime_root
import hashlib
import io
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
