import contextlib
from typing import Any
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dev"))
import assist
import collect
import remote
import reports


class ReportTests(unittest.TestCase):
    def test_nested_access_links_are_redacted_without_breaking_json(self):
        value = {
            "task": "vless://" + "private-connection",
            "items": [{"password": "confidential"}],
        }
        sanitized = reports.sanitize(value)
        self.assertEqual(sanitized["task"], "[ACCESS_LINK]")
        self.assertEqual(sanitized["items"][0]["password"], "[REDACTED]")
        self.assertNotIn("confidential", json.dumps(sanitized))

    def test_private_key_block_and_bearer_are_redacted(self):
        key = "-----BEGIN " + "PRIVATE KEY-----\nsecret\n-----END " + "PRIVATE KEY-----"
        self.assertEqual(reports.redact(key), "[PRIVATE_KEY]")
        self.assertEqual(reports.redact("Bearer fixture-token"), "Bearer [TOKEN]")

    def test_plain_text_and_numbers_survive_sanitizing(self):
        value = {"count": 3, "state": "running", "success": True, "rows": [None]}
        self.assertEqual(reports.sanitize(value), value)

    def test_report_is_private_and_contains_handoff_task(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(reports, "private_root", return_value=Path(temporary).resolve()),
        ):
            path = reports.write_report(
                "handoff", {"task": "implement feature", "signals": []}
            )
            self.assertTrue(path.is_relative_to(Path(temporary).resolve()))
            self.assertIn("implement feature", path.read_text(encoding="utf-8"))
            self.assertTrue(path.with_name("details.json").is_file())

    def test_relative_private_pointer_is_rejected(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(reports, "ROOT", Path(temporary).resolve()),
            patch.dict(os.environ, {"VPS_MIGRATION_PRIVATE_ROOT": ""}),
        ):
            (Path(temporary).resolve() / ".private-root").write_text("relative")
            with self.assertRaises(ValueError):
                reports.private_root()


class CollectionTests(unittest.TestCase):
    def test_git_paths_with_spaces_are_kept(self):
        def git(*args):
            if args[0] == "status":
                return " M docs/a b.md\0?? new file.py\0"
            if args[0] == "rev-parse":
                return "head\n"
            return ""

        with (
            patch.object(collect, "git", side_effect=git),
            patch.object(
                collect.subprocess, "run", return_value=SimpleNamespace(returncode=0)
            ),
        ):
            result = collect.git_state()
        self.assertEqual(
            [row["path"] for row in result["changes"]], ["docs/a b.md", "new file.py"]
        )

    def test_search_is_literal_case_insensitive_and_bounded(self):
        with patch.object(
            collect, "public_sources", return_value={"a.py": "WARP\nwarp\n.*literal"}
        ):
            result = collect.find("warp", limit=1)
            literal = collect.find(".*")
        self.assertEqual(
            (result["total"], len(result["matches"]), result["truncated"]), (2, 1, True)
        )
        self.assertEqual(literal["total"], 1)

    def test_search_redacts_access_links(self):
        with patch.object(
            collect,
            "public_sources",
            return_value={"a.py": "vless://" + "private-fixture"},
        ):
            result = collect.find("vless")
        self.assertNotIn("private-fixture", json.dumps(result))

    def test_invalid_newer_qa_is_not_silently_hidden(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(collect, "private_root", return_value=Path(temporary).resolve()),
        ):
            old = Path(temporary).resolve() / "qa/old/summary.json"
            new = Path(temporary).resolve() / "qa/new/summary.json"
            for p in [old, new]:
                p.parent.mkdir(parents=True)
            old.write_text(json.dumps({"success": True}))
            new.write_text("{broken")
            os.utime(old, (100, 100))
            os.utime(new, (200, 200))
            result = collect.latest_qa()
        self.assertEqual(result["skipped_invalid"], 1)
        self.assertTrue(result["success"])

    def test_summary_outside_private_root_is_rejected(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                collect, "private_root", return_value=Path(temporary).resolve() / "private"
            ),
        ):
            with self.assertRaises(ValueError):
                collect.log_signals(Path(temporary).resolve() / "outside.json")

    def test_log_path_cannot_escape_private_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "private"
            root.mkdir()
            outside = Path(temporary).resolve() / "outside.log"
            outside.write_text("ERROR sensitive-outside")
            summary = root / "summary.json"
            summary.write_text(
                json.dumps(
                    {"results": [{"id": "x", "status": "failed", "log": str(outside)}]}
                )
            )
            with patch.object(collect, "private_root", return_value=root):
                result = collect.log_signals(summary)
        self.assertEqual(result["findings"][0]["reason"], "log_outside_private_root")
        self.assertNotIn("sensitive-outside", json.dumps(result))

    def test_only_failed_logs_are_read_and_excerpts_are_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            log = root / "failed.log"
            log.write_text(("ERROR fixture\n" * 100), encoding="utf-8")
            summary = root / "summary.json"
            summary.write_text(
                json.dumps(
                    {
                        "results": [
                            {"id": "good", "status": "passed", "log": "/outside"},
                            {"id": "bad", "status": "failed", "log": str(log)},
                        ]
                    }
                )
            )
            with patch.object(collect, "private_root", return_value=root):
                result = collect.log_signals(summary)
        self.assertEqual(result["total"], 1)
        self.assertEqual(len(result["findings"][0]["excerpts"]), 12)

    def test_nested_analyzer_result_is_extracted_without_extra_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            log = root / "analysis.log"
            log.write_text(
                json.dumps(
                    {
                        "success": False,
                        "problems": [
                            {
                                "id": "ruff",
                                "status": "findings",
                                "count": 2,
                                "password": "fixture-secret",
                            }
                        ],
                    }
                )
            )
            summary = root / "summary.json"
            summary.write_text(
                json.dumps(
                    {"results": [{"id": "static", "status": "failed", "log": str(log)}]}
                )
            )
            with patch.object(collect, "private_root", return_value=root):
                result = collect.log_signals(summary)
        self.assertEqual(result["findings"][0]["nested_problems"][0]["count"], 2)
        self.assertNotIn("fixture-secret", json.dumps(result))

    def test_large_binary_log_uses_tail_and_replaces_bad_encoding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            log = root / "bad.log"
            log.write_bytes(b"x" * (300 * 1024) + b"\nERROR final \xff\n")
            summary = root / "summary.json"
            summary.write_text(
                json.dumps(
                    {"results": [{"id": "bad", "status": "failed", "log": str(log)}]}
                )
            )
            with patch.object(collect, "private_root", return_value=root):
                result = collect.log_signals(summary)
        self.assertIn("ERROR final", result["findings"][0]["excerpts"][-1])


class RemoteCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.key = self.root / "key"
        self.key.write_text("not-a-real-key")
        self.known = self.root / "known"
        self.known.write_text("fixture")
        self.connection = self.root / "connection.json"
        self.value: dict[str, Any] = {
            "host": "203.0.113.10",
            "key": str(self.key),
            "known_hosts": str(self.known),
        }
        self.write()

    def write(self):
        self.connection.write_text(json.dumps(self.value))

    def test_no_permission_means_no_connection_or_file_read(self):
        with patch.object(remote.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                remote.collect(self.connection)
            run.assert_not_called()

    def test_connection_must_be_private(self):
        with (
            patch.object(remote, "private_root", return_value=self.root / "different"),
            self.assertRaises(ValueError),
        ):
            remote.collect(self.connection, allowed=True)

    def test_invalid_host_and_boolean_port_are_rejected_before_ssh(self):
        changes: list[dict[str, Any]] = [
            {"host": "host; execute-command"},
            {"port": True},
            {"port": 0},
        ]
        for change in changes:
            self.value.update(change)
            self.write()
            with (
                patch.object(remote, "private_root", return_value=self.root),
                patch.object(remote.subprocess, "run") as run,
            ):
                with self.assertRaises(ValueError):
                    remote.collect(self.connection, allowed=True)
                run.assert_not_called()
            self.value = {
                "host": "203.0.113.10",
                "key": str(self.key),
                "known_hosts": str(self.known),
            }

    def test_ssh_is_strict_and_uses_fixed_read_only_probe(self):
        response = {
            "services": {"ssh": "active"},
            "containers": [{"name": "fixture", "state": "running"}],
            "docker_query_ok": True,
        }
        with (
            patch.object(remote, "private_root", return_value=self.root),
            patch.object(
                remote.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(response).encode()
                ),
            ) as run,
        ):
            result = remote.collect(self.connection, allowed=True)
        command = run.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("PasswordAuthentication=no", command)
        self.assertEqual(command[-1], "python3 -")
        self.assertEqual(run.call_args.kwargs["input"], remote.PROBE.encode())
        self.assertEqual(result["signals"], [])

    def test_inactive_services_and_containers_produce_signals(self):
        response = {
            "services": {"ssh": "inactive"},
            "containers": [{"state": "exited"}],
            "docker_query_ok": False,
        }
        with (
            patch.object(remote, "private_root", return_value=self.root),
            patch.object(
                remote.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(response).encode()
                ),
            ),
        ):
            result = remote.collect(self.connection, allowed=True)
        self.assertEqual(len(result["signals"]), 3)

    def test_ssh_failure_does_not_echo_remote_stderr(self):
        with (
            patch.object(remote, "private_root", return_value=self.root),
            patch.object(
                remote.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=255, stderr=b"private-data"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "^ssh_probe_failed$"):
                remote.collect(self.connection, allowed=True)


class AssistCliTests(unittest.TestCase):
    def test_server_command_without_permission_never_calls_ssh(self):
        with (
            patch.object(sys, "argv", ["assist.py", "server"]),
            patch.object(remote, "collect") as probe,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            code = assist.main()
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(output.getvalue())["success"])
        probe.assert_not_called()

    def test_handoff_prints_one_json_and_writes_details(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(reports, "private_root", return_value=Path(temporary).resolve()),
            patch.object(sys, "argv", ["assist.py", "handoff", "--task", "next task"]),
            patch.object(
                collect,
                "inspect",
                return_value={"signals": [], "qa": {"available": False}},
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            code = assist.main()
            result = json.loads(output.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(len(output.getvalue().splitlines()), 1)
            self.assertNotIn("next task", output.getvalue())
            self.assertIn(
                "next task", Path(result["report"]).read_text(encoding="utf-8")
            )


class ExternalStorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name).resolve()
        self.root = self.home / "checkout"
        self.root.mkdir()
        self.storage = __import__("storage")
        self.environment = patch.dict(os.environ, {}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.user_home = patch.object(self.storage.Path, "home", return_value=self.home)
        self.user_home.start()
        self.addCleanup(self.user_home.stop)

    def test_default_storage_is_outside_checkout(self):
        result = self.storage.private_root(self.root)
        self.assertEqual(result, self.home / ".vps-migration/private")
        self.assertFalse(result.is_relative_to(self.root))

    def test_external_configuration_is_used(self):
        config = self.home / ".vps-migration/private-root"
        config.parent.mkdir()
        config.write_text(str(self.home / "external"))
        self.assertEqual(self.storage.private_root(self.root), self.home / "external")

    def test_environment_has_priority(self):
        (self.root / ".private-root").write_text("relative-invalid")
        with patch.dict(
            os.environ, {"VPS_MIGRATION_PRIVATE_ROOT": str(self.home / "environment")}
        ):
            self.assertEqual(
                self.storage.private_root(self.root), self.home / "environment"
            )

    def test_storage_inside_checkout_is_rejected(self):
        with patch.dict(
            os.environ, {"VPS_MIGRATION_PRIVATE_ROOT": str(self.root / "private")}
        ):
            with self.assertRaisesRegex(ValueError, "inside_repository"):
                self.storage.private_root(self.root)

    def test_relative_environment_is_rejected(self):
        with patch.dict(os.environ, {"VPS_MIGRATION_PRIVATE_ROOT": "relative"}):
            with self.assertRaises(ValueError):
                self.storage.private_root(self.root)

    def test_audit_detects_even_untracked_private_directory(self):
        import audit

        (self.root / "private-vpn").mkdir()
        self.assertEqual(
            audit.checkout_findings(self.root),
            [{"file": "private-vpn", "rule": "private_checkout_entry"}],
        )

    def test_clean_checkout_has_no_private_entries(self):
        import audit

        self.assertEqual(audit.checkout_findings(self.root), [])


if __name__ == "__main__":
    unittest.main()
