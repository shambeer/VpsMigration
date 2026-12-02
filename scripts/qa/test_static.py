import json
import contextlib
import io
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

import static


class StaticCheckTests(unittest.TestCase):
    def test_runtime_and_test_scopes_resolve_bundled_qa_and_storage(self):
        rows = static.specifications('lint')
        for name in ['mypy_runtime', 'mypy_tests']:
            scope = next(row for row in rows if row['id'] == name)
            self.assertTrue({'scripts/migration', 'scripts/qa', 'scripts/release', 'scripts'} <= set(scope['paths']))

    def process(self, value, code=0):
        return SimpleNamespace(
            stdout=json.dumps(value).encode(), stderr=b"", returncode=code
        )

    def test_dependency_audit_requires_network_permission(self):
        row = static.specifications("dependencies")[0]
        self.assertEqual(row["blocked"], "requires_allow_network")
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(static.subprocess, "run") as run,
        ):
            result = static.execute(row, Path(sys.executable), Path(temporary))
        self.assertEqual(result["status"], "blocked")
        run.assert_not_called()

    def test_dependency_audit_requires_explicit_environment_scope(self):
        row = static.specifications("dependencies", network=True)[0]
        self.assertEqual(row["blocked"], "requires_audit_environment")

    def test_approved_dependency_audit_uses_selected_environment(self):
        row = static.specifications("dependencies", network=True, environment=True)[0]
        self.assertNotIn("blocked", row)
        self.assertIn("--local", row["args"])
        self.assertNotIn("--fix", row["args"])

    def test_offline_group_never_contains_dependency_service(self):
        rows = static.specifications("offline")
        self.assertNotIn("pip_audit", [row["module"] for row in rows])
        self.assertIn("bandit", [row["module"] for row in rows])

    def test_lint_includes_all_separate_mypy_scopes(self):
        rows = static.specifications("lint")
        self.assertEqual(sum(row["module"] == "mypy" for row in rows), 5)
        self.assertTrue(all("--fix" not in row["args"] for row in rows))

    def test_bandit_json_is_quiet_without_suppression(self):
        row = static.specifications("security")[0]
        self.assertIn("-q", row["args"])
        self.assertIn("--ignore-nosec", row["args"])
        self.assertNotIn("--exit-zero", row["args"])

    def test_empty_valid_ruff_result_passes(self):
        self.assertEqual(static.classify("ruff", self.process([]))["status"], "passed")

    def test_ruff_findings_are_not_reported_as_passed(self):
        result = static.classify("ruff", self.process([{"code": "F821"}], 1))
        self.assertEqual((result["status"], result["count"]), ("findings", 1))

    def test_invalid_json_is_a_tool_error(self):
        result = static.classify(
            "ruff", SimpleNamespace(stdout=b"broken", returncode=1)
        )
        self.assertEqual(result["reason"], "invalid_tool_json")

    def test_bad_ruff_rows_do_not_become_empty_success(self):
        self.assertEqual(
            static.classify("ruff", self.process(["bad"]))["status"], "error"
        )

    def test_nonzero_empty_output_cannot_be_green(self):
        result = static.classify("ruff", self.process([], 1))
        self.assertEqual(result["status"], "error")

    def test_bandit_unscanned_files_are_an_error(self):
        result = static.classify(
            "bandit", self.process({"results": [], "errors": ["unreadable"]})
        )
        self.assertEqual(result["reason"], "files_not_scanned")

    def test_bandit_findings_are_counted(self):
        result = static.classify(
            "bandit", self.process({"results": [{"test_id": "B101"}], "errors": []}, 1)
        )
        self.assertEqual(result["codes"], {"B101": 1})

    def test_skipped_dependency_is_incomplete_not_safe(self):
        result = static.classify(
            "pip_audit", self.process({"dependencies": [{"skip_reason": "unknown"}]})
        )
        self.assertEqual(result["reason"], "dependencies_skipped")

    def test_dependency_findings_are_counted(self):
        result = static.classify(
            "pip_audit",
            self.process({"dependencies": [{"vulns": [{"id": "TEST-ID"}]}]}, 1),
        )
        self.assertEqual((result["status"], result["count"]), ("findings", 1))

    def test_malformed_dependency_schema_is_an_error(self):
        result = static.classify(
            "pip_audit", self.process({"dependencies": [{"vulns": "bad"}]})
        )
        self.assertEqual(result["status"], "error")

    def test_mypy_fatal_error_is_not_a_type_finding(self):
        result = static.classify(
            "mypy", SimpleNamespace(stdout=b"duplicate module", returncode=2)
        )
        self.assertEqual(result["reason"], "tool_error")

    def test_mypy_error_codes_are_summarized(self):
        process = SimpleNamespace(
            stdout=b"a.py:3: error: bad value  [arg-type]\n", returncode=1
        )
        result = static.classify("mypy", process)
        self.assertEqual(result["codes"], {"arg-type": 1})

    def test_missing_tool_is_blocked_before_scan(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                static.subprocess, "run", return_value=SimpleNamespace(returncode=3)
            ) as run,
        ):
            result = static.execute(
                static.specifications("lint")[0], Path(sys.executable), Path(temporary)
            )
        self.assertEqual(result["reason"], "tool_not_installed")
        self.assertEqual(run.call_count, 1)

    def test_mypy_spec_is_not_mutated_by_execution(self):
        row = static.specifications("lint")[1]
        before = list(row["args"])
        response = [
            SimpleNamespace(returncode=0),
            SimpleNamespace(returncode=0, stdout=b"", stderr=b""),
        ]
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(static.subprocess, "run", side_effect=response),
        ):
            static.execute(row, Path(sys.executable), Path(temporary))
        self.assertEqual(row["args"], before)


class DependencyCacheTests(unittest.TestCase):
    def test_dependency_audit_uses_external_cache_without_changing_specification(self):
        row = static.specifications('dependencies', True, True)[0]
        original = list(row['args'])
        responses = [
            SimpleNamespace(returncode=0, stdout=b'', stderr=b''),
            SimpleNamespace(returncode=0, stdout=b'{"dependencies":[]}', stderr=b''),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch.object(static.subprocess, 'run', side_effect=responses) as run:
                result = static.execute(row, Path(sys.executable), directory)
            command = run.call_args.args[0]
            index = command.index('--cache-dir')
            self.assertEqual(Path(command[index + 1]), directory / 'cache-pip_audit')
            self.assertEqual(result['status'], 'passed')
            self.assertEqual(row['args'], original)


class OfflineSmokeTests(unittest.TestCase):
    def test_check_cannot_open_ssh_scp_or_prompt(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "migration"))
        from vps_migration.cli import wizard

        with (
            patch.object(
                wizard.Connection, "ssh", side_effect=AssertionError("unexpected SSH")
            ) as ssh,
            patch.object(
                wizard.Connection,
                "upload",
                side_effect=AssertionError("unexpected upload"),
            ) as upload,
            patch.object(
                wizard.Connection,
                "download",
                side_effect=AssertionError("unexpected download"),
            ) as download,
            patch.object(
                wizard.subprocess,
                "run",
                side_effect=AssertionError("unexpected subprocess"),
            ),
            patch("builtins.input", side_effect=AssertionError("unexpected prompt")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            wizard.execute_wizard(SimpleNamespace(check=True))
        ssh.assert_not_called()
        upload.assert_not_called()
        download.assert_not_called()


if __name__ == "__main__":
    unittest.main()
