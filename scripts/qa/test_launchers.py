import hashlib
from unittest.mock import patch
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "scripts/migration/vps_migration/packaging/templates"


def bash_path(path):
    value = Path(path).as_posix()
    if os.name == "nt":
        return "/" + value[0].lower() + value[2:]
    return value


def bash_executable():
    if os.name == "nt":
        candidate = Path(sys.executable).parents[2] / "usr/bin/bash.exe"
        if candidate.exists():
            return str(candidate)
        git = shutil.which("git")
        if git:
            candidate = Path(git).resolve().parents[1] / "bin/bash.exe"
            if candidate.exists():
                return str(candidate)
        return None
    return shutil.which("bash")


class BashLauncherTests(unittest.TestCase):
    def setUp(self):
        self.bash = bash_executable()
        if not self.bash:
            self.skipTest("Native Bash unavailable")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.package = self.root / "fixture.pyz"
        self.package.write_text(
            'import json,os,sys; from pathlib import Path; Path(os.environ["CAPTURE_FILE"]).write_text(json.dumps(sys.argv[1:])); sys.exit(int(os.environ.get("PACKAGE_EXIT", "0")))'
        )
        self.capture = self.root / "capture.json"
        self.calls = self.root / "calls.txt"
        self.environment = dict(
            os.environ,
            REAL_PYTHON=bash_path(sys.executable),
            TMPDIR=bash_path(self.root),
            FIXTURE_PACKAGE=bash_path(self.package),
            CAPTURE_FILE=str(self.capture),
            CALL_LOG=bash_path(self.calls),
        )
        (self.root / "python3").write_text("""#!/usr/bin/env bash
if [[ ${OLD_PYTHON:-0} == 1 && "$1" == -c && "$2" == *version_info* ]]; then exit 1; fi
exec "$REAL_PYTHON" "$@"
""")
        (self.root / "curl").write_text("""#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
    if [[ "$1" == --output ]]; then shift; output="$1"; fi
    shift
done
printf '%s\\n' "$output" > "$CALL_LOG"
if [[ ${DOWNLOAD_FAIL:-0} == 1 ]]; then exit 22; fi
cp "$FIXTURE_PACKAGE" "$output"
""")
        for name in ["python3", "curl"]:
            path = self.root / name
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))
            path.chmod(0o755)

    def launch(self, digest=None, **environment):
        digest = digest or hashlib.sha256(self.package.read_bytes()).hexdigest()
        text = (
            (TEMPLATES / "run.sh.in")
            .read_text(encoding="utf-8")
            .replace("@PACKAGE_URL@", "https://example.org/package")
            .replace("@PACKAGE_SHA256@", digest)
        )
        launcher = self.root / "launcher.sh"
        launcher.write_text(text, encoding="utf-8", newline="\n")
        self.environment.update(environment)
        result = subprocess.run(
            [
                self.bash,
                "-c",
                'export PATH="$1:/usr/bin:/bin:$PATH"; shift; exec "$BASH" "$@"',
                "test",
                bash_path(self.root),
                bash_path(launcher),
                "--check",
                "--options",
                "path with spaces.json",
            ],
            env=self.environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(
            list(self.root.glob("tmp.*")),
            [],
            "Temporary download directory was not removed",
        )
        return result

    def test_old_python_stops_before_download(self):
        result = self.launch(OLD_PYTHON="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.capture.exists())

    def test_check_without_tty_preserves_arguments(self):
        result = self.launch()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(
            json.loads(self.capture.read_text()),
            ["--check", "--options", "path with spaces.json"],
        )

    def test_bad_hash_never_launches_package(self):
        result = self.launch(digest="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.capture.exists())

    def test_download_failure_never_launches_package(self):
        result = self.launch(DOWNLOAD_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.capture.exists())

    def test_migration_failure_propagates_exit_code(self):
        self.assertEqual(self.launch(PACKAGE_EXIT="23").returncode, 23)


class PowerShellLauncherTests(unittest.TestCase):
    def setUp(self):
        self.shell = shutil.which("powershell") or shutil.which("pwsh")
        if not self.shell:
            self.skipTest("PowerShell unavailable")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def launch(self, old=False, corrupt=False, download=False, failure=False):
        digest = hashlib.sha256(b"fixture").hexdigest()
        text = (
            (TEMPLATES / "run.ps1.in")
            .read_text(encoding="utf-8")
            .replace("@PACKAGE_URL@", "https://example.org/package")
            .replace("@PACKAGE_SHA256@", "0" * 64 if corrupt else digest)
        )
        launcher = self.root / "launcher.ps1"
        launcher.write_text(text, encoding="utf-8")
        capture = self.root / "capture.json"
        script = """$global:events = @()
$global:downloaded = $null
function python {
    if ($args[0] -eq '-c') { $global:LASTEXITCODE = OLD; return }
    $global:events += ,@($args)
    $global:LASTEXITCODE = FAIL
}
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $Uri, $OutFile)
    $global:downloaded = $OutFile
    if (DOWNLOAD) { throw 'fixture download error' }
    [IO.File]::WriteAllBytes($OutFile, [Text.Encoding]::UTF8.GetBytes('fixture'))
}
try { & 'LAUNCHER' '--check' '--options' 'path with spaces.json'; $ok = $true }
catch { $ok = $false; $failureText = $_.Exception.Message }
$remaining = $false
if ($global:downloaded) { $remaining = Test-Path -LiteralPath $global:downloaded }
@{ok=$ok; error=$failureText; events=@($global:events); remaining=$remaining; downloaded=($null -ne $global:downloaded)} | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 -LiteralPath 'CAPTURE'
"""
        script = (
            script.replace("OLD", "1" if old else "0")
            .replace("FAIL", "23" if failure else "0")
            .replace("DOWNLOAD", "$true" if download else "$false")
        )
        script = script.replace("LAUNCHER", str(launcher).replace("'", "''")).replace(
            "CAPTURE", str(capture).replace("'", "''")
        )
        wrapper = self.root / "test.ps1"
        wrapper.write_text(script, encoding="utf-8")
        shell = self.shell
        if shell is None:
            raise RuntimeError("PowerShell unavailable")
        process = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-File", str(wrapper)],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        return json.loads(capture.read_text(encoding="utf-8-sig"))

    def test_old_python_stops_before_download(self):
        result = self.launch(old=True)
        self.assertFalse(result["ok"])
        self.assertFalse(result["downloaded"])

    def test_arguments_are_preserved_and_package_is_removed(self):
        result = self.launch()
        self.assertTrue(result["ok"])
        self.assertFalse(result["remaining"])
        arguments = result["events"][0]
        self.assertEqual(
            arguments[-3:], ["--check", "--options", "path with spaces.json"]
        )

    def test_bad_hash_never_runs_package_and_cleans_file(self):
        result = self.launch(corrupt=True)
        self.assertFalse(result["ok"])
        self.assertFalse(result["remaining"])
        self.assertEqual(result["events"], [])

    def test_download_failure_is_reported(self):
        result = self.launch(download=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["events"], [])

    def test_migration_failure_is_reported_and_cleaned(self):
        result = self.launch(failure=True)
        self.assertFalse(result["ok"])
        self.assertFalse(result["remaining"])


class LauncherReleaseIdentityTests(unittest.TestCase):
    def test_template_change_creates_a_new_immutable_release(self):
        sys.path.insert(0, str(ROOT / "scripts/migration"))
        from vps_migration.packaging import build

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            (source / "templates").mkdir(parents=True)
            shutil.copy2(build.HERE / "portable.py", source / "portable.py")
            for name in ["run.sh.in", "run.ps1.in"]:
                shutil.copy2(TEMPLATES / name, source / "templates" / name)
            with patch.object(build, "HERE", source):
                first = build.build(base / "first")
                template = source / "templates/run.sh.in"
                template.write_bytes(template.read_bytes() + b"\n")
                second = build.build(base / "second")
            self.assertNotEqual(first["sha256"], second["sha256"])
            self.assertNotEqual(first["tag"], second["tag"])


if __name__ == "__main__":
    unittest.main()
