import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    with tempfile.TemporaryDirectory(prefix="vps-smoke-") as temporary:
        base = Path(temporary)
        environment = dict(os.environ, VPS_MIGRATION_HOME=str(base / "install"))
        commands = [
            [
                sys.executable,
                "-X",
                "utf8",
                str(ROOT / "scripts/migration/migrate.py"),
                "--check",
            ],
            [
                sys.executable,
                "-X",
                "utf8",
                str(ROOT / "scripts/migration/build_portable.py"),
                "--output",
                str(base / "build"),
            ],
            [
                sys.executable,
                "-X",
                "utf8",
                str(base / "build/vps-migration.pyz"),
                "--check",
            ],
        ]
        for index, command in enumerate(commands):
            process = subprocess.run(
                command,
                cwd=ROOT,
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=120,
            )
            if process.returncode:
                print(
                    json.dumps(
                        {
                            "success": False,
                            "stage": index,
                            "exit_code": process.returncode,
                        }
                    )
                )
                return 1
    print(json.dumps({"success": True, "stages": 3, "ssh": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
