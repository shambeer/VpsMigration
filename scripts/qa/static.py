import argparse
import collections
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from storage import private_root

ROOT = Path(__file__).resolve().parents[2]

SCOPES = [
    (
        "runtime",
        [
            "scripts/migration/vps_migration",
            "scripts/migration/migrate.py",
            "scripts/migration/remote.py",
            "scripts/migration/build_portable.py",
        ],
        ["scripts/migration", "scripts/qa", "scripts/release", "scripts"],
        "linux",
    ),
    (
        "tests",
        ["scripts/migration/tests"],
        ["scripts/migration/tests", "scripts/migration", "scripts/qa", "scripts/release", "scripts"],
        "win32",
    ),
    (
        "qa",
        ["scripts/qa"],
        [
            "scripts/qa",
            "scripts/release",
            "scripts/dev",
            "scripts/migration",
            "scripts",
        ],
        "win32",
    ),
    (
        "dev",
        ["scripts/dev"],
        [
            "scripts/dev",
            "scripts/qa",
            "scripts/release",
            "scripts/migration",
            "scripts",
        ],
        "win32",
    ),
    (
        "release",
        ["scripts/release", "scripts/storage.py"],
        [
            "scripts/release",
            "scripts",
            "scripts/qa",
            "scripts/dev",
            "scripts/migration",
        ],
        "win32",
    ),
]


def tool_python(selected=None):
    if selected:
        return Path(selected).resolve()
    configured = os.environ.get("VPS_QUALITY_PYTHON")
    pointer = Path.home() / ".vps-migration/quality-python"
    if configured:
        return Path(configured).expanduser().resolve()
    if pointer.exists():
        return Path(pointer.read_text(encoding="utf-8").strip()).expanduser().resolve()
    return Path(sys.executable)


def specifications(group, network=False, environment=False):
    rows = []
    if group in ["lint", "offline", "all"]:
        rows.append(
            {
                "id": "ruff",
                "module": "ruff",
                "args": [
                    "check",
                    "scripts",
                    "--select",
                    "E4,E7,E9,F,B,S",
                    "--target-version",
                    "py311",
                    "--output-format",
                    "json",
                    "--no-cache",
                ],
            }
        )
        for name, files, paths, platform in SCOPES:
            rows.append(
                {
                    "id": "mypy_" + name,
                    "module": "mypy",
                    "paths": paths,
                    "args": [
                        "--python-version",
                        "3.11",
                        "--check-untyped-defs",
                        "--follow-imports=silent",
                        "--show-error-codes",
                        "--no-error-summary",
                        "--no-pretty",
                        "--platform",
                        platform,
                        *files,
                    ],
                }
            )
    if group in ["security", "offline", "all"]:
        rows.append(
            {
                "id": "bandit",
                "module": "bandit",
                "args": ["-r", "scripts", "-f", "json", "--ignore-nosec", "-q"],
            }
        )
    if group in ["dependencies", "all"]:
        row = {
            "id": "pip_audit",
            "module": "pip_audit",
            "args": ["--local", "--format", "json", "--progress-spinner", "off"],
            "scope": "selected Python environment; not Docker or OS",
        }
        if not network:
            row["blocked"] = "requires_allow_network"
        elif not environment:
            row["blocked"] = "requires_audit_environment"
        rows.append(row)
    return rows


def classify(module, process):
    text = process.stdout.decode("utf-8", errors="replace")
    if module == "mypy":
        rows = [
            match.group(1)
            for match in re.finditer(r": error: .*?\[([^]]+)\]\s*$", text, re.M)
        ]
        if process.returncode not in [0, 1] or (process.returncode == 1 and not rows):
            return {"status": "error", "reason": "tool_error"}
        return {
            "status": "findings" if rows else "passed",
            "count": len(rows),
            "codes": dict(collections.Counter(rows)),
        }
    try:
        value = json.loads(text)
    except ValueError:
        return {"status": "error", "reason": "invalid_tool_json"}
    if process.returncode not in [0, 1]:
        return {"status": "error", "reason": "tool_error"}
    if module == "ruff":
        if not isinstance(value, list):
            return {"status": "error", "reason": "invalid_tool_schema"}
        if any(
            not isinstance(row, dict) or not isinstance(row.get("code"), str)
            for row in value
        ):
            return {"status": "error", "reason": "invalid_tool_schema"}
        rows = [row["code"] for row in value]
    elif module == "bandit":
        if not isinstance(value, dict) or not isinstance(value.get("results"), list):
            return {"status": "error", "reason": "invalid_tool_schema"}
        if value.get("errors"):
            return {"status": "error", "reason": "files_not_scanned"}
        if any(
            not isinstance(row, dict) or not isinstance(row.get("test_id"), str)
            for row in value["results"]
        ):
            return {"status": "error", "reason": "invalid_tool_schema"}
        rows = [row["test_id"] for row in value["results"]]
    else:
        if not isinstance(value, dict) or not isinstance(
            value.get("dependencies"), list
        ):
            return {"status": "error", "reason": "invalid_tool_schema"}
        if any(not isinstance(row, dict) for row in value["dependencies"]):
            return {"status": "error", "reason": "invalid_tool_schema"}
        if any(row.get("skip_reason") for row in value["dependencies"]):
            return {"status": "error", "reason": "dependencies_skipped"}
        if any(not isinstance(row.get("vulns"), list) for row in value["dependencies"]):
            return {"status": "error", "reason": "invalid_tool_schema"}
        issues = [issue for row in value["dependencies"] for issue in row["vulns"]]
        if any(
            not isinstance(issue, dict) or not isinstance(issue.get("id"), str)
            for issue in issues
        ):
            return {"status": "error", "reason": "invalid_tool_schema"}
        rows = [issue["id"] for issue in issues]
    if process.returncode == 1 and not rows:
        return {"status": "error", "reason": "nonzero_without_findings"}
    return {
        "status": "findings" if rows else "passed",
        "count": len(rows),
        "codes": dict(collections.Counter(rows)),
    }


def execute(spec, python, directory):
    if spec.get("blocked"):
        return {"id": spec["id"], "status": "blocked", "reason": spec["blocked"]}
    check = subprocess.run(
        [
            str(python),
            "-c",
            "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 3)",
            spec["module"],
        ],
        capture_output=True,
        timeout=30,
    )
    if check.returncode:
        return {"id": spec["id"], "status": "blocked", "reason": "tool_not_installed"}
    arguments = list(spec["args"])
    if spec["module"] in ["mypy", "pip_audit"]:
        arguments += ["--cache-dir", str(directory / ("cache-" + spec["id"]))]
    temporary = directory / "tmp"
    temporary.mkdir(exist_ok=True)
    environment = dict(os.environ, TEMP=str(temporary), TMP=str(temporary))
    if spec.get("paths"):
        environment["MYPYPATH"] = os.pathsep.join(
            str(ROOT / path) for path in spec["paths"]
        )
    process = subprocess.run(
        [str(python), "-X", "utf8", "-m", spec["module"], *arguments],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        timeout=300,
    )
    (directory / (spec["id"] + ".stdout")).write_bytes(process.stdout)
    (directory / (spec["id"] + ".stderr")).write_bytes(process.stderr)
    return {
        "id": spec["id"],
        "exit_code": process.returncode,
        **classify(spec["module"], process),
    }


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--group",
        choices=["lint", "security", "dependencies", "offline", "all"],
        default="offline",
    )
    parser.add_argument("--tool-python")
    parser.add_argument("--allow-network", action="store_true")
    parser.add_argument("--audit-environment", action="store_true")
    args = parser.parse_args()
    directory = (
        private_root(ROOT)
        / "quality"
        / (
            datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            + "-"
            + uuid.uuid4().hex[:8]
        )
    )
    directory.mkdir(parents=True)
    results = []
    for spec in specifications(args.group, args.allow_network, args.audit_environment):
        try:
            row = execute(spec, tool_python(args.tool_python), directory)
        except subprocess.TimeoutExpired:
            row = {"id": spec["id"], "status": "error", "reason": "timeout"}
        except (OSError, ValueError, KeyError, TypeError):
            row = {
                "id": spec["id"],
                "status": "error",
                "reason": "tool_execution_failed",
            }
        results.append(row)
    result = {
        "success": all(row["status"] == "passed" for row in results),
        "results": results,
        "automatic_fixes": False,
    }
    target = directory / "summary.json"
    target.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "success": result["success"],
                "checks": len(results),
                "problems": [
                    {
                        "id": row["id"],
                        "status": row["status"],
                        "count": row.get("count"),
                        "reason": row.get("reason"),
                    }
                    for row in results
                    if row["status"] != "passed"
                ],
                "summary": str(target),
            },
            ensure_ascii=False,
        )
    )
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
