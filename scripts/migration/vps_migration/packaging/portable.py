import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

SERVER_FILES = ['remote.py', 'vps_migration/__init__.py',
                'vps_migration/core/__init__.py', 'vps_migration/core/common.py', 'vps_migration/core/selfsteal_options.py',
                'vps_migration/server/__init__.py', *['vps_migration/server/' + name for name in [
                    'worker.py', 'ssh_port.py', 'execution.py', 'stack.py', 'snapshot.py', 'relay.py', 'selfsteal.py']],
                *['vps_migration/server/maintenance/' + name for name in ['__init__.py', 'apt.py', 'cleanup.py', 'operations.py']],
                *['vps_migration/server/selfsteal_features/' + name for name in ['__init__.py', 'install.py', 'profiles.py', 'subscriptions.py', 'client_json.py', 'substore.py', 'warp.py', 'certificates.py']]]
LOCAL_FILES = ['vps_migration/cli/ssh_restore.py', 'vps_migration/cli/ssh_recovery.py', 'vps_migration/cli/ssh_port.py', 'vps_migration/core/removal.py', 'vps_migration/cli/removal.py', 'vps_migration/cli/testing.py', 'vps_migration/cli/home.py', 'vps_migration/cli/build_editor.py', 'vps_migration/core/legacy_plan.py', 'vps_migration/core/catalog.py', 'vps_migration/core/plans.py', 'migrate.py', 'vps_migration/cli/__init__.py', 'vps_migration/cli/wizard.py',
               'vps_migration/cli/console.py', 'vps_migration/cli/session.py', 'vps_migration/cli/selfsteal.py', 'vps_migration/cli/topology.py', 'vps_migration/cli/maintenance.py',
               'vps_migration/packaging/__init__.py', 'vps_migration/packaging/portable.py']
QA_FILES = [
    "scripts/migration/tests/test_removal.py",
    ".github/workflows/checks.yml",
    ".pre-commit-config.yaml",
    "AGENTS.md",
    "README.md",
    "config/README.md",
    "docs/README.md",
    "docs/agent-context.md",
    "docs/builds.md",
    "docs/check-matrix.md",
    "docs/functional-requirements.md",
    "docs/interface.md",
    "docs/migration-audit.md",
    "docs/ports.md",
    "docs/quality-progress.md",
    "docs/reports/guide-coverage-20261128.md",
    "docs/reports/linux-audit-20261128.md",
    "docs/reports/sub-store-compatibility-20261128.md",
    "docs/reports/verified-status-20261128.md",
    "docs/ruff-review.md",
    "docs/storage.md",
    "docs/upstream-configs-review.md",
    "docs/work-plan.md",
    "images/README.md",
    "requirements-quality.txt",
    "scripts/README.md",
    "scripts/dev/README.md",
    "scripts/dev/assist.py",
    "scripts/dev/collect.py",
    "scripts/dev/remote.py",
    "scripts/dev/reports.py",
    "scripts/migration/PUBLIC_README.md",
    "scripts/migration/build_portable.py",
    "scripts/migration/tests/support.py",
    "scripts/migration/tests/test_builds.py",
    "scripts/migration/tests/test_cleanup.py",
    "scripts/migration/tests/test_client_json.py",
    "scripts/migration/tests/test_maintenance_cli.py",
    "scripts/migration/tests/test_migration.py",
    "scripts/migration/tests/test_os_updates.py",
    "scripts/migration/tests/test_relay.py",
    "scripts/migration/tests/test_restored_services.py",
    "scripts/migration/tests/test_resume.py",
    "scripts/migration/tests/test_security.py",
    "scripts/migration/tests/test_selfsteal.py",
    "scripts/migration/tests/test_selfsteal_features.py",
    "scripts/migration/tests/test_snapshot.py",
    "scripts/migration/tests/test_ssh.py",
    "scripts/migration/tests/test_testing_ui.py",
    "scripts/migration/vps_migration/packaging/build.py",
    "scripts/migration/vps_migration/packaging/templates/run.ps1.in",
    "scripts/migration/vps_migration/packaging/templates/run.sh.in",
    "scripts/qa/README.md",
    "scripts/qa/audit.py",
    "scripts/qa/release.example.json",
    "scripts/qa/run.py",
    "scripts/qa/smoke.py",
    "scripts/qa/static.py",
    "scripts/qa/test_assist.py",
    "scripts/qa/test_contracts.py",
    "scripts/qa/test_deep_contracts.py",
    "scripts/qa/test_github_api.py",
    "scripts/qa/test_launchers.py",
    "scripts/qa/test_runner.py",
    "scripts/qa/test_static.py",
    "scripts/release/README.md",
    "scripts/release/github_api.py",
    "scripts/release/publish.py",
    "scripts/storage.py",
    "shambeer-quality-progress.md"
]
FILES = [*QA_FILES, '.gitignore', *['scripts/migration/' + name for name in [
    *SERVER_FILES, *LOCAL_FILES, 'README.md', 'deploy.ps1', 'deploy.sh', 'selfsteal.example.json']]]


def installation_directory(archive):
    override = os.environ.get('VPS_MIGRATION_HOME')
    if override:
        base = Path(override).expanduser()
    elif os.name == 'nt':
        base = Path(os.environ.get('LOCALAPPDATA', Path.home() / 'AppData/Local')) / 'VpsSettings/migration'
    else:
        base = Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local/share')) / 'VpsSettings/migration'
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    directory = base / digest[:16]
    if directory.is_symlink():
        raise RuntimeError('Каталог установки не должен быть символической ссылкой')
    directory.mkdir(parents=True, exist_ok=True)
    return directory.resolve()


def unpack(archive, directory):
    with zipfile.ZipFile(archive) as package:
        expected = {'__main__.py', 'manifest.json', *['payload/' + name for name in FILES]}
        names = package.namelist()
        if set(names) != expected or len(names) != len(expected):
            raise RuntimeError('В пакете отсутствуют ожидаемые файлы или есть посторонние')
        manifest = json.loads(package.read('manifest.json'))
        if manifest.get('format') != 1 or set(manifest.get('files', {})) != set(FILES):
            raise RuntimeError('Неизвестный формат пакета')
        verified = {}
        for name in FILES:
            content = package.read('payload/' + name)
            if hashlib.sha256(content).hexdigest() != manifest['files'][name]:
                raise RuntimeError('Нарушена целостность файла: ' + name)
            destination = directory / name
            if destination.is_symlink() or not destination.parent.resolve().is_relative_to(directory):
                raise RuntimeError('Недопустимый путь установки')
            if destination.exists() and destination.read_bytes() != content:
                raise RuntimeError('Локальный файл изменён; автоматическая перезапись запрещена: ' + str(destination))
            verified[destination] = content
        for destination, content in verified.items():
            if not destination.exists():
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open('xb') as target:
                    target.write(content)


def main():
    archive = Path(sys.argv[0]).resolve()
    directory = installation_directory(archive)
    unpack(archive, directory)
    print('Мигратор без Git. Локальная папка: ' + str(directory), flush=True)
    return subprocess.call([sys.executable, '-X', 'utf8', str(directory / 'scripts/migration/migrate.py'), *sys.argv[1:]])


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nОперация прервана пользователем. Уже запущенная серверная задача может продолжать работу.', file=sys.stderr)
        sys.exit(130)
    except Exception as error:
        print('Ошибка переносимого пакета: ' + str(error), file=sys.stderr)
        sys.exit(1)
