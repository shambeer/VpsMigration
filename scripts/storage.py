import os
from pathlib import Path


def private_root(root):
    root = root.resolve()
    legacy = root / '.private-root'
    configuration = Path.home() / '.vps-migration/private-root'
    selected = os.environ.get('VPS_MIGRATION_PRIVATE_ROOT', '').strip()
    if selected:
        path = Path(selected).expanduser()
    elif legacy.exists():
        path = Path(legacy.read_text(encoding='utf-8').strip()).expanduser()
    elif configuration.exists():
        path = Path(configuration.read_text(encoding='utf-8').strip()).expanduser()
    else:
        path = Path.home() / '.vps-migration/private'
    if not path.is_absolute():
        raise ValueError('private_root_must_be_absolute')
    path = path.resolve()
    if path.is_relative_to(root):
        raise ValueError('private_root_inside_repository')
    return path
