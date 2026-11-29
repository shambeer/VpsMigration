from pathlib import Path
import tempfile


def runtime_root():
    directory = Path(tempfile.gettempdir()).resolve() / 'vps-migration-tests'
    directory.mkdir(parents=True, exist_ok=True)
    return directory
