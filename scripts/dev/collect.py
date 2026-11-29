import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

from reports import ROOT, private_root, redact


def git(*arguments):
    process = subprocess.run(['git', '-c', 'core.quotepath=false', *arguments], cwd=ROOT,
                             capture_output=True, timeout=30)
    if process.returncode:
        raise RuntimeError('git_command_failed')
    return process.stdout.decode('utf-8', errors='replace')


def git_state():
    rows = git('status', '--porcelain=v1', '--no-renames', '-z', '--untracked-files=all').split('\0')
    changes = [{'status': row[:2], 'path': row[3:]} for row in rows if row]
    check = subprocess.run(['git', 'diff', '--check'], cwd=ROOT, capture_output=True, timeout=30)
    return {'head': git('rev-parse', 'HEAD').strip(), 'changes': changes,
            'diff_check': check.returncode == 0, 'diff_stat': git('diff', '--numstat')}


def latest_qa():
    directory = private_root() / 'qa'
    paths = sorted(directory.glob('*/summary.json'), key=lambda path: path.stat().st_mtime, reverse=True)
    skipped = 0
    for path in paths:
        try:
            value = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(value, dict) or type(value.get('success')) is not bool:
                skipped += 1
                continue
            return {'skipped_invalid': skipped, 'available': True, 'success': value['success'], 'created_utc': value.get('created_utc'),
                    'passed': value.get('passed'), 'failed': value.get('failed'), 'blocked': value.get('blocked'),
                    'executed': value.get('executed'), 'reused': value.get('reused'), 'summary': str(path)}
        except (OSError, ValueError):
            skipped += 1
    return {'available': False, 'skipped_invalid': skipped}


def public_sources():
    sys.path.insert(0, str(ROOT / 'scripts/release'))
    from publish import public_sources as collect
    return collect()


def inspect():
    sys.path.insert(0, str(ROOT / 'scripts/qa'))
    from audit import audit
    sources = public_sources()
    result = audit(sources, root=ROOT)
    state = git_state()
    qa = latest_qa()
    signals = []
    if not state['diff_check']:
        signals.append('git_diff_check_failed')
    if not result['success']:
        signals.append('public_audit_failed')
    if qa.get('skipped_invalid'):
        signals.append('newer_qa_reports_invalid')
    if qa.get('available') and not qa['success']:
        signals.append('previous_qa_not_successful')
    return {'git': state, 'qa': qa, 'audit': result, 'signals': signals,
            'qa_is_historical': True, 'public_files': len(sources)}


def find(query, limit=50):
    matches: list[dict[str, Any]] = []
    total = 0
    for name, text in public_sources().items():
        for number, line in enumerate(text.splitlines(), 1):
            if query.casefold() in line.casefold():
                total += 1
                if len(matches) < limit:
                    matches.append({'file': name, 'line': number, 'text': redact(line[:500])})
    return {'matches': matches, 'total': total, 'truncated': total > limit}


def log_signals(summary):
    summary = summary.resolve()
    private = private_root()
    if not summary.is_relative_to(private):
        raise ValueError('summary_outside_private_root')
    value = json.loads(summary.read_text(encoding='utf-8'))
    if not isinstance(value, dict) or not isinstance(value.get('results'), list):
        raise ValueError('invalid_summary')
    findings = []
    for row in value['results']:
        if not isinstance(row, dict):
            raise ValueError('invalid_summary_row')
        if row.get('status') == 'passed':
            continue
        item: dict[str, Any] = {'id': row.get('id'), 'status': row.get('status'), 'reason': row.get('reason'), 'excerpts': []}
        if row.get('log'):
            path = Path(row['log']).resolve()
            if not path.is_relative_to(private):
                item['reason'] = 'log_outside_private_root'
            elif path.is_file():
                with path.open('rb') as stream:
                    stream.seek(max(0, path.stat().st_size - 256 * 1024))
                    text = stream.read(256 * 1024).decode('utf-8', errors='replace')
                for line in reversed(text.splitlines()):
                    try:
                        nested = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(nested, dict) and isinstance(nested.get('problems'), list):
                        item['nested_problems'] = [{key: row.get(key) for key in ['id', 'status', 'count', 'reason']}
                                                   for row in nested['problems'][:20] if isinstance(row, dict)]
                        break
                lines = [line for line in text.splitlines() if re.search(
                         r'(?i)error|fail|exception|traceback|timeout|timed out|refused|denied|ошиб', line)]
                item['excerpts'] = [redact(line[:500]) for line in lines[-12:]]
            else:
                item['reason'] = 'log_missing'
        findings.append(item)
    return {'findings': findings[:30], 'total': len(findings), 'truncated': len(findings) > 30}
