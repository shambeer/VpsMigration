import argparse
import json
from pathlib import Path
import subprocess
import sys

import collect
from reports import ROOT, write_report


def main():
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='Короткие сводки вместо ручного чтения репозитория и логов')
    parser.add_argument('action', choices=['inspect', 'find', 'logs', 'handoff', 'check', 'server'], nargs='?', default='inspect')
    parser.add_argument('--query')
    parser.add_argument('--summary', type=Path)
    parser.add_argument('--task', default='')
    parser.add_argument('--group', choices=['docs', 'quick', 'local', 'lint', 'security', 'offline', 'dependencies', 'smoke'], default='quick')
    parser.add_argument('--connection', type=Path)
    parser.add_argument('--allow-server', action='store_true')
    args = parser.parse_args()
    try:
        if args.action in ['inspect', 'handoff']:
            details = collect.inspect()
            if args.action == 'handoff':
                details['task'] = args.task
                details['next'] = 'Read docs/agent-context.md, then only files relevant to this task.'
        elif args.action == 'find':
            if not args.query:
                raise ValueError('query_required')
            details = collect.find(args.query)
        elif args.action == 'logs':
            summary = args.summary
            if summary is None:
                latest = collect.latest_qa()
                if not latest.get('available'):
                    raise ValueError('qa_report_missing')
                summary = Path(latest['summary'])
            details = collect.log_signals(summary)
        elif args.action == 'server':
            if not args.allow_server:
                raise ValueError('requires_allow_server')
            if args.connection is None:
                raise ValueError('connection_required')
            import remote
            details = remote.collect(args.connection, allowed=True)
        else:
            process = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'scripts/qa/run.py'),
                                      '--group', args.group], cwd=ROOT, capture_output=True, timeout=600)
            result = json.loads(process.stdout)
            details = collect.inspect()
            details['check'] = result
            if result.get('summary'):
                details['errors'] = collect.log_signals(Path(result['summary']))
            if process.returncode and 'qa_failed' not in details['signals']:
                details['signals'].append('qa_failed')
        report = write_report(args.action, details)
        success = not details.get('signals') and not details.get('findings')
        counters = {}
        if 'git' in details:
            counters['changed_files'] = len(details['git']['changes'])
        if 'qa' in details:
            counters['historical_qa_success'] = details['qa'].get('success')
        if 'matches' in details:
            counters['matches'] = details['total']
        if 'findings' in details:
            counters['issues'] = details['total']
        if 'containers' in details:
            counters['containers'] = len(details['containers'])
        print(json.dumps({'success': success, 'action': args.action,
                          'signals': details.get('signals', []),
                          'report': str(report), **counters}, ensure_ascii=False))
        return 0 if success else 1
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        codes = {'qa_report_missing', 'query_required', 'requires_allow_server', 'connection_required',
                 'summary_outside_private_root', 'connection_outside_private_root', 'ssh_files_missing',
                 'ssh_probe_failed', 'invalid_probe_result', 'invalid_ssh_port', 'git_command_failed',
                 'invalid_summary', 'invalid_summary_row', 'private_root_must_be_absolute'}
        code = str(error) if str(error) in codes else 'operation_failed_check_arguments_and_private_files'
        if isinstance(error, subprocess.TimeoutExpired):
            code = 'operation_timeout'
        print(json.dumps({'success': False, 'action': args.action, 'error': code}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
