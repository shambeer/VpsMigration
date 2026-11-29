import json
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]


def public_sources():
    sys.path.insert(0, str(ROOT / 'scripts/release'))
    from publish import public_sources as collect
    return collect()


def heading_ids(text):
    headings = set()
    counts: dict[str, int] = {}
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith(('```', '~~~')):
            fenced = not fenced
            continue
        if fenced or not re.match(r'^#{1,6} ', line):
            continue
        value = line.lstrip('#').strip().rstrip('#').strip().lower()
        value = re.sub(r'[^\w\- ]', '', value).replace(' ', '-')
        index = counts.get(value, 0)
        counts[value] = index + 1
        headings.add(value + ('-' + str(index) if index else ''))
    return headings


def privacy_findings(sources):
    findings = []
    patterns = {
        'private_key': r'-----BEGIN (?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY-----',
        'openai_token': r'sk-proj-[A-Za-z0-9_-]{25,}',
        'unix_home': r'/home/(?!<)[A-Za-z0-9_.-]+',
        'github_token': r'(?:ghp_|github_pat_)[A-Za-z0-9_]{24,}',
        'machine_path': r'[A-Za-z]:[\\/]Users[\\/](?!<)[A-Za-z0-9_.-]+',
        'ssh_fingerprint': r'SHA256:[A-Za-z0-9+/]{40,}={0,2}',
    }
    forbidden = {'.private-root', '.mcp.json', 'session.json', 'session.json.tmp'}
    for name, content in sources.items():
        path = PurePosixPath(name)
        if path.is_absolute() or '\\' in name or re.match(r'^[A-Za-z]:', name) or '..' in path.parts or path.name in forbidden or any(
                part in ['private-vpn', '.claude', '.agentsroom', '.git'] for part in path.parts):
            findings.append({'file': name, 'rule': 'private_path'})
        for rule, pattern in patterns.items():
            if re.search(pattern, content):
                findings.append({'file': name, 'rule': rule})
    return findings


def markdown_findings(sources):
    findings = []
    for name, content in sources.items():
        if not name.endswith('.md'):
            continue
        for link in re.findall(r'\[[^\]]*\]\(([^)]+)\)', content):
            if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', link):
                continue
            parsed = urlsplit(link)
            path, anchor = unquote(parsed.path), unquote(parsed.fragment)
            target = PurePosixPath(name).parent / path if path else PurePosixPath(name)
            parts: list[str] = []
            escaped = False
            if path.startswith('/'):
                escaped = True
            for part in target.parts:
                if part == '..':
                    if not parts:
                        escaped = True
                        break
                    parts.pop()
                elif part != '.':
                    parts.append(part)
            resolved = '/'.join(parts)
            if escaped or resolved not in sources:
                findings.append({'file': name, 'rule': 'missing_link_target', 'target': link})
            elif anchor and resolved.endswith('.md') and anchor not in heading_ids(sources[resolved]):
                findings.append({'file': name, 'rule': 'missing_anchor', 'target': link})
    return findings


def checkout_findings(root):
    forbidden = ['private-vpn', '.private-root', '.mcp.json', '.claude', '.agentsroom', '.env']
    return [{'file': name, 'rule': 'private_checkout_entry'} for name in forbidden
            if (root / name).exists() or (root / name).is_symlink()]


def audit(sources, root=None):
    findings = privacy_findings(sources) + markdown_findings(sources)
    if root is not None:
        findings.extend(checkout_findings(root))
    return {'success': not findings, 'files': len(sources), 'issues': len(findings), 'findings': findings}


def main():
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    try:
        result = audit(public_sources(), root=ROOT)
    except (OSError, RuntimeError):
        print(json.dumps({'success': False, 'error': 'public_sources_unavailable'}))
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
