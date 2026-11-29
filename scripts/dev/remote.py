import ipaddress
import json
from pathlib import Path
import subprocess

from reports import private_root


PROBE = """import json,shutil,subprocess
from pathlib import Path
memory={}
for line in Path('/proc/meminfo').read_text().splitlines():
    key,_,value=line.partition(':')
    if key in ['MemTotal','MemAvailable','SwapTotal','SwapFree']:memory[key]=int(value.split()[0])*1024
services={}
for name in ['ssh','docker','fail2ban']:
    p=subprocess.run(['systemctl','is-active',name],capture_output=True,text=True,timeout=10)
    services[name]=p.stdout.strip()
p=subprocess.run(['docker','ps','-a','--format','{{.Names}}|{{.State}}'],capture_output=True,text=True,timeout=20)
containers=[dict(zip(['name','state'],line.split('|',1))) for line in p.stdout.splitlines() if '|' in line]
print(json.dumps({'memory_bytes':memory,'disk_free':shutil.disk_usage('/').free,'services':services,'containers':containers,'docker_query_ok':p.returncode==0}))
"""


def collect(connection, allowed=False):
    if not allowed:
        raise ValueError('requires_allow_server')
    path = connection.resolve()
    if not path.is_relative_to(private_root()):
        raise ValueError('connection_outside_private_root')
    value = json.loads(path.read_text(encoding='utf-8'))
    host = str(ipaddress.ip_address(value['host']))
    port = value.get('port', 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid_ssh_port')
    key, known = Path(value['key']).expanduser(), Path(value['known_hosts']).expanduser()
    if not key.is_absolute() or not known.is_absolute() or not key.is_file() or not known.is_file():
        raise ValueError('ssh_files_missing')
    command = ['ssh', '-i', str(key), '-p', str(port), '-o', 'BatchMode=yes',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known),
               '-o', 'GlobalKnownHostsFile=none', '-o', 'IdentitiesOnly=yes',
               '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
               '-o', 'ConnectTimeout=15', 'root@' + host, 'python3 -']
    result = subprocess.run(command, input=PROBE.encode(), capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError('ssh_probe_failed')
    content = json.loads(result.stdout)
    if not isinstance(content, dict) or not isinstance(content.get('containers'), list):
        raise ValueError('invalid_probe_result')
    services = content.get('services')
    if not isinstance(services, dict):
        raise ValueError('invalid_probe_result')
    content['signals'] = []
    if any(state != 'active' for state in services.values()):
        content['signals'].append('services_not_active')
    if content.get('docker_query_ok') is not True:
        content['signals'].append('docker_query_failed')
    if any(not isinstance(row, dict) or row.get('state') != 'running' for row in content['containers']):
        content['signals'].append('containers_not_running')
    return content
