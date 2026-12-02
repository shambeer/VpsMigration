from typing import Any
import copy
import ipaddress
import base64
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import re
import shutil
import subprocess
import tarfile
import time
from urllib.parse import quote

from vps_migration.core import common as c


def selected():
    available = {item['Names'][0].lstrip('/') for item in c.api('GET', '/containers/json?all=1')}
    names = [name for name in c.CONTAINERS if name in available]
    if not names:
        raise RuntimeError('Контейнеры поддерживаемого набора не найдены')
    if not set(c.CONTAINERS[:7]).issubset(names):
        raise RuntimeError('Для полной копии нужны все семь контейнеров основного набора')
    return [c.docker_json('inspect', name)[0] for name in names]


def tree_size(path):
    path = Path(path)
    if path.is_file():
        return path.stat().st_size
    total = 0
    for directory, _subdirectories, files in os.walk(path, followlinks=False):
        for name in files:
            total += (Path(directory) / name).lstat().st_size
    return total


def database_sql(query):
    return c.run(['docker', 'exec', '-i', '3dp-postgres', 'sh', '-c',
        'exec psql -X -q -A -t -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-postgres}" '
        '"${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"'], query.encode()).stdout.decode().strip()


def host_roots(containers):
    paths = []
    for location in ['/opt/amnezia', '/opt/3dp-manager', '/root/3x-ui', '/etc/letsencrypt', str(c.ROOT)]:
        if Path(location).exists():
            paths.append(Path(location))
    for container in containers:
        for mount in container['Mounts']:
            if mount['Type'] != 'bind':
                continue
            path = Path(mount['Source'])
            if kernel_modules_mount(path):
                continue
            if not any(path == item or path.is_relative_to(item) for item in paths):
                paths.append(path)
    paths = sorted(set(paths), key=lambda path: len(path.parts))
    accepted: list[Path] = []
    for path in paths:
        if not any(path.is_relative_to(parent) for parent in accepted):
            if path == Path('/root') or path.is_relative_to(Path('/root/.ssh')) or path.is_relative_to(Path('/var/lib/docker')):
                raise RuntimeError('Нельзя включать домашний каталог root, SSH-ключи или весь Docker data root')
            if not any(path.is_relative_to(Path(base)) for base in ['/opt', '/root', '/srv', '/etc/letsencrypt', '/var/lib']):
                raise RuntimeError('Неподдерживаемый bind mount: ' + str(path))
            if not path.exists():
                raise RuntimeError('Bind mount отсутствует: ' + str(path))
            accepted.append(path)
    return accepted


def kernel_modules_mount(path):
    return Path(path) in [Path('/lib/modules'), Path('/usr/lib/modules')]


def backup(request, job):
    containers = selected()
    roots = host_roots(containers)
    names = [item['Name'].lstrip('/') for item in containers]
    running = [item['Name'].lstrip('/') for item in containers if item['State']['Running']]
    if c.run(['docker', 'ps', '-aq', '--filter', 'status=paused']).stdout.strip():
        raise RuntimeError('На источнике есть paused-контейнеры; требуется ручная проверка')
    directory = job / 'bundle'
    directory.mkdir()
    (directory / 'volumes').mkdir()
    networks = {}
    volumes = {}
    for container in containers:
        for name in container['NetworkSettings']['Networks']:
            if name not in ['bridge', 'host', 'none']:
                current = c.docker_json('network', 'inspect', name)[0]
                if current['Driver'] != 'bridge':
                    raise RuntimeError('Поддерживаются только bridge-сети')
                networks[name] = current
        for mount in container['Mounts']:
            if mount['Type'] == 'volume':
                volumes[mount['Name']] = c.docker_json('volume', 'inspect', mount['Name'])[0]
    all_containers = c.api('GET', '/containers/json?all=1')
    selected_ids = {item['Id'] for item in containers}
    for volume in volumes.values():
        if volume['Driver'] != 'local' or volume.get('Options'):
            raise RuntimeError('Поддерживаются обычные локальные Docker-тома без driver options')
    for item in all_containers:
        if item['Id'] in selected_ids:
            continue
        inspection = c.docker_json('inspect', item['Id'])[0]
        if any(mount.get('Name') in volumes for mount in inspection['Mounts']):
            raise RuntimeError('Том используется контейнером вне выбранного набора')
    image_bytes = sum(c.docker_json('image', 'inspect', item['Image'])[0]['Size'] for item in containers)
    data_bytes = sum(tree_size(path) for path in roots) + sum(tree_size(volume['Mountpoint']) for volume in volumes.values())
    restored_bytes = image_bytes + data_bytes
    if shutil.disk_usage(job).free < restored_bytes * 2 + 1024 ** 3:
        raise RuntimeError('Недостаточно свободного места для полного снимка образов и данных')
    snapshots = []
    rotation = None
    manifest = {'format': 1, 'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'architecture': platform.machine(), 'source_ip': request['ip'], 'source_domain': request['domain'],
                'containers': containers, 'networks': networks, 'volumes': volumes,
                'host_roots': [str(path) for path in roots], 'snapshot_images': {},
                'required_unpacked_bytes': restored_bytes,
                'running_before_backup': running}
    try:
        if '3dp-postgres' in running:
            rotation = database_sql("SELECT value FROM setting WHERE key='rotation_status';")
            if rotation not in ['active', 'stopped']:
                raise RuntimeError('Неизвестный режим ротации 3DP')
            database_sql("UPDATE setting SET value='stopped' WHERE key='rotation_status';")
            manifest['rotation_original'] = rotation
            if database_sql("SELECT to_regclass('public.operation') IS NOT NULL;") == 't':
                for _attempt in range(60):
                    count = database_sql("SELECT count(*) FROM operation WHERE status IN ('running','queued','pending','processing');")
                    if count == '0':
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError('Операции 3DP не завершились; копирование остановлено')
        stop_order = ['3dp-frontend', '3dp-backend', '3x-ui']
        stop_order += [name for name in running if name not in stop_order and name != '3dp-postgres']
        stop_order += ['3dp-postgres']
        for name in stop_order:
            if name in running:
                c.run(['docker', 'stop', '--time', '60', name], timeout=120)
        for container in containers:
            name = container['Name'].lstrip('/')
            tag = 'vps-transfer/' + name + ':' + job.name
            c.run(['docker', 'commit', '--pause=false', container['Id'], tag])
            snapshots.append(tag)
            manifest['snapshot_images'][name] = tag
        c.run(['docker', 'save', '-o', str(directory / 'images.tar'), *snapshots], timeout=3600)
        for name, volume in volumes.items():
            c.archive_tree(volume['Mountpoint'], directory / 'volumes' / (name + '.tar.gz'))
        with tarfile.open(directory / 'host.tar.gz', 'w:gz', dereference=False) as archive:
            for path in roots:
                archive.add(path, arcname=str(path).lstrip('/'))
        c.write(directory / 'manifest.json', manifest)
        files = [path for path in directory.rglob('*') if path.is_file()]
        c.write(directory / 'checksums.json', {path.relative_to(directory).as_posix(): c.checksum(path) for path in files})
    finally:
        failures = []
        start_order = ['3dp-postgres', 'vpn-sub-store'] + [name for name in running if name not in ['3dp-postgres', 'vpn-sub-store']]
        for name in start_order:
            if name not in running:
                continue
            try:
                if c.run(['docker', 'start', name], check=False).returncode:
                    failures.append(name)
                elif name == '3dp-postgres':
                    for _attempt in range(60):
                        ready = c.run(['docker', 'exec', name, 'sh', '-c',
                                       'pg_isready -U "${POSTGRES_USER:-postgres}"'], check=False)
                        if ready.returncode == 0:
                            break
                        time.sleep(1)
                    else:
                        failures.append(name)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                failures.append(name)
        if rotation is not None and '3dp-postgres' not in failures:
            encoded = base64.b64encode(rotation.encode()).decode()
            try:
                database_sql("UPDATE setting SET value=convert_from(decode('" + encoded + "','base64'),'UTF8') WHERE key='rotation_status';")
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                failures.append('3dp-rotation')
        for tag in snapshots:
            try:
                if c.run(['docker', 'image', 'rm', tag], check=False).returncode:
                    failures.append('snapshot-image:' + tag)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                failures.append('snapshot-image:' + tag)
        if failures:
            raise RuntimeError('Не удалось завершить восстановление источника/очистку: ' + ', '.join(failures))
    result = job / 'migration-bundle.tar.gz'
    c.archive_tree(directory, result)
    c.write(job / 'backup-result.json', {'success': True, 'sha256': c.checksum(result),
            'containers': names, 'source_services_started_again': True})
    return result


def validate_container(container):
    if not isinstance(container, dict):
        raise RuntimeError('Некорректный контейнер')
    for key in ['Config', 'HostConfig', 'NetworkSettings']:
        if not isinstance(container.get(key), dict):
            raise RuntimeError('Некорректный раздел контейнера: ' + key)
    config, host = container['Config'], container['HostConfig']
    environment = config.get('Env')
    if environment is not None and (not isinstance(environment, list) or
            any(not isinstance(value, str) or '=' not in value for value in environment)):
        raise RuntimeError('Некорректный Env контейнера')
    if config.get('ExposedPorts') is not None and not isinstance(config['ExposedPorts'], dict):
        raise RuntimeError('Некорректный ExposedPorts')
    if not isinstance(host.get('NetworkMode'), str) or not host['NetworkMode']:
        raise RuntimeError('Некорректный NetworkMode')
    policy = host.get('RestartPolicy')
    if not isinstance(policy, dict) or policy.get('Name') not in ['', 'no', 'always', 'unless-stopped', 'on-failure']:
        raise RuntimeError('Некорректный RestartPolicy')
    bindings = host.get('PortBindings')
    if bindings is None:
        bindings = {}
    if not isinstance(bindings, dict):
        raise RuntimeError('Некорректные PortBindings')
    for port, values in bindings.items():
        if not isinstance(port, str) or not re.fullmatch(r'[0-9]+/(tcp|udp|sctp)', port):
            raise RuntimeError('Некорректный порт контейнера')
        if not 1 <= int(port.split('/')[0]) <= 65535:
            raise RuntimeError('Порт контейнера вне диапазона')
        if values is not None and (not isinstance(values, list) or any(
                not isinstance(value, dict) or not isinstance(value.get('HostPort'), str)
                or not value['HostPort'].isdigit() or not 1 <= int(value['HostPort']) <= 65535
                or not isinstance(value.get('HostIp', ''), str) for value in values)):
            raise RuntimeError('Некорректная публикация порта')
    networks = container['NetworkSettings'].get('Networks')
    if not isinstance(networks, dict) or (not networks and host['NetworkMode'] not in ['host', 'none']):
        raise RuntimeError('Некорректный список сетей контейнера')
    for name, settings in networks.items():
        if not isinstance(name, str) or not isinstance(settings, dict):
            raise RuntimeError('Некорректные настройки сети')
        aliases = settings.get('Aliases')
        if aliases is not None and (not isinstance(aliases, list) or any(not isinstance(value, str) for value in aliases)):
            raise RuntimeError('Некорректные сетевые aliases')
        if settings.get('IPAddress') not in [None, '']:
            if not isinstance(settings['IPAddress'], str):
                raise RuntimeError('Некорректный внутренний IPv4')
            try:
                ipaddress.IPv4Address(settings['IPAddress'])
            except ValueError as error:
                raise RuntimeError('Некорректный внутренний IPv4') from error
    mounts = container.get('Mounts')
    if not isinstance(mounts, list):
        raise RuntimeError('Некорректный список mounts')
    destinations = set()
    for mount in mounts:
        if not isinstance(mount, dict) or mount.get('Type') not in ['bind', 'volume', 'tmpfs']:
            raise RuntimeError('Некорректный mount')
        destination = mount.get('Destination')
        if not isinstance(destination, str) or not PurePosixPath(destination).is_absolute() or '..' in PurePosixPath(destination).parts:
            raise RuntimeError('Некорректная цель mount')
        if destination in destinations:
            raise RuntimeError('Повторная цель mount')
        destinations.add(destination)
        if mount['Type'] == 'tmpfs':
            continue
        if type(mount.get('RW')) is not bool:
            raise RuntimeError('Некорректные права mount')
        source = mount.get('Name') if mount['Type'] == 'volume' else mount.get('Source')
        if not isinstance(source, str) or not source:
            raise RuntimeError('Некорректный источник mount')
        if mount['Type'] == 'volume' and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', source):
            raise RuntimeError('Некорректное имя тома')
        if mount['Type'] == 'bind' and (not PurePosixPath(source).is_absolute() or '..' in PurePosixPath(source).parts):
            raise RuntimeError('Некорректный bind mount')


def validate_host_archive(path, roots):
    allowed = [PurePosixPath(name) for name in roots]
    with tarfile.open(path) as archive:
        for member in archive:
            logical = PurePosixPath('/' + member.name)
            if member.name.startswith('/') or '..' in logical.parts or not any(logical.is_relative_to(root) for root in allowed):
                raise RuntimeError('Архив содержит путь вне заявленных каталогов')
            if member.issym() or member.islnk():
                if member.linkname.startswith('/'):
                    raise RuntimeError('Абсолютная ссылка в архиве запрещена')
                target = member.linkname if member.islnk() else posixpath.join(posixpath.dirname(member.name), member.linkname)
                relative = posixpath.normpath(target)
                if relative == '..' or relative.startswith('../'):
                    raise RuntimeError('Ссылка выходит за границы архива')
                resolved = PurePosixPath(posixpath.normpath('/' + target))
                if not any(resolved.is_relative_to(root) for root in allowed):
                    raise RuntimeError('Ссылка выходит за заявленные каталоги')


def validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise RuntimeError('Некорректный manifest')
    if type(manifest.get('format')) is not int or manifest['format'] != 1:
        raise RuntimeError('Неподдерживаемый формат manifest')
    if manifest.get('architecture') != platform.machine():
        raise RuntimeError('Архитектура копии не совпадает с сервером')
    if type(manifest.get('required_unpacked_bytes')) is not int or manifest['required_unpacked_bytes'] < 0:
        raise RuntimeError('Некорректный размер данных в manifest')
    for field in ['volumes', 'networks', 'snapshot_images']:
        if not isinstance(manifest.get(field), dict):
            raise RuntimeError('Некорректный раздел manifest: ' + field)
    containers = manifest.get('containers')
    if not isinstance(containers, list) or any(not isinstance(item, dict) for item in containers):
        raise RuntimeError('Некорректный список контейнеров')
    names = []
    for item in containers:
        if not isinstance(item.get('Name'), str) or not item['Name'].startswith('/'):
            raise RuntimeError('Некорректное имя контейнера')
        validate_container(item)
        names.append(item['Name'][1:])
        for field, expected in [('Config', dict), ('HostConfig', dict), ('Mounts', list), ('NetworkSettings', dict)]:
            if not isinstance(item.get(field), expected):
                raise RuntimeError('Неполный контейнер в manifest: ' + field)
    required = {'amnezia-awg2', 'amnezia-xray', 'amnezia-telemt', '3x-ui', '3dp-postgres', '3dp-backend', '3dp-frontend'}
    if len(names) != len(set(names)) or not required.issubset(names) or not set(names).issubset(c.CONTAINERS):
        raise RuntimeError('Неполный, повторный или неподдерживаемый набор контейнеров')
    if set(manifest['snapshot_images']) != set(names) or any(
            not isinstance(value, str) or not value for value in manifest['snapshot_images'].values()):
        raise RuntimeError('Неполный список образов')
    for field in ['volumes', 'networks']:
        if any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name)
               or not isinstance(value, dict) for name, value in manifest[field].items()):
            raise RuntimeError('Некорректные имена ресурсов manifest')
    for network in manifest['networks'].values():
        if type(network.get('Internal')) is not bool or not isinstance(network.get('IPAM'), dict):
            raise RuntimeError('Некорректная сеть в manifest')
    if not isinstance(manifest.get('source_ip'), str) or not isinstance(manifest.get('source_domain'), str):
        raise RuntimeError('Некорректный адрес источника в manifest')
    try:
        c.validate_ip(manifest['source_ip'])
        c.validate_domain(manifest['source_domain'])
    except (KeyError, ValueError, TypeError) as error:
        raise RuntimeError('Некорректный адрес источника в manifest') from error
    roots = manifest.get('host_roots')
    if not isinstance(roots, list) or any(not isinstance(name, str) for name in roots):
        raise RuntimeError('Некорректные пути manifest')
    if len(roots) != len(set(roots)):
        raise RuntimeError('Повторные пути manifest')
    paths = [PurePosixPath(name) for name in roots]
    if len(paths) != len(set(paths)):
        raise RuntimeError('Пути manifest имеют совпадающие назначения')
    for path in paths:
        if not path.is_absolute() or '..' in path.parts or str(path) in ['/', '/root']:
            raise RuntimeError('Опасный путь manifest')
        if path.is_relative_to('/root/.ssh') or not any(path.is_relative_to(base)
                for base in ['/opt', '/root', '/srv', '/etc/letsencrypt', '/var/lib']):
            raise RuntimeError('Недопустимый путь manifest')
        if any(path != other and path.is_relative_to(other) for other in paths):
            raise RuntimeError('Пересекающиеся пути manifest')


def reject_restore_links(target):
    for parent in [target, *target.parents]:
        if parent.is_symlink() or getattr(parent, 'is_junction', lambda: False)():
            raise RuntimeError('Ссылка в пути восстановления запрещена')


def load_bundle(path, job):
    destination = job / 'restored-bundle'
    c.safe_extract(path, destination)
    checksums = json.loads((destination / 'checksums.json').read_text())
    if not isinstance(checksums, dict) or any(not isinstance(name, str) or not isinstance(digest, str)
            or not re.fullmatch('[0-9a-f]{64}', digest) for name, digest in checksums.items()):
        raise RuntimeError('Некорректный список контрольных сумм')
    actual_files = {path.relative_to(destination).as_posix() for path in destination.rglob('*')
                    if path.is_file() and path.name != 'checksums.json'}
    if set(checksums) != actual_files or not {'images.tar', 'host.tar.gz', 'manifest.json'}.issubset(actual_files):
        raise RuntimeError('Список контрольных сумм неполный')
    for name, digest in checksums.items():
        target = (destination / name).resolve()
        if not target.is_relative_to(destination.resolve()) or not target.is_file() or c.checksum(target) != digest:
            raise RuntimeError('Резервная копия повреждена или содержит опасный путь')
    manifest = json.loads((destination / 'manifest.json').read_text())
    validate_manifest(manifest)
    if any('volumes/' + name + '.tar.gz' not in actual_files for name in manifest['volumes']):
        raise RuntimeError('В копии отсутствует архив тома')
    if shutil.disk_usage(destination).free < manifest['required_unpacked_bytes'] * 1.3 + 1024 ** 3:
        raise RuntimeError('Недостаточно диска для распаковки образов и данных')
    for name in manifest['volumes']:
        validate_host_archive(destination / 'volumes' / (name + '.tar.gz'), ['/'])
    return destination, manifest


def restore(path, job):
    if (job / 'restore-progress.json').exists():
        raise RuntimeError('Restore уже начинался; сначала проверьте restore-progress.json и состояние цели')
    directory, manifest = load_bundle(path, job)
    volumes = c.api('GET', '/volumes')
    networks = c.api('GET', '/networks')
    if (not isinstance(volumes, dict) or not isinstance(volumes.get('Volumes'), (list, type(None)))
            or not isinstance(networks, list)):
        raise RuntimeError('Некорректный ответ Docker при проверке цели')
    existing_volumes = volumes.get('Volumes') or []
    if any(not isinstance(item, dict) or not isinstance(item.get('Name'), str)
           for item in [*existing_volumes, *networks]):
        raise RuntimeError('Некорректный список ресурсов Docker')
    for name in manifest['volumes']:
        if any(item['Name'] == name for item in existing_volumes):
            raise RuntimeError('На целевом сервере уже существует том: ' + name)
    for name in manifest['networks']:
        if any(item['Name'] == name for item in networks):
            raise RuntimeError('На целевом сервере уже существует сеть: ' + name)
    host_stage = job / 'host-stage'
    validate_host_archive(directory / 'host.tar.gz', manifest['host_roots'])
    c.safe_extract(directory / 'host.tar.gz', host_stage)
    letsencrypt_backup = False
    for name in manifest['host_roots']:
        target = Path(name)
        if not target.is_absolute() or '..' in target.parts or target == Path('/root') or target.is_relative_to(Path('/root/.ssh')):
            raise RuntimeError('Опасный путь восстановления')
        if not any(target.is_relative_to(Path(base)) for base in ['/opt', '/root', '/srv', '/etc/letsencrypt', '/var/lib']):
            raise RuntimeError('Недопустимый путь восстановления')
        reject_restore_links(target)
        source = host_stage / name.lstrip('/')
        if not source.exists() or source.is_symlink():
            raise RuntimeError('В архиве отсутствует обычный путь восстановления: ' + name)
        if str(target) == '/etc/letsencrypt' and target.exists():
            if not target.is_dir():
                raise RuntimeError('Путь ACME не является каталогом')
            if any(target.rglob('*.pem')):
                raise RuntimeError('На целевом сервере уже есть TLS-ключи или сертификаты')
            if (job / 'os-letsencrypt-before').exists():
                raise RuntimeError('Каталог сохранения прежнего ACME уже занят')
            letsencrypt_backup = True
            continue
        if target.exists() and (not target.is_dir() or any(target.iterdir())):
            raise RuntimeError('Восстановление не перезаписывает существующий путь: ' + name)
    progress: dict[str, Any] = {'stage': 'prepared', 'created': [], 'restored_host_paths': [], 'complete': False}
    def stage(name):
        progress['stage'] = name
        c.write(job / 'restore-progress.json', progress)
    stage('load-images')
    c.run(['docker', 'load', '-i', str(directory / 'images.tar')], timeout=3600)
    for name, original in manifest['networks'].items():
        stage('create-network:' + name)
        c.api('POST', '/networks/create', {'Name': name, 'Driver': 'bridge', 'Internal': original['Internal'],
              'EnableIPv6': original.get('EnableIPv6', False), 'IPAM': original['IPAM'],
              'Options': original.get('Options', {}), 'Labels': {'vps-migration': job.name}})
        progress['created'].append('network:' + name)
        stage('network-created:' + name)
    for name in manifest['volumes']:
        stage('create-volume:' + name)
        volume = c.api('POST', '/volumes/create', {'Name': name, 'Labels': {'vps-migration': job.name}})
        progress['created'].append('volume:' + name)
        stage('extract-volume:' + name)
        c.safe_extract(directory / 'volumes' / (name + '.tar.gz'), volume['Mountpoint'])
    stage('restore-host-paths')
    if letsencrypt_backup:
        stage('preserve-os-letsencrypt')
        reject_restore_links(Path('/etc/letsencrypt'))
        shutil.move('/etc/letsencrypt', str(job / 'os-letsencrypt-before'))
    for name in manifest['host_roots']:
        source = host_stage / name.lstrip('/')
        target = Path(name)
        stage('restore-host-path:' + name)
        reject_restore_links(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.rmdir()
        shutil.move(str(source), str(target))
        progress['restored_host_paths'].append(name)
        stage('host-path-restored:' + name)
    progress['complete'] = True
    stage('complete')
    return manifest


def restore_containers(manifest, request, job=None):
    for container in manifest['containers']:
        validate_container(container)
    progress: dict[str, Any] = {'stage': 'prepared', 'created': [], 'complete': False}
    journal = job / 'container-restore-progress.json' if job is not None else None
    if journal is not None and journal.exists():
        raise RuntimeError('Создание контейнеров уже начиналось; проверьте container-restore-progress.json')
    def stage(name):
        progress['stage'] = name
        if journal is not None:
            c.write(journal, progress)
    stage('prepared')
    for original in manifest['containers']:
        name = original['Name'].lstrip('/')
        config = copy.deepcopy(original['Config'])
        config['Image'] = manifest['snapshot_images'][name]
        config.pop('Hostname', None)
        host = copy.deepcopy(original['HostConfig'])
        host.pop('ContainerIDFile', None)
        host.pop('Links', None)
        host.pop('VolumesFrom', None)
        host.pop('ConsoleSize', None)
        if c.network_profile(request) == 'filtered' and (host['NetworkMode'] == 'host' or host['NetworkMode'].startswith('container:')):
            raise RuntimeError('Нельзя закрыть порты host-network контейнера профилем filtered: ' + name)
        if host.get('PortBindings') or name == 'amnezia-xray' or (name == 'vpn-selfsteal-site' and request.get('full_selfsteal')):
            host['PortBindings'] = c.exposure_bindings(name, host.get('PortBindings') or {}, request)
        if c.network_profile(request) == 'filtered':
            host['PublishAllPorts'] = False
        host['RestartPolicy'] = {'Name': 'no', 'MaximumRetryCount': 0}
        host['Binds'] = []
        host['Mounts'] = []
        for mount in original['Mounts']:
            if mount['Type'] == 'tmpfs':
                continue
            item = {'Type': mount['Type'], 'Source': mount.get('Name') if mount['Type'] == 'volume' else mount['Source'],
                    'Target': mount['Destination'], 'ReadOnly': not mount['RW']}
            if mount['Type'] == 'bind':
                if kernel_modules_mount(item['Source']) and not Path(item['Source']).is_dir():
                    raise RuntimeError('На целевом сервере отсутствует каталог модулей его ядра: ' + item['Source'])
                updated = item['Source'].replace(manifest['source_domain'], request['domain'])
                if updated != item['Source']:
                    if not Path(updated).exists():
                        raise RuntimeError('Новый путь bind mount отсутствует: ' + updated)
                    item['Source'] = updated
            if item['Type'] not in ['bind', 'volume']:
                raise RuntimeError('Неподдерживаемый тип mount')
            host['Mounts'].append(item)
        if name == 'vpn-selfsteal-site' and request.get('full_selfsteal'):
            site = c.ROOT / 'config/selfsteal-site'
            content = site / 'content'
            content.mkdir(exist_ok=True)
            if not (content / 'index.html').exists():
                shutil.copy2(site / 'index.html', content / 'index.html')
            content.chmod(0o755)
            host['Mounts'] = [item for item in host['Mounts'] if item['Target'] not in ['/usr/share/nginx/html/index.html', '/usr/share/nginx/html', '/etc/letsencrypt']]
            from vps_migration.server.selfsteal_features.certificates import webroot
            host['Mounts'] = [item for item in host['Mounts'] if item['Target'] != '/var/lib/vps-acme']
            host['Mounts'].append({'Type': 'bind', 'Source': str(webroot(request)), 'Target': '/var/lib/vps-acme', 'ReadOnly': True})
            host['Mounts'].extend([{'Type': 'bind', 'Source': str(content), 'Target': '/usr/share/nginx/html', 'ReadOnly': True},
                {'Type': 'bind', 'Source': '/etc/letsencrypt', 'Target': '/etc/letsencrypt', 'ReadOnly': True}])
        networks = original['NetworkSettings']['Networks']
        primary = host['NetworkMode']
        if primary == 'default':
            primary = 'bridge'
        if primary not in networks and primary not in ['host', 'none']:
            primary = next(iter(networks))
            host['NetworkMode'] = primary
        payload = {**config, 'HostConfig': host}
        payload['ExposedPorts'] = {**(config.get('ExposedPorts') or {}), **{key: {} for key in host.get('PortBindings', {})}}
        environment = []
        for item in config.get('Env') or []:
            key, separator, value = item.partition('=')
            if not any(word in key.lower() for word in ['password', 'secret', 'token', 'key', 'login', 'user']):
                value = value.replace(manifest['source_ip'], request['ip']).replace(manifest['source_domain'], request['domain'])
            environment.append(key + separator + value)
        payload['Env'] = environment
        if primary in networks and primary not in ['bridge', 'host', 'none']:
            payload['NetworkingConfig'] = {'EndpointsConfig': {primary: endpoint(networks[primary])}}
        stage('create-container:' + name)
        created = c.api('POST', '/containers/create?name=' + quote(name, safe=''), payload)
        if not isinstance(created, dict) or not isinstance(created.get('Id'), str) or not created['Id']:
            raise RuntimeError('Docker не вернул идентификатор созданного контейнера')
        progress['created'].append({'name': name, 'id': created['Id']})
        stage('container-created:' + name)
        for network, settings in networks.items():
            if network != primary:
                stage('connect-network:' + name + ':' + network)
                c.api('POST', '/networks/' + quote(network, safe='') + '/connect',
                      {'Container': created['Id'], 'EndpointConfig': {} if network == 'bridge' else endpoint(settings)})

    stage('link-panels')
    if c.network_profile(request) == 'filtered' or request.get('self_steal') or request.get('relay_ip'):
        names = {item['Name'].lstrip('/') for item in manifest['containers']}
        if {'3dp-backend', '3x-ui'}.issubset(names):
            backend = c.docker_json('inspect', '3dp-backend')[0]
            panel = c.docker_json('inspect', '3x-ui')[0]
            backend_networks = backend['NetworkSettings']['Networks']
            panel_networks = panel['NetworkSettings']['Networks']
            usable = [name for name in backend_networks if name not in ['bridge', 'host', 'none']]
            network = next((name for name in usable if name in panel_networks), None)
            if not network:
                network = usable[0] if usable else 'vps-stack-private'
                if not usable:
                    c.api('POST', '/networks/create', {'Name': network, 'Driver': 'bridge', 'Internal': True})
                    c.api('POST', '/networks/' + network + '/connect', {'Container': '3dp-backend', 'EndpointConfig': {}})
                c.api('POST', '/networks/' + quote(network, safe='') + '/connect',
                      {'Container': '3x-ui', 'EndpointConfig': {'Aliases': ['3x-ui']}})

    progress['complete'] = True
    stage('complete')


def endpoint(settings):
    result: dict[str, Any] = {'Aliases': [value for value in (settings.get('Aliases') or [])
                          if not re.fullmatch(r'[0-9a-f]{12}|[0-9a-f]{64}', value)]}
    if settings.get('IPAddress'):
        result['IPAMConfig'] = {'IPv4Address': settings['IPAddress']}
    return result
