"""Edit only allowlisted Wazuh manager values, never returning the XML or key material."""
import ipaddress
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from xml.parsers import expat

__virtualname__ = 'wazuh_manager_config'
_PATHS = {4: '/var/ossec/etc/ossec.conf', 5: '/etc/wazuh-manager/wazuh-manager.conf'}
_COMMON = {'log_format': 'logging/log_format', 'node_name': 'cluster/node_name',
           'cluster_name': 'cluster/name', 'cluster_port': 'cluster/port',
           'enrollment_port': 'auth/port', 'disconnect_time': 'global/agents_disconnection_time'}
_FIELDS = {
    4: {**_COMMON, 'remote_port': 'remote/port', 'log_alert_level': 'alerts/log_alert_level',
        'queue_size': 'remote/queue_size'},
    5: {**_COMMON, 'remote_port': 'remote/https/port', 'bind_address': 'remote/https/bind_addr',
        'indexer_url': 'indexer/hosts/host'},
}


def _value(key, value):
    if key.endswith('_port') or key in ('log_alert_level', 'queue_size'):
        lo, hi = {'log_alert_level': (1, 16), 'queue_size': (1, 262144)}.get(key, (1, 65535))
        if type(value) is int and lo <= value <= hi:
            return str(value)
    elif isinstance(value, str):
        if key == 'log_format' and value in ('plain', 'json', 'plain,json'):
            return value
        if key in ('node_name', 'cluster_name') and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,62}', value):
            return value
        if key == 'disconnect_time' and re.fullmatch(r'[1-9][0-9]{0,4}[smhd]', value):
            return value
        if key == 'bind_address':
            return str(ipaddress.IPv4Address(value))
        if (key == 'indexer_url' and re.fullmatch(r'https://[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[0-9]{1,5}', value)
                and 1 <= int(value.rsplit(':', 1)[1]) <= 65535):
            return value
    raise ValueError('Invalid manager setting')


def _edit(raw, major, settings):
    # Expat byte offsets preserve comments, multiple 4.x roots and unrelated secrets.
    if len(raw) > 2097152 or b'\0' in raw or b'<!' in raw.replace(b'<!--', b''):
        raise ValueError('Unsupported configuration')
    raw.decode('utf-8')
    root = 'ossec_config' if major == 4 else 'wazuh_config'
    data = b'<doc>' + raw + b'</doc>'
    parser = expat.ParserCreate()
    stack = []
    spans = {}
    check_remote = major == 4 and 'remote_port' in settings
    remote_parents = {}
    fields = _FIELDS[major]
    wanted = {fields[k]: _value(k, v) for k, v in settings.items()}

    def opening(tag, attrs):
        if len(stack) == 1 and tag != root:
            raise ValueError('Unexpected root')
        stack.append((tag, parser.CurrentByteIndex))

    def closing(tag):
        path = '/'.join(n for n, _ in stack[2:])
        _, start = stack.pop()
        if check_remote and path in ('remote/port', 'remote/connection'):
            remote_parents[path] = stack[-1][1]
        elif path not in wanted and path not in ('remote/port', 'remote/https/port', 'remote/legacy/port', 'auth/port', 'cluster/port'):
            return
        end = parser.CurrentByteIndex
        begin = start + len(tag) + 2
        if data[start:begin] != f'<{tag}>'.encode() or b'<' in data[begin:end] or path in spans:
            raise ValueError('Ambiguous or non-scalar setting')
        spans[path] = (begin, end)

    parser.StartElementHandler = opening
    parser.EndElementHandler = closing
    parser.Parse(data, True)
    if not wanted.keys() <= spans.keys():
        raise ValueError('Requested field not present')
    if check_remote and (remote_parents.get('remote/connection') != remote_parents['remote/port']
                         or data[slice(*spans['remote/connection'])] != b'secure'):
        raise ValueError('Expected a secure connection in the same remote block')
    ports = [int(wanted.get(path, data[a:b])) for path, (a, b) in spans.items() if path.endswith('/port')]
    if len(set(ports)) != len(ports):
        raise ValueError('Conflicting listener ports')
    changed = [key for key, path in fields.items() if path in wanted
               and data[slice(*spans[path])] != wanted[path].encode()]
    for (a, b), text in sorted(((spans[k], v) for k, v in wanted.items()), reverse=True):
        data = data[:a] + text.encode() + data[b:]
    return data[5:-6], changed


def _validate(candidate, major):
    commands = [['/var/ossec/bin/wazuh-' + tool, '-t', '-c', candidate]
                for tool in ('remoted', 'analysisd')] if major == 4 else [
                    ['/var/wazuh-manager/bin/wazuh-manager-conf', '--skip-file-checks', 'validate', '-f', candidate]]
    for args in commands:
        subprocess.run(args, check=True, timeout=60, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def managed(name, major, settings):
    """Manage explicit scalar settings without distributing a complete manager config."""
    ret = {'name': name, 'changes': {}, 'result': False, 'comment': 'Manager configuration rejected'}
    if major not in _PATHS or name != _PATHS[major] or not isinstance(settings, dict) or not settings:
        return ret
    path = Path(name)
    try:
        if not settings.keys() <= _FIELDS[major].keys():
            return ret
        for key, val in settings.items():
            _value(key, val)
        if not path.exists() and __opts__['test']:  # noqa: F821 - injected by Salt
            ret.update(result=None, comment='Manager configuration is pending package installation')
            return ret
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_size > 2097152:
            return ret
        original = path.read_bytes()
        candidate, changed = _edit(original, major, settings)
        if not changed:
            ret.update(result=True, comment='Manager settings already match')
            return ret
        if __opts__['test']:  # noqa: F821 - injected by Salt
            ret.update(result=None, changes={'fields': changed}, comment='Would update manager settings')
            return ret
        with tempfile.TemporaryDirectory(dir=path.parent) as work:
            staged = Path(work) / path.name
            with staged.open('xb') as stream:
                stream.write(candidate)
                stream.flush()
                os.fchown(stream.fileno(), meta.st_uid, meta.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(meta.st_mode) & 0o660)
                os.fsync(stream.fileno())
            _validate(str(staged), major)
            if path.lstat().st_ino != meta.st_ino or path.read_bytes() != original or staged.read_bytes() != candidate:
                return ret
            os.replace(staged, path)
            ret.update(result=True, changes={'fields': changed}, comment='Manager settings updated')
    except (OSError, ValueError, expat.ExpatError, subprocess.SubprocessError):
        ret.update(result=False, comment='Manager configuration or native validation failed')
    return ret


def _active():
    info = subprocess.check_output(['/usr/bin/systemctl', 'show', '-p', 'ActiveState', '-p', 'InvocationID',
                                    'wazuh-manager'], text=True, timeout=10, stderr=subprocess.DEVNULL)
    props = dict(line.split('=', 1) for line in info.splitlines() if '=' in line)
    return props.get('InvocationID') if props.get('ActiveState') == 'active' else None


def _restart(timeout):
    try:
        previous = _active()
        subprocess.run(['/usr/bin/systemctl', 'restart', 'wazuh-manager'], timeout=timeout, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        current = _active()
        if not current or current == previous:
            return False
        time.sleep(2)
        return _active() == current
    except (OSError, subprocess.SubprocessError):
        return False


def _write(path, content, meta=None):
    with path.open('xb') as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(content)
        out.flush()
        if meta:
            os.fchown(out.fileno(), meta.st_uid, meta.st_gid)
            os.fchmod(out.fileno(), stat.S_IMODE(meta.st_mode))
        os.fsync(out.fileno())


def _unchanged(path, meta, content):
    now = path.lstat()
    return (stat.S_ISREG(now.st_mode) and now.st_ino == meta.st_ino and now.st_ctime_ns == meta.st_ctime_ns
            and now.st_size == len(content) and path.read_bytes() == content)


@contextmanager
def _locked_directory(directory):
    import fcntl
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _prune(store, saved, retain):
    # The current verified snapshot wins even if the clock moved backwards.
    older = []
    for path in store.iterdir():
        if path == saved or not re.fullmatch(r'[0-9]{19}[.]bak', path.name):
            continue
        meta = path.lstat()
        if (stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == 0o600):
            older.append(path)
    for path in sorted(older, reverse=True)[retain - 1:]:
        path.unlink()


def _transaction(path, store, meta, original, candidate, retain, timeout):
    store.mkdir(mode=0o700, exist_ok=True)
    directory = store.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) != 0o700):
        raise ValueError('Unsafe backup directory')
    with _locked_directory(store) as fd, tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        proposed, previous = Path(tmp) / 'new', Path(tmp) / 'old'
        _write(proposed, candidate, meta)
        _write(previous, original, meta)
        if not _unchanged(path, meta, original):
            return False, 'conflict'
        saved = store / (str(time.time_ns()) + '.bak')
        _write(saved, original)
        os.fsync(fd)
        if saved.read_bytes() != original:
            return False, 'conflict'
        # Bound verified backups before any later conflict, restart or recovery.
        _prune(store, saved, retain)
        if not _unchanged(path, meta, original):
            return False, 'conflict'
        os.replace(proposed, path)
        active = path.lstat()
        healthy = _restart(timeout)
        if not _unchanged(path, active, candidate):
            return False, 'conflict'
        if not healthy:
            os.replace(previous, path)
            recovered = _restart(timeout) and path.read_bytes() == original
            return False, 'restored' if recovered else 'recovery_failed'
        return True, 'updated'


def guarded(name, major, settings, retain=5, health_timeout=120):
    """Change a running Manager only, restoring XML and retrying service start on failure."""
    ret = {'name': name, 'changes': {}, 'result': False, 'comment': 'Guarded manager update rejected'}
    if (type(major) is not int or major not in _PATHS or name != _PATHS[major]
            or not isinstance(settings, dict) or not settings or not settings.keys() <= _FIELDS[major].keys()
            or type(retain) is not int or not 1 <= retain <= 50
            or type(health_timeout) is not int or not 10 <= health_timeout <= 600):
        return ret
    path = Path(name)
    try:
        # The config inode is replaced; its existing parent is stable even in test mode.
        with _locked_directory(path.parent):
            meta = path.lstat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1
                    or meta.st_size > 2097152 or stat.S_IMODE(meta.st_mode) & ~0o660
                    or not _active()):
                ret['comment'] = 'Guarded update requires a running Manager and a private root-owned configuration'
                return ret
            original = path.read_bytes()
            candidate, changed = _edit(original, major, settings)
            if not changed:
                ret.update(result=True, comment='Manager settings already match')
            elif __opts__['test']:  # noqa: F821
                ret.update(result=None, changes={'fields': changed}, comment='Would back up, validate, update and restart Manager')
            else:
                with tempfile.TemporaryDirectory(dir=path.parent) as work:
                    staged = Path(work) / path.name
                    _write(staged, candidate, meta)
                    _validate(str(staged), major)
                    if staged.read_bytes() != candidate or not _active():
                        return ret
                store = Path('/var/backups') / ('salt-wazuh-manager-' + str(major))
                ok, outcome = _transaction(path, store, meta, original, candidate, retain, health_timeout)
                ret.update(result=ok, changes={'fields': changed, 'transaction': outcome},
                           comment='Guarded manager update: ' + outcome)
    except (ImportError, ValueError, OSError, expat.ExpatError, subprocess.SubprocessError):
        ret.update(result=False, comment='Guarded update failed; inspect local service, configuration and backup')
    return ret
