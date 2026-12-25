"""Edit only allowlisted Wazuh manager values, never returning the XML or key material."""
import ipaddress
import os
import re
import stat
import subprocess
import tempfile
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
