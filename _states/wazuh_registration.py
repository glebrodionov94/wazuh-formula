"""One attempt at local enrollment. Never force, never pass credentials in argv."""
import os
import re
import subprocess
from pathlib import Path

__virtualname__ = 'wazuh_registration'


def _paths(major):
    tool = 'wazuh-agent-auth' if major == 5 else 'agent-auth'
    if os.name == 'nt':
        base = Path(r'C:\Program Files (x86)\ossec-agent')
        return base / (tool + '.exe'), base / 'client.keys'
    return Path('/var/ossec/bin') / tool, Path('/var/ossec/etc/client.keys')


def _identity(key, name):
    if key.is_symlink():
        raise ValueError
    if not key.exists():
        return None
    if not key.is_file() or key.stat().st_size > 8192:
        raise ValueError
    raw = key.read_bytes().strip()
    if not raw:
        return None
    fields = raw.split()
    if (len(fields) != 4 or not re.fullmatch(rb'[0-9]{3,16}', fields[0]) or int(fields[0]) == 0
            or fields[1] != name.encode('ascii') or len(fields[3]) < 32):
        raise ValueError
    return fields[0].decode('ascii')


def _ref(ref):
    return isinstance(ref, str) and re.fullmatch(r'sdb://[a-zA-Z0-9_-]+/[a-zA-Z0-9_./:-]+', ref) and '..' not in ref


def registered(name, major, token_ref=None, password_ref=None, manager=None, ca_path=None,
               port=1515, groups=None, timeout=60):
    """Use a private SDB reference on the endpoint; verify local ID and expected name."""
    ret = {'name': name, 'changes': {}, 'result': False, 'comment': 'Invalid enrollment settings'}
    groups = [] if groups is None else groups
    if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{1,127}', name)
            or type(major) is not int or major not in (4, 5) or type(timeout) is not int or not 5 <= timeout <= 600
            or type(port) is not int or not 1 <= port <= 65535 or not isinstance(groups, list)
            or any(not isinstance(g, str) or not re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}', g)
                   or g.lower() == 'all' for g in groups)):
        return ret
    tool, key = _paths(major)
    marker = key.with_name('.salt-enrollment-pending')
    password = key.with_name('authd.pass')
    args = [str(tool)]
    if major == 5:
        if not _ref(token_ref) or any(v is not None for v in (password_ref, manager, ca_path)) or groups or port != 1515:
            return ret
    else:
        if (token_ref is not None or not isinstance(manager, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', manager)
                or not isinstance(ca_path, str) or not Path(ca_path).is_absolute()
                or (password_ref is not None and (not _ref(password_ref) or os.name == 'nt'))):
            return ret
        args += ['-A', name, '-m', manager, '-p', str(port), '-v', ca_path]
        if groups:
            args += ['-G', ','.join(groups)]
    try:
        ret['comment'] = 'Existing key is invalid or belongs to another identity; refusing enrollment'
        identity = _identity(key, name)
        if marker.exists() or marker.is_symlink():
            ret['comment'] = 'Incomplete enrollment; inspect manager and endpoint before clearing the pending marker'
            return ret
        if identity:
            ret.update(result=True, comment='Local ID and agent name already present; verify active status on controller')
            return ret
        if password_ref and (password.exists() or password.is_symlink()):
            ret['comment'] = 'Existing authd.pass conflicts with password_ref; refusing enrollment'
            return ret
        if __opts__['test']:  # noqa: F821
            ret.update(result=None, comment='Would enroll a stopped agent after installation; no SDB read')
            return ret
        ret['comment'] = 'A stopped Agent, enrollment tool and required credential files must be available'
        if not tool.is_file() or tool.is_symlink() or __salt__['service.status']('WazuhSvc' if os.name == 'nt' else 'wazuh-agent') is not False:  # noqa: F821
            return ret
        if major == 4 and (not Path(ca_path).is_file() or (not password_ref and
                           (password.is_symlink() or not password.is_file() or not password.stat().st_size))):
            return ret
        secret = None
        if token_ref or password_ref:
            ret['comment'] = 'SDB credential unavailable or invalid'
            value = __salt__['sdb.get'](token_ref or password_ref)  # noqa: F821
            if (not isinstance(value, str) or not value.strip() or len(value) > 16384
                    or value.startswith('sdb://') or any(c in value for c in '\r\n\0')):
                return ret
            secret = (value + '\n').encode('utf-8')
        ret['comment'] = 'Enrollment preparation failed; check local key and credential files'
        created = None
        dispatched = False
        pending = None
        marker_fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            try:
                pending = os.fstat(marker_fd)
            finally:
                os.close(marker_fd)
            if _identity(key, name) is not None:
                return ret
            if password_ref:
                fd = os.open(password, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'wb') as stream:
                    created = os.fstat(fd)
                    stream.write(secret)
            ret['comment'] = 'Enrollment not confirmed; inspect local and manager inventory, never replay automatically'
            dispatched = True
            subprocess.run(args, input=secret if major == 5 else b'', check=True, timeout=timeout,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            try:
                if created is not None and os.path.samestat(password.lstat(), created):
                    password.unlink()
            finally:
                if not dispatched and (pending is None or os.path.samestat(marker.lstat(), pending)):
                    marker.unlink()
        identity = _identity(key, name)
        if identity and os.path.samestat(marker.lstat(), pending):
            marker.unlink()
            ret.update(result=True, changes={'identifier': identity}, comment='Local enrollment verified; check active status on controller')
    except Exception:  # noqa: BLE001 - extension exceptions can contain secret values
        # Never serialize resolver exceptions, token contents or native output.
        ret['result'] = False
    return ret
