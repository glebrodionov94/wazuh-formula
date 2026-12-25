"""Read-only deployment gates; Salt supplies OS, role and package guards at render time."""
import datetime
import os
import shutil
from pathlib import Path

__virtualname__ = 'wazuh_preflight'


def _memory():
    import psutil
    total = psutil.virtual_memory().total
    # Respect a private cgroup v2 namespace when the container sees host RAM.
    limit = Path('/sys/fs/cgroup/memory.max')
    if os.name == 'posix' and limit.is_file():
        value = limit.read_text().strip()
        if value != 'max':
            total = min(total, int(value))
    return total // (1024 ** 2)


def _busy(ports):
    import psutil
    try:
        return sorted({c.laddr.port for c in psutil.net_connections(kind='tcp')
                       if c.status == psutil.CONN_LISTEN and c.laddr.port in ports})
    except psutil.Error as error:
        raise OSError('TCP listener inspection unavailable') from error


def _certificate(filename):
    from cryptography import x509
    path = Path(filename)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
        return False
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    now = datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017
    if hasattr(cert, 'not_valid_before_utc'):
        return cert.not_valid_before_utc <= now < cert.not_valid_after_utc
    return cert.not_valid_before <= now.replace(tzinfo=None) < cert.not_valid_after


def checked(name, min_memory_mb=0, min_free_disk_gb=0, ports=None, certificates=None, disk_path=None):
    """Check capacity, explicitly requested free TCP ports and PEM validity without writing."""
    ret = {'name': name, 'changes': {}, 'result': False, 'comment': 'Invalid preflight options'}
    ports = [] if ports is None else ports
    certificates = [] if certificates is None else certificates
    if (name not in ('agent', 'manager') or any(type(n) is not int or n < 0 for n in (min_memory_mb, min_free_disk_gb))
            or not isinstance(ports, list) or not all(type(p) is int and 1 <= p <= 65535 for p in ports)
            or len(set(ports)) != len(ports) or not isinstance(certificates, list)
            or not all(isinstance(p, str) and p for p in certificates)):
        return ret
    failures = []
    try:
        if min_memory_mb and _memory() < min_memory_mb:
            failures.append('RAM below required MiB')
        if min_free_disk_gb:
            target = Path(disk_path or (os.environ.get('SystemDrive', 'C:') + '/' if os.name == 'nt' else '/var'))
            if not target.is_absolute() or not target.is_dir() or shutil.disk_usage(target).free < min_free_disk_gb * 1024 ** 3:
                failures.append('Missing directory or insufficient free GiB')
        if ports:
            busy = _busy(ports)
            if busy:
                failures.append('TCP listeners already in use: ' + ', '.join(map(str, busy)))
        if not all(_certificate(p) for p in certificates):
            failures.append('Missing or invalid PEM certificate')
    except (ImportError, OSError, TypeError, ValueError, OverflowError):
        failures.append('Unable to verify deployment prerequisites')
    ret.update(result=not failures, comment='; '.join(failures) or 'Requested Wazuh prerequisites satisfied')
    return ret
