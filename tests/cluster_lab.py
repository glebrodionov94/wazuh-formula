"""Validate disposable manager XML candidates only. Never apply or start a cluster."""
import hashlib
import secrets
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from cluster_settings import FOUR, S, editor


def main(major):
    if (not __debug__ or subprocess.check_output(['systemd-detect-virt', '-c'], text=True).strip() != 'systemd-nspawn'
            or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}):
        raise SystemExit('Requires a private network-isolated lab')
    path = Path(editor._PATHS[major])
    raw = path.read_bytes()
    generated = secrets.token_hex(16)
    editor.__salt__ = {'sdb.get': lambda ref: generated}
    config = dict(FOUR if major == 4 else S, feed_update_interval='120m', auth_use_password=True)
    if major == 4:
        config.update(rootcheck_frequency=54000, syscheck_frequency=54000, email_alert_level=10,
                      sca_interval='24h', alerts_log=True, jsonout_output=True)
    else:
        config.update(legacy_queue_size=8192)
    old = ET.fromstring(b'<wrap>' + raw + b'</wrap>').findtext('./*/cluster/key')
    if old:
        config['cluster_previous_sha256'] = hashlib.sha256(old.encode()).hexdigest()
    for role, address in [('worker', '192.0.2.12'), ('master', '192.0.2.11')]:
        config.update(cluster_role=role, cluster_bind=address)
        target, fields = editor._edit(raw, major, config)
        assert generated not in str(fields) and generated.encode() in target
        assert editor._edit(target, major, config) == (target, [])
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            candidate = Path(tmp) / path.name
            candidate.write_bytes(target)
            editor._validate(str(candidate), major)
            assert candidate.read_bytes() == target and path.read_bytes() == raw
        print('Manager', major, role, 'native candidate validation OK. Original unchanged.')


if __name__ == '__main__':
    main(int(sys.argv[1]))
