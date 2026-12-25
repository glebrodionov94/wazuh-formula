"""Run only on a stopped Manager in a private, disposable systemd-nspawn lab."""
import hashlib
import json
import subprocess as sp
import sys
import tempfile
from pathlib import Path
from uuid import uuid4


def main(major):
    if not __debug__ or sp.check_output(['systemd-detect-virt', '-c'], text=True).strip() != 'systemd-nspawn':
        raise SystemExit('Not an isolated container')
    assert {p.name for p in Path('/sys/class/net').iterdir()} == {'lo'}
    assert Path.cwd() == Path('/srv/lab')
    path = {4: Path('/var/ossec/etc/ossec.conf'), 5: Path('/etc/wazuh-manager/wazuh-manager.conf')}[major]
    assert path.is_file() and not path.is_symlink()
    name = 'saltlab' + uuid4().hex[:12]
    saved = Path(f'/var/backups/salt-wazuh-xml-{major}/{name}.bak')
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    changed = original + b'\n'
    expected = hashlib.sha256(changed).hexdigest()
    metadata = path.stat()

    def stopped():
        return sp.check_output(['systemctl', 'show', '-p', 'ActiveState', '--value', 'wazuh-manager']).strip() == b'inactive'

    unit = 'wazuh-manager.service'
    mask = Path('/run/systemd/system') / unit

    def loaded():
        return sp.check_output(['systemctl', 'show', '-p', 'LoadState', '--value', unit]).strip() == b'loaded'

    assert stopped() and loaded() and not saved.exists() and not mask.is_symlink() and not mask.exists()
    masked = False
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        conf = {'id': 'xml-lab', 'file_client': 'local', 'file_roots': {'base': ['/srv/lab/wazuh-formula']},
                'pillar_roots': {'base': [td + '/pillar']}, 'minion_id_caching': False,
                'grains_cache': False, 'enable_fqdns_grains': False}
        for k in ('cachedir', 'log_file', 'pki_dir', 'sock_dir', 'pidfile', 'extension_modules'):
            conf[k] = str(folder / k)
        (folder / 'minion').write_text(json.dumps(conf))
        (folder / 'pillar').mkdir()
        (folder / 'pillar/top.sls').write_text('base:\n  xml-lab:\n    - node\n')
        pillar = folder / 'pillar/node.sls'
        cfg = {'action': 'create', 'major': major, 'name': name}

        def check(dry, expected_result, changes):
            pillar.write_text(json.dumps({'wazuh_backup': cfg}))
            proc = sp.run(['salt-call', '--local', '-c', td, '--retcode-passthrough', '--out=json', '-l', 'error',
                           'state.apply', 'wazuh.backup', 'test=' + str(dry)], capture_output=True, timeout=100, check=False)
            result = json.loads(proc.stdout)['local']
            assert isinstance(result, dict) and len(result) == 1
            item = next(iter(result.values()))
            assert item['__id__'] == 'wazuh-manager-backup' and item['result'] is expected_result, item['comment']
            assert bool(item['changes']) is changes and bool(proc.returncode) is (expected_result is False)
            assert stopped()
            print(major, cfg['action'], 'dry' if dry else 'apply', item['comment'], flush=True)

        check(True, None, True)
        assert not saved.exists()
        check(False, True, True)
        assert saved.read_bytes() == digest.encode() + b'\n' + original and saved.stat().st_mode & 0o777 == 0o600
        check(False, True, False)
        assert path.read_bytes() == original and stopped()
        try:
            with path.open('ab') as stream:
                stream.write(b'\n')
            cfg.update(action='restore', confirm_restore=True, expected_current_sha256=expected,
                       expected_backup_sha256=digest)
            check(True, False, False)
            check(False, False, False)
            assert path.read_bytes() == changed and loaded() and not mask.is_symlink() and not mask.exists()
            sp.run(['systemctl', 'mask', '--runtime', unit], check=True, timeout=30)
            masked = True
            assert mask.readlink() == Path('/dev/null') and stopped()
            cfg.update(expected_current_sha256='0' * 64)
            check(False, False, False)
            assert path.read_bytes() == changed
            cfg.update(expected_current_sha256=expected)
            check(True, None, True)
            assert path.read_bytes() == changed
            check(False, True, True)
            assert path.read_bytes() == original
            restored = path.stat()
            assert (metadata.st_mode, metadata.st_uid, metadata.st_gid) == (restored.st_mode, restored.st_uid, restored.st_gid)
            check(False, True, False)
            assert path.stat().st_ino == restored.st_ino
        finally:
            if stopped() and not path.is_symlink() and path.read_bytes() == changed:
                path.write_bytes(original)
            if path.read_bytes() == original and saved.read_bytes() == digest.encode() + b'\n' + original:
                saved.unlink()
                if masked:
                    assert stopped() and mask.readlink() == Path('/dev/null')
                    sp.run(['systemctl', 'unmask', '--runtime', unit], check=True, timeout=30)
        assert loaded() and stopped() and not saved.exists() and path.read_bytes() == original
        print('Snapshot, restore, permissions, stopped unit and cleanup verified')


if __name__ == '__main__':
    main(int(sys.argv[1]))
