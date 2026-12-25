"""Fault injection only in the bounded private Manager 4.14 fixture."""
import json
from pathlib import Path

from acceptance import PILLAR, apply, call, shell, snapshot

CONFIG = Path('/var/ossec/etc/ossec.conf')
UNIT = 'wazuh-manager'
DROP = Path('/run/systemd/system/wazuh-manager.service.d/90-salt-guard-test.conf')
STORE = Path('/var/backups/salt-wazuh-manager-4')


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Refusing to run outside the isolated lab')
    assert shell('hostname') == 'wazuh-lab' and shell('systemctl', 'is-active', UNIT) == 'active'
    original = CONFIG.read_bytes()
    assert original == Path('/srv/lab/wazuh-formula/lab-manager.conf').read_bytes()
    assert b'<log_alert_level>3</log_alert_level>' in original and b'4.14.12-1' in snapshot('manager')[2]
    assert not DROP.parent.exists() and not DROP.parent.is_symlink()
    pillar = PILLAR / 'wazuh-ci.sls'
    previous = pillar.read_bytes()
    cfg = {'role': 'manager', 'manager': {'log_alert_level': 4, 'remote_port': 1514},
           'preflight': {'enabled': True, 'min_memory_mb': 999999999},
           'rollback': {'enabled': True, 'retain': 3, 'health_timeout': 120}}

    def write():
        pillar.write_text(json.dumps({'wazuh_deploy': cfg}))

    try:
        before = snapshot('manager')
        write()
        for dry in ('True', 'False'):
            bad = call('state.apply', 'wazuh', 'test=' + dry, fail=True)
            ids = {x['__id__'] for x in bad.values() if x['result'] is False}
            assert {'wazuh-preflight', 'wazuh-package', 'wazuh-config', 'wazuh-service'} <= ids, ids
            assert snapshot('manager') == before
        print('Insufficient memory blocked apply and test before package/config/service', flush=True)
        cfg['preflight']['min_memory_mb'] = 128
        write()
        backups = set(STORE.glob('*.bak'))
        assert 'wazuh-config' in apply(dry=True)
        assert snapshot('manager') == before and backups == set(STORE.glob('*.bak'))
        DROP.parent.mkdir(mode=0o755)
        try:
            with DROP.open('x') as out:
                out.write('[Service]\nExecStartPre=/usr/bin/grep -Fq "<log_alert_level>3</log_alert_level>" /var/ossec/etc/ossec.conf\n')
            shell('systemctl', 'daemon-reload')
            failed = call('state.apply', 'wazuh', fail=True)
            result = next(item for item in failed.values() if item['__id__'] == 'wazuh-config')
            assert result['result'] is False and result['changes'].get('transaction') == 'restored', result['comment']
            assert CONFIG.read_bytes() == original and shell('systemctl', 'is-active', UNIT) == 'active'
            assert snapshot('manager')[0] != before[0]
            assert any(f.read_bytes() == original and f.stat().st_mode & 0o777 == 0o600 for f in STORE.glob('*.bak'))
            print('Rollback after failed real restart verified; Salt returned False and Manager is active', flush=True)
        finally:
            DROP.unlink(missing_ok=True)
            DROP.parent.rmdir()
            shell('systemctl', 'daemon-reload')
        for level in (4, 3):
            cfg['manager']['log_alert_level'] = level
            write()
            assert apply() == ['wazuh-config']
            after = snapshot('manager')
            assert CONFIG.read_bytes() == original.replace(b'<log_alert_level>3</log_alert_level>',
                                                          f'<log_alert_level>{level}</log_alert_level>'.encode())
            apply(dry=True, repeat=True)
            apply(repeat=True)
            assert after == snapshot('manager') and shell('systemctl', 'is-active', UNIT) == 'active'
        assert CONFIG.read_bytes() == original and len(list(STORE.glob('*.bak'))) <= 3
        print('Guarded changes, no-op repetitions, backup retention and original bytes verified')
    finally:
        pillar.write_bytes(previous)


if __name__ == '__main__':
    main()
