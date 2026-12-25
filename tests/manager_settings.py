"""Exercise a real manager configuration change in a bounded 4.14 guest."""
import json
from pathlib import Path

from acceptance import PILLAR, apply, call, shell, snapshot


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('A private manager guest is required')
    assert shell('hostname') == 'wazuh-lab'
    config = Path('/var/ossec/etc/ossec.conf')
    original = config.read_bytes()
    assert b'<log_alert_level>3</log_alert_level>' in original
    assert b'<vulnerability-detection>' in original
    pillar = PILLAR / 'wazuh-ci.sls'
    previous = pillar.read_bytes()
    before = snapshot('manager')
    assert before[0] and b'4.14.12-1' in before[2]
    try:
        for level in (4, 3):
            pillar.write_text(json.dumps({'wazuh_deploy': {'role': 'manager',
                                          'manager': {'log_alert_level': level, 'remote_port': 1514}}}))
            assert 'wazuh-config' in call('state.show_sls', 'wazuh')
            initial = snapshot('manager')
            assert 'wazuh-config' in apply(dry=True)
            assert snapshot('manager') == initial
            assert 'wazuh-config' in apply()
            after = snapshot('manager')
            assert after[0] and after[0] != initial[0]
            assert shell('systemctl', 'is-active', 'wazuh-manager') == 'active'
            assert config.read_bytes() == original.replace(b'<log_alert_level>3</log_alert_level>',
                                                          f'<log_alert_level>{level}</log_alert_level>'.encode())
            apply(dry=True, repeat=True)
            apply(repeat=True)
            assert after == snapshot('manager')
        assert config.read_bytes() == original
        print('Manager change, rollback, exact byte preservation and stable repeats verified')
    finally:
        pillar.write_bytes(previous)


if __name__ == '__main__':
    main()
