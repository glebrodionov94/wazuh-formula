"""Exercise a real failed systemd start and Salt recovery in a disposable guest."""
import subprocess
from pathlib import Path

from acceptance import apply, call, shell, snapshot

UNIT = 'wazuh-agent.service'
DROP_IN = Path('/run/systemd/system') / (UNIT + '.d') / '90-salt-lab-failure.conf'
CONFIG = Path('/var/ossec/etc/ossec.conf')


def systemctl(*args):
    subprocess.run(['systemctl', *args], check=True, timeout=90)


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Run only in the isolated agent test guest')
    assert shell('hostname') == 'wazuh-agent-lab'
    assert not Path('/var/ossec/etc/client.keys').read_bytes().strip(), 'Unenrolled fixture required'
    assert shell('systemctl', 'is-active', UNIT) == 'active'
    assert not DROP_IN.parent.exists() and not DROP_IN.parent.is_symlink()
    apply(dry=True, repeat=True)
    before = snapshot('agent')
    mtime = CONFIG.stat().st_mtime_ns
    DROP_IN.parent.mkdir(mode=0o755)
    try:
        with DROP_IN.open('x') as out:
            out.write('[Service]\nExecStartPre=/bin/false\n')
        systemctl('daemon-reload')
        systemctl('stop', UNIT)
        stopped = snapshot('agent')
        assert shell('systemctl', 'show', '-p', 'ActiveState', '--value', UNIT) == 'inactive'
        assert apply(dry=True) == ['wazuh-service']
        assert stopped == snapshot('agent')
        result = call('state.apply', 'wazuh', fail=True)
        assert [x['__id__'] for x in result.values() if x['result'] is False] == ['wazuh-service']
        assert shell('systemctl', 'show', '-p', 'ActiveState', '--value', UNIT) == 'failed'
        assert before[1:] == snapshot('agent')[1:]
        print('Start failure reported by Salt; package and config unchanged', flush=True)
    finally:
        DROP_IN.unlink(missing_ok=True)
        DROP_IN.parent.rmdir()
        systemctl('daemon-reload')
    assert apply(dry=True) == ['wazuh-service']
    assert shell('systemctl', 'show', '-p', 'ActiveState', '--value', UNIT) == 'failed'
    assert apply() == ['wazuh-service']
    after = snapshot('agent')
    assert after[0] and after[0] != before[0] and after[1:] == before[1:]
    assert shell('systemctl', 'is-active', UNIT) == 'active'
    apply(repeat=True)
    assert snapshot('agent') == after and CONFIG.stat().st_mtime_ns == mtime
    assert 'wazuh-agentd is running' in shell('/var/ossec/bin/wazuh-control', 'status')
    print('Service recovered; stable invocation:', after[0])


if __name__ == '__main__':
    main()
