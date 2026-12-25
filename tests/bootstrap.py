"""Bootstrap an empty, disposable agent guest with only a signed offline mirror."""
from pathlib import Path

from acceptance import apply, call, setup, shell, snapshot
from repository import SOURCE, configure


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Run only in the isolated agent test guest')
    assert shell('hostname') == 'wazuh-agent-lab'
    assert not Path('/etc/apt/sources.list').exists()
    assert not list(Path('/etc/apt/sources.list.d').glob('*.sources'))
    assert not list(Path('/etc/apt/sources.list.d').glob('*.list'))
    assert not list(Path('/var/lib/apt/lists').glob('*Packages*'))
    assert not list(Path('/var/cache/apt/archives').glob('wazuh-agent*.deb'))
    setup('agent')
    configure()
    before = snapshot('agent')
    assert not any(before), 'Requires an empty agent guest'
    ids = {'wazuh-repository', 'wazuh-package', 'wazuh-config', 'wazuh-service'}
    assert ids <= set(call('state.show_sls', 'wazuh'))
    assert ids <= set(apply(dry=True))
    assert not SOURCE.exists() and snapshot('agent') == before
    assert not list(Path('/var/lib/apt/lists').glob('*Packages*'))
    assert ids <= set(apply())
    after = snapshot('agent')
    assert after[0] and after[1] and b'4.14.12-1' in after[2]
    assert shell('systemctl', 'is-active', 'wazuh-agent') == 'active'
    assert shell('systemctl', 'is-enabled', 'wazuh-agent') == 'enabled'
    apply(repeat=True)
    assert after == snapshot('agent')
    print('Agent installed from signed mirror, stable invocation:', after[0])


if __name__ == '__main__':
    main()
