"""Exercise managed group XML in a disposable, offline, single-manager test lab."""
import json
from pathlib import Path
from uuid import uuid4

from acceptance import PILLAR, ROOT, apply, call, shell, snapshot


def main():
    if shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Run only in an isolated systemd-nspawn guest')
    assert 'wazuh_group.present' in call('sys.list_state_functions', 'wazuh_group')
    assert 'wazuh_manager.api_info' in call('sys.list_functions', 'wazuh_manager')
    assert call('wazuh_manager.api_info')['api_version'].lstrip('v').startswith('4.')
    name = 'saltlab-' + uuid4().hex[:12]
    path = PILLAR / 'wazuh-ci.sls'
    old = path.read_text()
    source = ROOT / 'wazuh-formula' / (name + '.conf')
    before = snapshot('manager')
    try:
        source.write_text('<agent_config><syscheck><frequency>43200</frequency></syscheck></agent_config>')
        path.write_text(json.dumps({'wazuh_resources': {'groups': {name: {'source': 'salt://' + source.name}}}}))
        high = call('state.show_sls', 'wazuh.resources')
        assert 'wazuh-group-' + name in high
        assert apply('wazuh.resources', dry=True)
        assert not call('wazuh_group.get', name)
        assert apply('wazuh.resources')
        assert call('wazuh_group.get', name)['name'] == name
        apply('wazuh.resources', repeat=True)
        digest = call('wazuh_group.configuration_hash', name)
        source.write_text(source.read_text().replace('43200', '21600'))
        assert apply('wazuh.resources', dry=True)
        assert call('wazuh_group.configuration_hash', name) == digest
        assert apply('wazuh.resources')
        assert call('wazuh_group.configuration_hash', name) != digest
        apply('wazuh.resources', repeat=True)
        assert snapshot('manager') == before
        print('Group creation, update, dry runs and convergence verified')
    finally:
        path.write_text(old)
        source.unlink(missing_ok=True)
        if call('wazuh_group.get', name):
            call('state.single', 'wazuh_group.absent', name, 'confirm=True')
            assert not call('wazuh_group.get', name)


if __name__ == '__main__':
    main()
