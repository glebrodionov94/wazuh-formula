"""Fresh 5.0 packaging/config tests. No service activation, real secrets or enrollment."""
import hashlib
import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

from acceptance import PILLAR, ROOT, apply, call, setup, shell


def main(role):
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Private disposable guest required')
    assert shell('hostname') == 'wazuh-five-lab' and role in ('manager', 'agent')
    assert not Path('/etc/apt/sources.list').exists()
    assert not Path('/etc/wazuh-manager/local.env').exists()
    setup('agent')  # Set up isolated Salt roots; write the actual role below.
    (PILLAR / 'common.sls').write_text('wazuh_deploy:\n  version: 5.0.0-1\n')
    key = ROOT / 'wazuh-formula/lab-wazuh.asc'
    repo = {'key_source': 'salt://' + key.name, 'uri': 'file:///opt/repo',
            'key_sha256': hashlib.sha256(key.read_bytes()).hexdigest()}
    data = {'role': role}
    if role == 'agent':
        data['manager_address'] = '127.0.0.1'
        path = Path('/var/ossec/etc/ossec.conf')
    else:
        data['manager'] = {'remote_port': 1517, 'node_name': 'labnode05'}
        path = Path('/etc/wazuh-manager/wazuh-manager.conf')
    target = PILLAR / 'wazuh-ci.sls'
    target.write_text(json.dumps({'wazuh_deploy': data, 'wazuh_repository': repo}))
    call('saltutil.sync_states')
    assert 'wazuh-config' in call('state.show_sls', 'wazuh.config')
    before = path.read_bytes() if path.exists() else None
    plan = apply('wazuh.config', dry=True)
    assert (path.read_bytes() if path.exists() else None) == before
    if before is None:
        assert 'wazuh-package' in plan
    apply('wazuh.config')
    actual = path.read_bytes()
    xml = ET.fromstring(b'<doc>' + actual + b'</doc>')
    if role == 'manager':
        assert xml.findtext('wazuh_config/cluster/node_name') == 'labnode05'
        assert xml.findtext('wazuh_config/remote/https/port') == '1517'
        assert xml.findtext('wazuh_config/cluster/key')
    else:
        assert xml.findtext('ossec_config/agent/manager/endpoint') == '127.0.0.1:1517/wazuh-manager/'
    assert '5.0.0-1' in shell('dpkg-query', '-W', 'wazuh-' + role)
    apply('wazuh.config', dry=True, repeat=True)
    apply('wazuh.config', repeat=True)
    assert path.read_bytes() == actual
    assert shell('systemctl', 'show', '-p', 'ActiveState', '--value', 'wazuh-' + role) == 'inactive'
    gate = 'wazuh-credentials' if role == 'manager' else 'wazuh-enrollment'
    failed = call('state.sls_id', gate, 'wazuh.service.running', fail=True)
    assert {row['__id__'] for row in failed.values() if row['result'] is False} == {gate}
    print(role, '5.0.0-1 configuration verified without service start')


if __name__ == '__main__':
    main(sys.argv[1])
