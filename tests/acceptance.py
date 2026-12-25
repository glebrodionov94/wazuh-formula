"""Run only in a dedicated, network-isolated systemd-nspawn Debian 12 lab."""
import hashlib
import json
import subprocess as sp
import sys
from pathlib import Path

ROOT = Path('/srv/lab')
CONF = ROOT / 'conf'
PILLAR = ROOT / 'pillar'


def shell(*args):
    return sp.check_output(args, text=True, stderr=sp.DEVNULL).strip()


def call(*args, fail=False):
    proc = sp.run(['salt-call', '--local', '-c', str(CONF), '--retcode-passthrough',
                   '--out=json', '-l', 'error', *args], check=False, text=True, capture_output=True, timeout=420)
    if bool(proc.returncode) != fail:
        print('Unexpected Salt result; inspect the private lab log')
        raise RuntimeError(f'{args[0]} returned {proc.returncode}')
    return json.loads(proc.stdout)['local']


def setup(role):
    for path in (CONF, PILLAR):
        path.mkdir(mode=0o700, exist_ok=True)
    if not (CONF / 'minion').exists():
        (CONF / 'minion').write_text(json.dumps({
            'id': 'wazuh-ci', 'minion_id_caching': False, 'file_client': 'local',
            'file_roots': {'base': [str(ROOT / 'wazuh-formula')]},
            'pillar_roots': {'base': [str(PILLAR)]}, 'cachedir': str(ROOT / 'cache'),
            'pki_dir': str(ROOT / 'pki'), 'sock_dir': str(ROOT / 'sock'),
            'pidfile': str(ROOT / 'salt.pid'), 'log_file': str(ROOT / 'salt.log'),
            'grains_cache': False, 'enable_fqdns_grains': False,
        }))
    (PILLAR / 'top.sls').write_text('base:\n  wazuh-ci:\n    - common\n    - wazuh-ci\n')
    (PILLAR / 'common.sls').write_text('wazuh_deploy:\n  version: 4.14.12-1\n')
    data = {'role': role}
    if role == 'manager':
        source = ROOT / 'wazuh-formula' / 'lab-manager.conf'
        if not source.is_file():
            sys.exit('Provide a lab-manager.conf with vulnerability detection disabled')
        from xml.etree import ElementTree as ET
        xml = ET.fromstring('<root>' + source.read_text() + '</root>')
        if [x.text for x in xml.findall('./ossec_config/vulnerability-detection/enabled')] != ['no']:
            sys.exit('Use a resource-limited test configuration')
        data['config_source'] = 'salt://lab-manager.conf'
    if role == 'agent':
        data['manager_address'] = '127.0.0.1'
    (PILLAR / 'wazuh-ci.sls').write_text(json.dumps({'wazuh_deploy': data}))


def snapshot(role):
    path = Path('/var/ossec/etc/ossec.conf')
    unit = 'wazuh-' + role
    return (shell('systemctl', 'show', '-p', 'InvocationID', '--value', unit),
            hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None,
            sp.run(['dpkg-query', '-W', unit], check=False, capture_output=True).stdout)


def apply(sls='wazuh', dry=False, repeat=False):
    result = call('state.apply', sls, 'test=' + str(dry))
    assert result and isinstance(result, dict), result
    changed = []
    for item in result.values():
        status = item['result']
        assert status is True or (dry and status is None), (item['__id__'], item['comment'])
        if item['changes'] or status is None:
            changed.append(item['__id__'])
    print(sls, 'dry' if dry else 'apply', 'states:', len(result), 'changed:', changed, flush=True)
    if repeat:
        assert not changed
    return changed


if __name__ == '__main__':
    if shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or list(Path('/sys/class/net').iterdir()) != [Path('/sys/class/net/lo')]:
        sys.exit('Refusing to operate outside a private disposable container')
    role = sys.argv[1]
    assert role in ('manager', 'agent')
    setup(role)
    high = call('state.show_sls', 'wazuh')
    assert {'wazuh-package', 'wazuh-service'} <= set(high), high
    before = snapshot(role)
    plan = apply(dry=True)
    assert before == snapshot(role)
    if not before[2]:
        assert 'wazuh-package' in plan
    apply()
    after = snapshot(role)
    assert after[0] and shell('systemctl', 'is-active', 'wazuh-' + role) == 'active'
    assert b'4.14.12-1' in after[2]
    apply(repeat=True)
    assert snapshot(role) == after
    print(role, 'stable invocation:', after[0])
