"""Exercise render errors and check_cmd against an already converged disposable role."""
import json
import sys
from pathlib import Path

from acceptance import PILLAR, ROOT, call, shell, snapshot


def main(role):
    if shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Dedicated isolated guest required')
    before = snapshot(role)
    assert before[0] and role in ('manager', 'agent')
    path = PILLAR / 'wazuh-ci.sls'
    old = path.read_text()
    candidate = ROOT / 'wazuh-formula' / 'invalid-lab.conf'
    try:
        for bad in ({'role': 'unsupported'}, {'role': role, 'version': 'latest'},
                    {'role': role, 'config_source': 'https://example.invalid/test'},
                    {'role': role, 'config_source': 'salt://a', 'unknown': True},
                    {'role': 'agent', 'manager_address': 'a<b'},
                    {'role': 'manager', 'accept_package_config': 'true'},
                    {'role': role, 'config_source': 'salt://a', 'version': '4.13.0-1'}):
            path.write_text(json.dumps({'wazuh_deploy': bad}))
            call('state.show_sls', 'wazuh', fail=True)
        candidate.write_text('<ossec_config><invalid>')
        path.write_text(json.dumps({'wazuh_deploy': {'role': role, 'config_source': 'salt://' + candidate.name}}))
        failure = call('state.apply', 'wazuh', fail=True)
        assert any(item['__id__'] == 'wazuh-config' and item['result'] is False for item in failure.values())
        assert before == snapshot(role)
        if role == 'agent':
            candidate.write_text('<ossec_config><client><server><address>127.0.0.1</address>'
                                 '<port>90000</port></server></client></ossec_config>')
            failure = call('state.apply', 'wazuh', fail=True)
            assert any(item['__id__'] == 'wazuh-config' and item['result'] is False for item in failure.values())
            assert before == snapshot(role)
        print('Invalid inputs and invalid XML rejected; configuration and service unchanged')
    finally:
        path.write_text(old)
        candidate.unlink(missing_ok=True)


if __name__ == '__main__':
    main(sys.argv[1])
