"""Disposable localhost-only checks for the membership controller state."""
import json
from pathlib import Path
from uuid import uuid4

from acceptance import CONF, PILLAR, apply, call, shell, snapshot
from saltext.wazuh.utils.client import ManagerClient, agent_id
from saltext.wazuh.utils.config import load_profile
from saltext.wazuh.utils.resources import (
    create_group,
    delete_group,
    get_agent,
    groups,
    memberships,
    named,
)


def reconcile(api, name, identifier, wanted, *, exact=False):
    policy = {'identifier': identifier, 'groups': wanted, 'exact': exact}
    target = PILLAR / 'wazuh-ci.sls'
    target.write_text(json.dumps({'wazuh_memberships': {'agents': {name: policy}}}))
    sls = 'wazuh.memberships'
    high = call('state.show_sls', sls)
    assert 'wazuh-member-' + name in high
    before = memberships(api, identifier)
    assert apply(sls, dry=True)
    assert memberships(api, identifier) == before
    assert apply(sls)
    observed = memberships(api, identifier)
    assert set(wanted) <= observed
    if exact:
        assert observed - {'default'} == set(wanted)
    else:
        assert before - {'default'} <= observed
    apply(sls, repeat=True)


def exercise(api):
    path = PILLAR / 'wazuh-ci.sls'
    old = path.read_text()
    name = 'saltlab' + uuid4().hex[:12]
    first, second = name + 'a', name + 'b'
    before = snapshot('manager')
    created = []
    identifier = None
    try:
        for group in (first, second):
            assert named(groups(api), group) is None
            create_group(api, group)
            created.append(group)
        # Never log or persist the enrollment key returned by this endpoint.
        identifier = agent_id(api.request('POST', '/agents', body={'name': name, 'ip': 'any'})['id'])
        assert get_agent(api, identifier)['name'] == name
        reconcile(api, name, identifier, [first])
        reconcile(api, name, identifier, [second])
        reconcile(api, name, identifier, [second], exact=True)
        current = memberships(api, identifier)
        wrong = {'identifier': identifier, 'groups': [first], 'exact': True}
        path.write_text(json.dumps({'wazuh_memberships': {'agents': {name + 'other': wrong}}}))
        failure = call('state.apply', 'wazuh.memberships', fail=True)
        state, = failure.values()
        assert state['result'] is False and 'name' in state['comment'] and not state['changes']
        assert memberships(api, identifier) == current
        for bad in (dict(wrong, identifier=1), dict(wrong, identifier='000'),
                    dict(wrong, groups=[]), dict(wrong, groups=['all']),
                    dict(wrong, exact='true'), dict(wrong, verify_name=False)):
            path.write_text(json.dumps({'wazuh_memberships': {'agents': {name: bad}}}))
            call('state.show_sls', 'wazuh.memberships', fail=True)
        assert before == snapshot('manager')
        print('Membership, additive/exact, name mismatch and invalid input checks passed')
    finally:
        path.write_text(old)
        if identifier is not None:
            item = get_agent(api, identifier)
            if not item or item.get('name') != name or item.get('status') != 'never_connected':
                raise RuntimeError('Refusing to remove a changed lab agent')
            api.request('DELETE', '/agents', params={'agents_list': identifier, 'name': name,
                        'status': 'never_connected', 'older_than': '0s', 'purge': 'true'})
            assert not api.items('/agents', {'name': name}, id_key='id')
        for group in created:
            delete_group(api, group)
            assert named(groups(api), group) is None
        print('Temporary memberships, inventory entry and groups removed')


def main():
    if not __debug__:
        raise SystemExit('Assertions are required for the lab')
    if shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Only a private systemd-nspawn guest is supported')
    profile = load_profile(json.loads((CONF / 'minion').read_text())['wazuh'])
    if profile.url != 'https://localhost:55000' or profile.trust_env or profile.api_major != 4:
        raise SystemExit('Only the local Wazuh 4 lab API is supported')
    with ManagerClient(profile) as api:
        exercise(api)


if __name__ == '__main__':
    main()
