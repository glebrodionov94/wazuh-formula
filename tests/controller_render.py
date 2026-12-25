"""Controller high data only: real Salt, private roots, no API or apply."""
import unittest

import render


class Controller(unittest.TestCase):
    # Share the isolated renderer, not its unrelated deployment tests.
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render

    def args(self, high, state_id, module, function):
        entries = high[state_id][module]
        self.assertIn(function, entries)
        return {k: v for entry in entries if isinstance(entry, dict) for k, v in entry.items() if k != 'order'}

    def test_files(self):
        data = {
            'rules': {'site.xml': {'source': 'salt://soc/rules.xml'}},
            'decoders': {'site.xml': {'source': 'salt://soc/dec.xml', 'allow_update': True}},
        }
        high = self.render('wazuh.ruleset', {'wazuh_ruleset': data})
        self.assertEqual(len(high), 2)
        for kind, files in data.items():
            args = self.args(high, 'wazuh-' + kind + '-site.xml', 'wazuh_ruleset', 'file_present')
            self.assertEqual(args, {
                'name': 'site.xml', 'kind': kind, 'source': files['site.xml']['source'],
                'saltenv': 'base', 'profile': 'default', 'allow_update': kind == 'decoders',
            })
            self.assertIs(args['allow_update'], kind == 'decoders')

    def test_bad_files(self):
        src = 'salt://soc/file.xml'
        for data, error in [
            ({}, 'Expected wazuh_ruleset'),
            ({'rules': []}, 'Expected a mapping'),
            ({'rules': {'../evil.xml': {'source': src}}}, 'Invalid XML filename'),
            ({'rules': {'a.xml': {'source': 'salt://../evil.xml'}}}, 'Invalid salt://'),
            ({'decoders': {'a.xml': {'source': 'https://x/a.xml'}}}, 'Invalid salt://'),
            ({'rules': {'a.xml': {'source': src, 'allow_update': 1}}}, 'allow_update must'),
            ({'rules': {'a.xml': {'source': src, 'absent': True}}}, 'Unknown file'),
            ({'rules': {'a.xml': {'source': src}}, 'profile': 'x\n'}, 'Invalid profile'),
        ]:
            with self.subTest(data=data):
                self.render('wazuh.ruleset', {'wazuh_ruleset': data}, error)

    def test_rbac(self):
        policy = {'actions': ['agent:read'], 'resources': ['agent:id:001'], 'effect': 'allow'}
        data = {
            'profile': 'soc',
            'roles': {'reader': {}},
            'policies': {'limited': policy, 'other': {**policy, 'effect': 'deny', 'allow_update': True}},
            'users': {'007': {'password_ref': 'sdb://secrets/soc/initial'}},
            'role_policies': {'reader': ['limited', 'external']},
            'user_roles': {'007': ['reader']},
        }
        high = self.render('wazuh.rbac', {'wazuh_rbac': data})
        self.assertEqual(len(high), 6)

        def check(state, function, name, **kwargs):
            args = self.args(high, 'wazuh-rbac-' + state, 'wazuh_rbac', function)
            self.assertEqual(args, {'name': name, 'profile': 'soc', **kwargs})
            for key, value in kwargs.items():
                if isinstance(value, bool):
                    self.assertIs(args[key], value)

        check('role-reader', 'role_present', 'reader')
        check('policy-limited', 'policy_present', 'limited', policy=policy, allow_update=False)
        check('policy-other', 'policy_present', 'other', policy={**policy, 'effect': 'deny'}, allow_update=True)
        check('user-007', 'user_present', '007', password_ref='sdb://secrets/soc/initial')
        check('bind-role-reader', 'role_policies', 'reader', policies=['limited', 'external'],
              exact=False, confirm_removal=False, require=[{'wazuh_rbac': 'wazuh-rbac-role-reader'},
                                                          {'wazuh_rbac': 'wazuh-rbac-policy-limited'}])
        check('bind-user-007', 'user_roles', '007', roles=['reader'], exact=False, confirm_removal=False,
              require=[{'wazuh_rbac': 'wazuh-rbac-user-007'}, {'wazuh_rbac': 'wazuh-rbac-role-reader'},
                       {'wazuh_rbac': 'wazuh-rbac-bind-role-reader'}])

    def test_external_binding(self):
        high = self.render('wazuh.rbac', {'wazuh_rbac': {'user_roles': {'alice': ['viewer']}}})
        args = self.args(high, 'wazuh-rbac-bind-user-alice', 'wazuh_rbac', 'user_roles')
        self.assertNotIn('require', args)
        self.assertEqual(args['profile'], 'default')
        self.assertIs(args['exact'], False)

    def test_bad_rbac(self):
        policy = {'actions': ['agent:read'], 'resources': ['agent:id:001'], 'effect': 'allow'}
        for data, error in [
            (None, 'Expected wazuh_rbac'),
            ({'profile': 'default'}, 'Expected wazuh_rbac'),
            ({'roles': ['viewer']}, 'Expected a mapping'),
            ({'roles': {'viewer': {'absent': True}}}, 'Role settings'),
            ({'roles': {'reader\n': {}}}, 'Invalid RBAC name'),
            ({'user_roles': {'alice': [7]}}, 'Invalid RBAC name'),
            ({'users': {'test': {'password': 'not-a-secret'}}}, 'Only password_ref'),
            ({'users': {'test': {'password_ref': 'not-a-secret'}}}, 'Invalid sdb://'),
            ({'users': {'test': {'password_ref': 'sdb://vault/../key'}}}, 'Invalid sdb://'),
            ({'policies': {'p': {**policy, 'actions': 'read'}}}, 'Expected a non-empty list'),
            ({'policies': {'p': {**policy, 'resources': [False]}}}, 'Invalid policy entry'),
            ({'policies': {'p': {**policy, 'effect': 'ALLOW'}}}, 'Invalid policy effect'),
            ({'policies': {'p': {**policy, 'allow_update': 'false'}}}, 'allow_update must'),
            ({'policies': {'p': {**policy, 'exact': True}}}, 'Unknown policy'),
            ({'role_policies': {'reader': []}}, 'Expected a non-empty list'),
            ({'user_roles': {'alice': ['reader', 'reader']}}, 'Duplicate entry'),
            ({'user_roles': {'alice': {'roles': ['reader'], 'exact': True}}}, 'Expected a non-empty list'),
            ({'user_roles': {'alice': ['admin\n']}}, 'Invalid RBAC name'),
            ({'roles': {'reader': {}}, 'confirm_removal': True}, 'Unknown wazuh_rbac'),
        ]:
            with self.subTest(data=data):
                result = self.render('wazuh.rbac', {'wazuh_rbac': data}, error)
                self.assertNotIn('not-a-secret', str(result))


if __name__ == '__main__':
    unittest.main(verbosity=2)
