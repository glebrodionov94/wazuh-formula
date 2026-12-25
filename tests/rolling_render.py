"""Unprivileged isolated high data only; never apply or contact a manager."""
import json
import unittest

import render


class Rolling(unittest.TestCase):
    render = render.Render.render

    @classmethod
    def setUpClass(cls):
        render.Render.setUpClass.__func__(cls)
        path = cls.root / 'minion'
        conf = json.loads(path.read_text())
        conf['extension_modules'] = str(cls.root / 'extmods')
        path.write_text(json.dumps(conf))

    def setUp(self):
        self.plan = {
            'operation_id': '0001', 'controller_id': 'wazuh-render', 'cluster': 'soc',
            'profile': 'lab', 'confirm_restart': True,
            'nodes': [{'name': name, 'role': role, 'version': '4.14.12'} for name, role in
                      [('002', 'worker'), ('001', 'worker'), ('m', 'master')]],
        }

    def test_exact_plan(self):
        high = self.render('wazuh.rolling', {'wazuh_rolling': self.plan})
        self.assertEqual(list(high), ['wazuh-rolling-restart'])
        entries = high['wazuh-rolling-restart']['wazuh_rolling']
        self.assertIn('restarted', entries)
        args = {k: v for entry in entries if isinstance(entry, dict)
                for k, v in entry.items() if k != 'order'}
        self.plan['name'] = self.plan.pop('operation_id')
        self.assertEqual(args, self.plan)
        self.assertIs(args['confirm_restart'], True)

    def test_refuse_unsafe_plan(self):
        nodes = self.plan['nodes']
        for change in [{'controller_id': 'other'}, {'confirm_restart': 1}, {'url': 'https://x'},
                       {'operation_id': 'bad\n'}, {'nodes': nodes[1:]}, {'nodes': nodes[::-1]},
                       {'nodes': [nodes[0], *nodes[0:1], nodes[-1]]},
                       {'nodes': [{**nodes[0], 'version': '4.14.11'}, *nodes[1:]]},
                       {'nodes': [{**nodes[0], 'name': 'all'}, *nodes[1:]]}]:
            with self.subTest(change=change):
                self.render('wazuh.rolling', {'wazuh_rolling': {**self.plan, **change}},
                            'Invalid rolling')
        self.render('wazuh.rolling', {}, 'Invalid rolling')


if __name__ == '__main__':
    unittest.main(verbosity=2)
