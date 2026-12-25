"""Render-only Salt integration tests; no API profile, service or apply."""
import getpass
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() == 0:
            raise RuntimeError('Run the render tests as an unprivileged user')
        work = tempfile.TemporaryDirectory(prefix='wazuh-render-')
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        pillar = cls.root / 'pillar'
        pillar.mkdir(mode=0o700)
        cls.fixture = pillar / 'node.sls'
        (pillar / 'top.sls').write_text('base:\n  wazuh-render:\n    - node\n')
        conf = {
            'id': 'wazuh-render', 'user': getpass.getuser(), 'minion_id_caching': False,
            'file_client': 'local', 'file_roots': {'base': [str(Path(__file__).resolve().parents[1])]},
            'pillar_roots': {'base': [str(pillar)]}, 'cachedir': str(cls.root / 'cache'),
            'pki_dir': str(cls.root / 'pki'), 'sock_dir': str(cls.root / 'sock'),
            'pidfile': str(cls.root / 'salt.pid'), 'log_file': str(cls.root / 'salt.log'),
            'grains_cache': False, 'enable_fqdns_grains': False, 'fileserver_backend': ['roots'],
        }
        (cls.root / 'minion').write_text(json.dumps(conf))

    def render(self, sls, data, error=None):
        self.fixture.write_text(json.dumps(data))
        proc = subprocess.run(['salt-call', '--local', '-c', str(self.root), '--retcode-passthrough',
                               '--out=json', '-l', 'error', 'state.show_sls', sls],
                              check=False, capture_output=True, text=True, timeout=60, cwd=self.root)
        result = json.loads(proc.stdout)['local']
        if error is not None:
            self.assertNotEqual(proc.returncode, 0, result)
            self.assertIn(error, str(result))
        else:
            self.assertEqual(proc.returncode, 0, result)
            self.assertIsInstance(result, dict)
        return result

    def members(self, agents, error=None):
        return self.render('wazuh.memberships', {'wazuh_memberships': {'agents': agents}}, error)

    def test_exact_and_additive_preserve_ids(self):
        agents = {'edge-01': {'identifier': '001', 'groups': ['web.1', 'linux_nodes']},
                  'edge-02': {'identifier': '010', 'groups': ['db-2'], 'exact': True}}
        result = self.members(agents)
        for name, cfg in agents.items():
            entries = result['wazuh-member-' + name]['wazuh_agent']
            self.assertIn('managed', entries)
            args = {k: v for entry in entries if isinstance(entry, dict) for k, v in entry.items()}
            self.assertEqual(args['name'], name)
            self.assertEqual(args['identifier'], cfg['identifier'])
            self.assertEqual(args['groups'], cfg['groups'])
            self.assertIs(args['verify_name'], True)
            self.assertIs(args['exact'], cfg.get('exact', False))

    def test_duplicate_id(self):
        for second in ['001', '0001']:
            with self.subTest(second=second):
                self.members({'edge-01': {'identifier': '001', 'groups': ['linux']},
                              'edge-02': {'identifier': second, 'groups': ['web']}},
                             'Provide unique nonzero agent IDs')

    def test_invalid_member_fields(self):
        self.members({'edge\n': {'identifier': '001', 'groups': ['linux']}}, 'Each registered agent name')
        self.members({'edge': {'identifier': '001\n', 'groups': ['linux']}}, 'Provide unique nonzero agent IDs')
        self.members({'edge': {'identifier': '001', 'groups': ['linux\n']}}, 'Invalid membership group')

    def test_group_name(self):
        self.assertIn('wazuh-group-web.1', self.render('wazuh.resources',
                      {'wazuh_resources': {'groups': {'web.1': {}}}}))
        self.render('wazuh.resources', {'wazuh_resources': {'groups': {'web.1\n': {}}}},
                    'Invalid Wazuh group name')

    def test_manager_config_source(self):
        data = {'role': 'manager', 'version': '4.14.12-1', 'config_source': 'salt://lab-manager.conf'}
        high = self.render('wazuh', {'wazuh_deploy': data})
        self.assertIn({'name': 'wazuh-manager'}, high['wazuh-package']['pkg'])
        self.assertIn({'source': data['config_source']}, high['wazuh-config']['file'])
        self.assertIn({'name': 'wazuh-manager'}, high['wazuh-service']['service'])

    def test_agent_parameters(self):
        base = {'role': 'agent', 'version': '4.14.12-1', 'manager_address': 'manager.example.org'}
        self.assertIn('wazuh-package', self.render('wazuh', {'wazuh_deploy': base}))
        for field, error in [('version', 'exact 4.x.y-n'), ('manager_address', 'Provide an agent manager_address')]:
            with self.subTest(field=field):
                bad = dict(base, **{field: base[field] + '\n'})
                self.render('wazuh', {'wazuh_deploy': bad}, error)


if __name__ == '__main__':
    unittest.main(verbosity=2)
