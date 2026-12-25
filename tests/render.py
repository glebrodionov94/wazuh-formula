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

    def test_external_enrollment(self):
        data = {'role': 'agent', 'version': '5.0.0-1', 'preserve_agent_config': True}
        high = self.render('wazuh', {'wazuh_deploy': data})
        self.assertNotIn('wazuh-config', high)
        self.assertNotIn('wazuh-validator', high)
        self.assertIn('wazuh-service', high)
        self.assertIn('wazuh-enrollment', high)
        self.render('wazuh', {'wazuh_deploy': dict(data, manager_address='example.org')},
                    'preserve_agent_config cannot replace')

    def test_linux_five(self):
        data = {'role': 'manager', 'version': '5.0.0-1', 'manager': {'remote_port': 1517}}
        high = self.render('wazuh', {'wazuh_deploy': data})
        self.assertIn({'name': '/etc/wazuh-manager/wazuh-manager.conf'},
                      high['wazuh-config']['wazuh_manager_config'])
        self.assertIn({'major': 5}, high['wazuh-config']['wazuh_manager_config'])
        self.assertIn('wazuh-credentials', high)
        agent = {'role': 'agent', 'version': '5.0.0-1', 'manager_address': 'manager.example.org'}
        agent['manager_port'] = 2517
        cfg = self.render('wazuh', {'wazuh_deploy': agent})['wazuh-config']['file']
        self.assertIn({'source': 'salt://wazuh/files/agent5.conf.jinja'}, cfg)
        self.assertIn({'context': {'address': 'manager.example.org', 'port': 2517}}, cfg)
        self.render('wazuh', {'wazuh_deploy': dict(agent, manager_port=False)}, 'Invalid agent manager_port')
        self.render('wazuh', {'wazuh_deploy': dict(data, manager={'log_alert_level': 4})},
                    'Unsupported manager setting')
        self.render('wazuh', {'wazuh_deploy': dict(data, manager={'remote_port': 70000})},
                    'Invalid manager port')

    def test_windows_grains(self):
        # Exercise the actual SLS on a Linux test machine, not Windows runtime providers.
        conf = self.root / 'minion'
        original = conf.read_text()
        settings = json.loads(original)
        settings['grains'] = {'os': 'Windows', 'os_family': 'Windows', 'osarch': 'AMD64'}
        # Windows grains disable the Linux package provider. Supply only a read-only
        # empty inventory in this isolated renderer; never install a mock provider.
        modules = self.root / 'fixtures/modules'
        modules.mkdir(parents=True)
        (modules / 'win_inventory.py').write_text(
            "__virtualname__ = 'pkg'\ndef __virtual__(): return 'pkg'\n"
            "def version(name): return ''\n")
        settings['extension_modules'] = str(modules.parent)
        conf.write_text(json.dumps(settings))
        try:
            self.render('wazuh', {'wazuh_deploy': {'role': 'manager', 'version': '5.0.0'}},
                        'Manager is Linux-only')
            for version in ('4.14.12', '5.0.0'):
                with self.subTest(version=version):
                    data = {'role': 'agent', 'version': version, 'manager_address': 'manager.example.org'}
                    high = self.render('wazuh', {'wazuh_deploy': data})
                    self.assertIn({'version': version}, high['wazuh-package']['pkg'])
                    self.assertIn({'name': 'wazuh-agent'}, high['wazuh-package']['pkg'])
                    self.assertIn({'name': 'WazuhSvc'}, high['wazuh-service']['service'])
                    self.assertIn({'name': r'C:\Program Files (x86)\ossec-agent\ossec.conf'},
                                  high['wazuh-config']['file'])
                    self.assertNotIn('/var/ossec', str(high))
                    self.assertNotIn('wazuh-repository', high)
                    self.assertNotIn('wazuh-validator', high)
            self.render('wazuh', {'wazuh_deploy': data, 'wazuh_repository': {}}, 'APT is Linux-only')
            self.render('wazuh', {'wazuh_deploy': dict(data, version='5.0.0-1')}, 'MSI version')
            # Native Salt 3008.6 on Server 2022 omits osarch, but reports AMD64.
            for osarch, cpuarch in [('x86', 'AMD64'), ('', 'ARM64'), ('', '')]:
                settings['grains'].update(osarch=osarch, cpuarch=cpuarch)
                conf.write_text(json.dumps(settings))
                self.render('wazuh', {'wazuh_deploy': data}, 'Windows requires an x64 OS')
            settings['grains'].update(osarch='', cpuarch='AMD64')
            conf.write_text(json.dumps(settings))
            high = self.render('wazuh', {'wazuh_deploy': data})
            self.assertIn({'name': 'WazuhSvc'}, high['wazuh-service']['service'])
            # win_file.stats raises instead of returning an empty dict for missing keys.
            self.assertIn('test', high['wazuh-enrollment'])
            self.assertNotIn('file.stats', str(high['wazuh-enrollment']))
            self.assertIn('wazuh-enrollment', str(high['wazuh-service']))
        finally:
            conf.write_text(original)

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
