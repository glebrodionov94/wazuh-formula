"""Render packages on approved candidate platforms, never install them."""
import json
import unittest

import render


class Platform(unittest.TestCase):
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render

    def test_matrix(self):
        cfg = self.root / 'minion'
        settings = json.loads(cfg.read_text())
        modules = self.root / 'fixtures/modules'
        modules.mkdir(parents=True)
        (modules / 'inventory.py').write_text(
            "__virtualname__ = 'pkg'\ndef __virtual__(): return 'pkg'\ndef version(name): return ''\n")
        settings['extension_modules'] = str(modules.parent)
        for osname, release, arch in [('Debian', '13', 'amd64'), ('Ubuntu', '22.04', 'amd64'),
                                      ('Ubuntu', '24.04', 'amd64'), ('Rocky', '9', 'x86_64'), ('AlmaLinux', '9', 'x86_64')]:
            with self.subTest(os=osname, version=release):
                settings['grains'] = {'os': osname, 'osarch': arch, 'osrelease': release,
                                      'osmajorrelease': int(release.split('.')[0]),
                                      'os_family': 'Debian' if arch == 'amd64' else 'RedHat'}
                cfg.write_text(json.dumps(settings))
                deploy = {'role': 'agent', 'version': '5.0.0-1', 'preserve_agent_config': True}
                self.render('wazuh', {'wazuh_deploy': deploy}, 'platform_preview')
                deploy['platform_preview'] = True
                high = self.render('wazuh', {'wazuh_deploy': deploy})
                self.assertIn({'name': 'wazuh-agent'}, high['wazuh-package']['pkg'])
                self.assertNotIn('wazuh-repository', high)
                manager = {'role': 'manager', 'version': '5.0.0-1', 'accept_package_config': True, 'platform_preview': True}
                allowed = osname == 'Ubuntu' and release == '24.04'
                self.render('wazuh', {'wazuh_deploy': manager}, None if allowed else 'Unsupported Manager')


if __name__ == '__main__':
    unittest.main(verbosity=2)
