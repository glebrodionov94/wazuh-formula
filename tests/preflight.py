"""Local-only probes and isolated Salt high-data contracts."""
import importlib.util
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

import render


class Compiler(unittest.TestCase):
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render
    def test_preflight_chain(self):
        data = {'role': 'manager', 'version': '4.14.12-1', 'accept_package_config': True,
                'preflight': {'enabled': True, 'min_memory_mb': 512}}
        high = self.render('wazuh', {'wazuh_deploy': data})
        self.assertIn('wazuh-preflight', high)
        self.assertIn({'require': [{'wazuh_preflight': 'wazuh-preflight'}]}, high['wazuh-package']['pkg'])
        self.assertEqual(list(self.render('wazuh.preflight', {'wazuh_deploy': data})), ['wazuh-preflight'])
        for bad in ({'enabled': 'false'}, {'min_memory_mb': True}, {'min_free_disk_gb': -1},
                    {'enabled': False, 'min_memory_mb': 10}, {'ignored': True}, {'check_ports': 'no'}):
            self.render('wazuh', {'wazuh_deploy': dict(data, preflight=bad)}, 'Invalid preflight')


class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        src = Path(__file__).resolve().parents[1] / '_states/wazuh_preflight.py'
        spec = importlib.util.spec_from_file_location('probe', src)
        cls.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.p)

    def probe(self, **kw):
        self.p.__opts__ = {'test': True}
        ret = self.p.checked('manager', **kw)
        self.assertEqual(ret['changes'], {})
        return ret['result']

    def test_limits(self):
        self.assertTrue(self.probe(min_memory_mb=1))
        self.assertFalse(self.probe(min_memory_mb=999999999))
        self.assertFalse(self.probe(min_free_disk_gb=999999999))
        self.assertFalse(self.probe(min_memory_mb=True))
        self.assertFalse(self.probe(certificates=['/absent/wazuh.crt']))
        with patch.object(self.p, '_memory', return_value=512):
            self.assertTrue(self.probe(min_memory_mb=512))
            self.assertFalse(self.probe(min_memory_mb=513))

    def test_ports(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            sock.listen()
            port = sock.getsockname()[1]
            self.assertFalse(self.probe(ports=[port]))
            self.assertFalse(self.probe(ports=[True]))
        self.assertTrue(self.probe(ports=[port]))


if __name__ == '__main__':
    unittest.main(verbosity=2)
