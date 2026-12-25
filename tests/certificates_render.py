"""Unprivileged isolated high data only; no certificates, API or apply."""
import json
import unittest

import render


class Certificates(unittest.TestCase):
    render = render.Render.render

    @classmethod
    def setUpClass(cls):
        render.Render.setUpClass.__func__(cls)
        config = cls.root / 'minion'
        opts = json.loads(config.read_text())
        opts['extension_modules'] = str(cls.root / 'extmods')
        config.write_text(json.dumps(opts))

    def test_checks(self):
        data = {
            '007': {'cert_path': '/fixtures/leaf.pem'},
            'node-1': {'cert_path': '/fixtures/node.pem', 'key_path': '/fixtures/node.key',
                       'ca_path': '/fixtures/ca.pem', 'hostname': 'node.example', 'min_days': 30},
        }
        high = self.render('wazuh.certificates', {'wazuh_certificates': data})
        self.assertEqual(len(high), len(data))
        for name, cert in data.items():
            entries = high['wazuh-certificate-' + name]['wazuh_certificate']
            self.assertIn('valid', entries)
            args = {k: v for entry in entries if isinstance(entry, dict)
                    for k, v in entry.items() if k != 'order'}
            self.assertEqual(args, {'name': name, 'certificate': cert})

    def test_bad_checks(self):
        leaf = {'cert_path': '/fixtures/secret.pem'}
        for data, error in [
            ({}, 'Expected wazuh_certificates'),
            ({'bad' + chr(10): leaf}, 'Invalid certificate label'),
            ({'one': {}}, 'Expected certificate settings'),
            ({'one': {**leaf, 'password': 'secret'}}, 'Unknown certificate setting'),
            ({'one': {**leaf, 'ca_path': '/fixtures/../secret'}}, 'Invalid local path'),
            ({'one': {**leaf, 'key_path': 'salt://secret'}}, 'Invalid local path'),
            ({'one': {**leaf, 'hostname': 'secret:443'}}, 'Invalid hostname'),
            ({'one': {**leaf, 'min_days': True}}, 'Invalid min_days'),
            ({'one': {**leaf, 'min_days': 36501}}, 'Invalid min_days'),
        ]:
            with self.subTest(data=data):
                result = self.render('wazuh.certificates', {'wazuh_certificates': data}, error)
                self.assertNotIn('secret', str(result))


if __name__ == '__main__':
    unittest.main(verbosity=2)
