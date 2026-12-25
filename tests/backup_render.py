"""Real Salt, private roots, render only. No service checks or state application."""
import json
import unittest

import render


class Backup(unittest.TestCase):
    render = render.Render.render

    @classmethod
    def setUpClass(cls):
        render.Render.setUpClass.__func__(cls)
        config = cls.root / 'minion'
        opts = json.loads(config.read_text())
        opts['extension_modules'] = str(cls.root / 'extmods')
        config.write_text(json.dumps(opts))

    def test_create(self):
        high = self.render('wazuh.backup', {'wazuh_backup': {'action': 'create', 'major': 4, 'name': '007'}})
        self.assertEqual(list(high), ['wazuh-manager-backup'])
        entries = high['wazuh-manager-backup']['wazuh_backup']
        self.assertIn('snapshot', entries)
        self.assertIn({'name': '007'}, entries)
        self.assertIn({'major': 4}, entries)


    def test_restore(self):
        data = {'major': 5, 'action': 'restore', 'name': 'before', 'confirm_restore': True,
                'expected_current_sha256': '0' * 64, 'expected_backup_sha256': 'a' * 64}
        high = self.render('wazuh.backup', {'wazuh_backup': data})
        self.assertEqual(list(high), ['wazuh-manager-backup'])
        entries = high['wazuh-manager-backup']['wazuh_backup']
        self.assertIn('restored', entries)
        args = {k: v for entry in entries if isinstance(entry, dict) for k, v in entry.items() if k != 'order'}
        self.assertEqual(args, {k: v for k, v in data.items() if k != 'action'})
        self.assertIs(args['confirm_restore'], True)

    def test_reject(self):
        data = {'major': 4, 'name': 'ok', 'action': 'create'}
        restore = dict(data, action='restore', confirm_restore=True, expected_current_sha256='0' * 64,
                       expected_backup_sha256='a' * 64)
        for invalid, error in [
            ({}, 'Expected wazuh_backup action'),
            (dict(data, major='4'), 'Expected Manager major'),
            (dict(data, name='../bad'), 'Invalid snapshot name'),
            (dict(data, name='end\n'), 'Invalid snapshot name'),
            (dict(data, path='private-value'), 'Unknown wazuh_backup'),
            (dict(data, confirm_restore=True), 'Unknown wazuh_backup'),
            (dict(data, action='restore'), 'confirm_restore'),
            (dict(restore, confirm_restore=1), 'confirm_restore'),
            (dict(restore, expected_current_sha256=None), 'Expected SHA-256'),
            (dict(restore, expected_backup_sha256='a' * 64 + '\n'), 'Expected SHA-256'),
        ]:
            with self.subTest(invalid=invalid):
                result = self.render('wazuh.backup', {'wazuh_backup': invalid}, error)
                self.assertNotIn('private-value', str(result))


if __name__ == '__main__':
    unittest.main(verbosity=2)
