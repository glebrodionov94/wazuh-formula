"""Registration tests never invoke agent-auth or a real secret provider."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import render


class Compiler(unittest.TestCase):
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render

    def test_requirements(self):
        data = {'role': 'agent', 'version': '5.0.0-1', 'preserve_agent_config': True,
                'enrollment': {'enabled': True, 'agent_name': 'edge', 'token_ref': 'sdb://private/token'}}
        high = self.render('wazuh', {'wazuh_deploy': data})
        self.assertIn('wazuh_registration', high['wazuh-enrollment'])
        self.assertIn('wazuh-enrollment', str(high['wazuh-service']))
        for opt in ({'force': True}, {'token_ref': 'literal'}, {'password_ref': 'sdb://x/y'}, {'timeout': True}):
            bad = dict(data, enrollment=dict(data['enrollment'], **opt))
            self.render('wazuh', {'wazuh_deploy': bad}, 'Invalid enrollment')


class Registration(unittest.TestCase):
    def setUp(self):
        src = Path(__file__).resolve().parents[1] / '_states/wazuh_registration.py'
        spec = importlib.util.spec_from_file_location('reg', src)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.auth = self.path / 'auth'
        self.auth.touch()
        self.key = self.path / 'client.keys'
        self.key.touch()
        self.m._paths = lambda major: (self.auth, self.key)
        self.m.__opts__ = {'test': False}
        self.resolve = Mock(return_value='sensitive-value')
        self.m.__salt__ = {'sdb.get': self.resolve, 'service.status': lambda name: False}
        self.opts = {'token_ref': 'sdb://private/key'}

    def test_dry(self):
        self.m.__opts__['test'] = True
        self.assertIsNone(self.m.registered('edge', 5, **self.opts)['result'])
        self.resolve.assert_not_called()

    def test_register_once(self):
        def native(args, **kw):
            self.assertNotIn('sensitive-value', str(args))
            self.assertEqual(kw['input'].strip(), b'sensitive-value')
            self.key.write_text('001 edge any ' + 'a' * 64)
        with patch.object(self.m.subprocess, 'run', side_effect=native) as proc:
            first = self.m.registered('edge', 5, **self.opts)
            self.assertTrue(first['result'])
            self.assertNotIn('sensitive-value', str(first))
            self.assertNotIn('a' * 64, str(first))
            self.assertEqual(self.m.registered('edge', 5, **self.opts)['changes'], {})
            self.assertFalse(self.m.registered('different', 5, **self.opts)['result'])
            self.assertEqual(proc.call_count, 1)
            self.resolve.assert_called_once()

    def test_ambiguous_never_replay(self):
        with patch.object(self.m.subprocess, 'run', side_effect=OSError('sensitive-value')) as proc:
            for _ in range(2):
                result = self.m.registered('edge', 5, **self.opts)
                self.assertFalse(result['result'])
                self.assertNotIn('sensitive-value', str(result))
            self.assertEqual(proc.call_count, 1)

    def test_legacy_password(self):
        pwd = self.path / 'authd.pass'

        def native(args, **kw):
            self.assertIn('-v', args)
            self.assertNotIn('sensitive-value', str(args))
            self.assertEqual(pwd.read_text().strip(), 'sensitive-value')
            self.assertEqual(pwd.stat().st_mode & 0o777, 0o600)
            self.key.write_text('002 edge any ' + 'b' * 64)
        with patch.object(self.m.subprocess, 'run', side_effect=native):
            result = self.legacy()
            self.assertTrue(result['result'])
            self.assertFalse(pwd.exists())

    def legacy(self):
        ca = self.path / 'ca.pem'
        ca.touch()
        return self.m.registered('edge', 4, manager='manager.example.org', ca_path=str(ca),
                                 password_ref='sdb://private/password')

    def test_existing_password_rejected_before_sdb(self):
        pwd = self.path / 'authd.pass'
        pwd.write_text('existing')
        with patch.object(self.m.subprocess, 'run') as proc:
            self.assertFalse(self.legacy()['result'])
            proc.assert_not_called()
        self.assertEqual(pwd.read_text(), 'existing')
        self.resolve.assert_not_called()
        self.assertFalse((self.path / '.salt-enrollment-pending').exists())

    def test_password_appears_during_resolution(self):
        pwd = self.path / 'authd.pass'

        def resolve(ref):
            pwd.write_text('external')
            return 'sensitive-value'

        self.resolve.side_effect = resolve
        with patch.object(self.m.subprocess, 'run') as proc:
            self.assertFalse(self.legacy()['result'])
            proc.assert_not_called()
        self.assertEqual(pwd.read_text(), 'external')
        self.assertFalse((self.path / '.salt-enrollment-pending').exists())

    def test_marker_close_error_before_dispatch(self):
        close = self.m.os.close

        def fail_close(fd):
            close(fd)
            raise OSError('close failed')

        with patch.object(self.m.os, 'close', side_effect=fail_close), patch.object(self.m.subprocess, 'run') as proc:
            self.assertFalse(self.m.registered('edge', 5, **self.opts)['result'])
            proc.assert_not_called()
        self.assertFalse((self.path / '.salt-enrollment-pending').exists())

    def test_key_recheck_failure_clears_marker(self):
        with patch.object(self.m, '_identity', side_effect=[None, ValueError]), \
                patch.object(self.m.subprocess, 'run') as proc:
            self.assertFalse(self.m.registered('edge', 5, **self.opts)['result'])
            proc.assert_not_called()
        self.assertFalse((self.path / '.salt-enrollment-pending').exists())

    def test_damaged_key(self):
        self.key.write_text('corrupt')
        self.assertFalse(self.m.registered('edge', 5, **self.opts)['result'])
        self.resolve.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
