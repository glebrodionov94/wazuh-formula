"""Exercise guarded config transactions against isolated local files, never system services."""
import fcntl
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import render


class Compiler(unittest.TestCase):
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render

    def test_only_full_service(self):
        data = {'role': 'manager', 'version': '5.0.0-1', 'manager': {'node_name': 'mgr'},
                'rollback': {'enabled': True, 'retain': 3, 'health_timeout': 120}}
        cfg = {'wazuh_deploy': data}
        high = self.render('wazuh', cfg)
        state = high['wazuh-config']['wazuh_manager_config']
        self.assertIn('guarded', state)
        self.assertIn({'retain': 3}, state)
        self.assertIn('wazuh-credentials', str(state))
        self.assertNotIn('watch', str(high['wazuh-service']))
        self.assertIn('wazuh-config', str(high['wazuh-service']))
        self.render('wazuh.config', cfg, 'Guarded changes require')
        for invalid in ({'enabled': 'yes'}, {'enabled': True, 'retain': 0}, {'enabled': True, 'health_timeout': True}):
            self.render('wazuh', {'wazuh_deploy': dict(data, rollback=invalid)}, 'Invalid rollback')


class Transaction(unittest.TestCase):
    def setUp(self):
        src = Path(__file__).resolve().parents[1] / '_states/wazuh_manager_config.py'
        spec = importlib.util.spec_from_file_location('editor', src)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'config'
        self.path.write_bytes(b'old')
        self.path.chmod(0o640)
        self.store = Path(tmp.name) / 'snapshots'

    def apply(self, *, candidate=b'new', responses=(True,)):
        with patch.object(self.m, '_restart', side_effect=responses) as restart:
            ok, status = self.m._transaction(self.path, self.store, self.path.stat(), self.path.read_bytes(), candidate, 1, 120)
            self.calls = restart.call_count
            return ok, status

    def test_rollback(self):
        ok, status = self.apply(responses=(False, True))
        self.assertFalse(ok)
        self.assertEqual(status, 'restored')
        self.assertEqual(self.calls, 2)
        self.assertEqual(self.path.read_bytes(), b'old')
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.apply(responses=(False, False)), (False, 'recovery_failed'))

    def test_retention_and_permissions(self):
        self.assertEqual(self.apply(), (True, 'updated'))
        self.assertEqual(self.apply(candidate=b'newer'), (True, 'updated'))
        saved = list(self.store.glob('*.bak'))
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0].read_bytes(), b'new')
        self.assertEqual(saved[0].stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)

    def test_retention_on_failed_restarts(self):
        self.assertEqual(self.apply(), (True, 'updated'))
        foreign = self.store / 'manual.bak'
        foreign.write_bytes(b'keep')
        link = self.store / '1234567890123456789.bak'
        link.symlink_to(foreign)
        for recovered in (True, False):
            with self.subTest(recovered=recovered):
                self.assertFalse(self.apply(responses=(False, recovered))[0])
                self.assertEqual(foreign.read_bytes(), b'keep')
                self.assertTrue(link.is_symlink())
                self.assertEqual([p.read_bytes() for p in self.store.glob('[0-9]*.bak')
                                  if not p.is_symlink()], [b'new'])

    def test_conflict_before_snapshot(self):
        meta = self.path.stat()
        self.path.write_bytes(b'external')
        with patch.object(self.m, '_restart') as restart:
            outcome = self.m._transaction(self.path, self.store, meta, b'old', b'new', 1, 120)
            self.assertEqual(outcome, (False, 'conflict'))
            restart.assert_not_called()
        self.assertFalse(list(self.store.glob('*.bak')))

    def test_guarded_never_reads_tentative_config(self):
        name = str(self.path)
        self.m._PATHS[4] = name
        self.path.write_bytes(b'<ossec_config><cluster><node_name>mgr</node_name></cluster></ossec_config>')
        config = Mock(wraps=self.path)
        config.parent = self.path.parent
        config.lstat.return_value = Mock(st_mode=self.path.stat().st_mode, st_uid=0,
                                         st_nlink=1, st_size=self.path.stat().st_size)
        fd = os.open(self.path.parent, os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with patch.object(self.m, 'Path', return_value=config), patch.object(self.m, '_active', return_value='up'):
            for dry in (False, True):
                with self.subTest(dry=dry):
                    self.m.__opts__ = {'test': dry}
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    try:
                        result = self.m.guarded(name, 4, {'node_name': 'mgr'})
                        self.assertFalse(result['result'])
                        config.read_bytes.assert_not_called()
                    finally:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            self.assertTrue(self.m.guarded(name, 4, {'node_name': 'mgr'})['result'])
            self.assertIsNone(self.m.guarded(name, 4, {'node_name': 'other'})['result'])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_untrusted_backup_dir(self):
        self.store.symlink_to(self.path.parent)
        with self.assertRaises((ValueError, OSError)):
            self.apply()
        self.assertEqual(self.path.read_bytes(), b'old')

    def test_external_writer(self):
        self.assertEqual(self.apply(), (True, 'updated'))

        def changed(timeout):
            self.path.write_bytes(b'external')
            return False
        self.assertEqual(self.apply(responses=changed), (False, 'conflict'))
        self.assertEqual(self.path.read_bytes(), b'external')
        self.assertEqual([p.read_bytes() for p in self.store.glob('*.bak')], [b'new'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
