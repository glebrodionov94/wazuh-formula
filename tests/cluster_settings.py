"""The Manager cluster editor must not leak keys or activate a partial topology."""
import hashlib
import unittest
from unittest.mock import Mock, patch

import render
from manager_xml import editor

S = {'cluster_name': 'soc', 'node_name': 'soc-02', 'cluster_role': 'worker',
     'cluster_port': 1516, 'cluster_bind': '192.0.2.12', 'cluster_master': '192.0.2.11',
     'cluster_key_ref': 'vault/wazuh/cluster:key'}
FOUR = dict(S, cluster_enabled=True)
RAW = (b'<ossec_config><!--outside--><cluster><name>old</name><node_name>m1</node_name>'
       b'<node_type>master</node_type><key></key><port>1516</port><bind_addr>0.0.0.0</bind_addr>'
       b'<nodes><node>old</node></nodes><disabled>yes</disabled></cluster></ossec_config>')
FIVE = RAW.replace(b'ossec_config', b'wazuh_config').replace(b'<disabled>yes</disabled>', b'')


class Cluster(unittest.TestCase):
    def setUp(self):
        self.key = 'ac' * 16
        self.sdb = Mock(return_value=self.key)
        context = patch.object(editor, '__salt__', {'sdb.get': self.sdb}, create=True)
        context.start()
        self.addCleanup(context.stop)

    def test_worker(self):
        updated, changed = editor._edit(RAW, 4, FOUR)
        self.assertIn(b'<node_type>worker</node_type>', updated)
        self.assertIn(b'<node>192.0.2.11</node>', updated)
        self.assertIn(b'<disabled>no</disabled>', updated)
        self.assertIn(b'<!--outside-->', updated)
        self.assertIn(self.key.encode(), updated)
        self.assertNotIn(self.key, str(changed))
        self.sdb.assert_called_once_with('sdb://vault/wazuh/cluster:key')
        self.assertEqual(editor._edit(updated, 4, FOUR), (updated, []))

    def test_key_rotation_requires_current_digest(self):
        old = b'12' * 16
        raw = FIVE.replace(b'<key>', b'<key>' + old)
        for config in (S, dict(S, cluster_previous_sha256='0' * 64)):
            with self.assertRaises(ValueError):
                editor._edit(raw, 5, config)
        config = dict(S, cluster_previous_sha256=hashlib.sha256(old).hexdigest())
        updated, _ = editor._edit(raw, 5, config)
        self.assertNotIn(old, updated)
        self.assertIn(self.key.encode(), updated)
        self.assertEqual(editor._edit(updated, 5, config), (updated, []))

    def test_refuse(self):
        for opts in (S, dict(FOUR, cluster_role='master'), dict(FOUR, cluster_master='0.0.0.0'),
                     dict(FOUR, cluster_key_ref='../unsafe'), dict(FOUR, cluster_enabled=1),
                     dict(FOUR, cluster_role='wrong'), dict(FOUR, cluster_bind='192.0.2.11')):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                editor._edit(RAW, 4, opts)
        self.sdb.assert_not_called()
        for bad in (RAW + RAW, RAW.replace(b'<nodes>', b'</cluster><cluster><nodes>'),
                    RAW.replace(b'<node>', b'<node>more</node><node>')):
            with self.assertRaises(ValueError):
                editor._edit(bad, 4, FOUR)
        self.sdb.side_effect = RuntimeError(self.key)
        with self.assertRaises(ValueError) as err:
            editor._edit(RAW, 4, FOUR)
        self.assertNotIn(self.key, str(err.exception))

    def test_require_guarded(self):
        self.assertFalse(editor.managed(editor._PATHS[4], 4, FOUR)['result'])
        self.sdb.assert_not_called()


class Compiler(unittest.TestCase):
    setUpClass = classmethod(render.Render.setUpClass.__func__)
    render = render.Render.render

    def test_render(self):
        for version, settings in [('4.14.12-1', FOUR), ('5.0.0-1', S)]:
            base = {'role': 'manager', 'version': version, 'manager': settings, 'rollback': {'enabled': True}}
            data = self.render('wazuh', {'wazuh_deploy': base})
            self.assertIn({'settings': settings}, data['wazuh-config']['wazuh_manager_config'])
            self.render('wazuh', {'wazuh_deploy': dict(base, rollback=None)}, 'Cluster settings')
            self.render('wazuh', {'wazuh_deploy': dict(base, manager={'cluster_role': 'master'})}, 'Cluster settings')
            self.render('wazuh', {'wazuh_deploy': dict(base, manager=dict(settings, cluster_key_ref='plaintext'))}, 'Cluster settings')


if __name__ == '__main__':
    unittest.main(verbosity=2)
