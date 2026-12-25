"""Exercise the local manager editor without invoking a service or accessing host files."""
import importlib.util
import unittest
from pathlib import Path

src = Path(__file__).resolve().parents[1] / '_states/wazuh_manager_config.py'
spec = importlib.util.spec_from_file_location('editor', src)
editor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(editor)


class ManagerXML(unittest.TestCase):
    def test_only_selected_fields_change(self):
        data = ('<wazuh_config><!--é--><cluster><node_name>first</node_name><key>local</key></cluster>'
                '<remote><https><port>1517</port></https><legacy><port>1514</port></legacy></remote>'
                '<indexer><hosts><host>https://localhost:9200</host></hosts></indexer></wazuh_config>').encode()
        settings = {'node_name': 'node05', 'remote_port': 2517, 'indexer_url': 'https://idx.example.org:9200'}
        updated, changed = editor._edit(data, 5, settings)
        self.assertEqual(set(changed), set(settings))
        self.assertEqual(updated, data.replace(b'first', b'node05').replace(b'1517', b'2517')
                         .replace(b'localhost', b'idx.example.org'))
        self.assertEqual(editor._edit(updated, 5, settings), (updated, []))

    def test_reject_ambiguous_or_missing(self):
        block = b'<ossec_config><remote><connection>secure</connection><port>1514</port></remote></ossec_config>'
        for raw in [block + block, b'<ossec_config/>', b'<!DOCTYPE test>' + block,
                    block.replace(b'1514', b'<other/>'), block.replace(b'ossec_config', b'wazuh_config')]:
            with self.assertRaises(ValueError):
                editor._edit(raw, 4, {'remote_port': 2514})

    def test_remote_port_requires_same_secure_listener(self):
        data = (b'<ossec_config><remote><port>1514</port>'
                b'<connection>secure</connection></remote></ossec_config>')
        target = {'remote_port': 2514}
        self.assertEqual(editor._edit(data, 4, target), (data.replace(b'1514', b'2514'), ['remote_port']))
        for raw in (data.replace(b'secure', b'syslog'), data.replace(b'<connection>secure</connection>', b''),
                    data.replace(b'<connection>', b'</remote><remote><connection>'),
                    data.replace(b'<connection>', b'<connection>syslog</connection><connection>')):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                editor._edit(raw, 4, target)

    def test_selective_sections(self):
        raw = (b'<ossec_config><global><alerts_log>no</alerts_log><jsonout_output>yes</jsonout_output></global>'
               b'<sca><enabled>yes</enabled><interval>12h</interval></sca><syscheck><frequency>43200</frequency>'
               b'<directories>/etc</directories></syscheck><rootcheck><frequency>43200</frequency></rootcheck>'
               b'<alerts><email_alert_level>12</email_alert_level></alerts>'
               b'<auth><use_password>yes</use_password></auth><vulnerability-detection><feed-update-interval>60m</feed-update-interval>'
               b'</vulnerability-detection></ossec_config>')
        options = {'alerts_log': True, 'jsonout_output': True, 'sca_interval': '24h',
                   'syscheck_frequency': 54000, 'rootcheck_frequency': 86400,
                   'email_alert_level': 10, 'auth_use_password': True, 'feed_update_interval': '120m'}
        changed, keys = editor._edit(raw, 4, options)
        self.assertEqual(set(keys), options.keys() - {'jsonout_output', 'auth_use_password'})
        self.assertIn(b'<frequency>54000</frequency><directories>/etc</directories>', changed)
        self.assertIn(b'<rootcheck><frequency>86400</frequency>', changed)
        self.assertEqual(editor._edit(changed, 4, options), (changed, []))
        for k, bad in [('sca_interval', '2h;'), ('syscheck_frequency', True), ('rootcheck_frequency', 0),
                       ('alerts_log', 1), ('feed_update_interval', '5m'), ('email_alert_level', 17)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                editor._edit(raw, 4, {k: bad})

    def test_five_only(self):
        raw = b'<wazuh_config><remote><legacy><queue_size>123</queue_size></legacy></remote></wazuh_config>'
        self.assertEqual(editor._edit(raw, 5, {'legacy_queue_size': 4096}), (raw.replace(b'123', b'4096'), ['legacy_queue_size']))

    def test_reject_bad_ports(self):
        data = b'<ossec_config><remote><connection>secure</connection><port>1514</port></remote><auth><port>1515</port></auth></ossec_config>'
        for port in (1515, 0, 65536, True, '1514'):
            with self.assertRaises(ValueError):
                editor._edit(data, 4, {'remote_port': port})


if __name__ == '__main__':
    unittest.main(verbosity=2)
