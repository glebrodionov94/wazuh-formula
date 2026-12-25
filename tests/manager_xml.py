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

    def test_reject_bad_ports(self):
        data = b'<ossec_config><remote><connection>secure</connection><port>1514</port></remote><auth><port>1515</port></auth></ossec_config>'
        for port in (1515, 0, 65536, True, '1514'):
            with self.assertRaises(ValueError):
                editor._edit(data, 4, {'remote_port': port})


if __name__ == '__main__':
    unittest.main(verbosity=2)
