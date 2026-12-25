"""Exercise native configuration validation in the isolated Wazuh agent guest."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

VALIDATOR = Path(__file__).resolve().parents[1] / 'wazuh/files/check_xml.py'


class ConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (not Path('/var/ossec/bin/wazuh-agentd').is_file()
                or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}
                or subprocess.check_output(['systemd-detect-virt', '-c']).strip() != b'systemd-nspawn'):
            raise RuntimeError('Isolated agent lab required')

    def validate(self, port):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'candidate.xml'
            path.write_text('<ossec_config><client><server><address>127.0.0.1</address>'
                            f'<port>{port}</port></server></client></ossec_config>')
            result = subprocess.run([sys.executable, str(VALIDATOR), 'agent', str(path)],
                                    check=False, capture_output=True)
            return result

    def test_valid_config(self):
        self.assertEqual(self.validate(1514).returncode, 0)

    def test_out_of_range_agent_port(self):
        result = self.validate(90000)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'90000', result.stderr + result.stdout)


if __name__ == '__main__':
    unittest.main()
