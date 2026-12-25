"""Validate candidate structure without printing configuration or replacing a live file."""
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET


def valid(role, path):
    with Path(path).open('rb') as stream:
        raw = stream.read(2097153)
    if len(raw) > 2097152 or b'<!' in raw.replace(b'<!--', b'') or b'\0' in raw:
        return False
    try:
        root = ET.fromstring('<root>' + raw.decode('utf-8') + '</root>')
    except (UnicodeError, ET.ParseError):
        return False
    if not len(root) or (root.text or '').strip():
        return False
    if any(x.tag != 'ossec_config' or not len(x) or (x.tail or '').strip() for x in root):
        return False
    if role in ('agent', 'agent5'):
        field = './ossec_config/agent/manager/endpoint' if role == 'agent5' else './ossec_config/client/server/address'
        addresses = root.findall(field)
        if not addresses or any((a.text or '').strip() in ('', 'MANAGER_IP') for a in addresses):
            return False
        # Validate this candidate, not the live file. Do not copy native diagnostics
        # (which can include configuration values) into Salt's return or event bus.
        try:
            subprocess.run(['/var/ossec/bin/wazuh-agentd', '-t', '-c', str(Path(path).resolve())],
                           check=True, timeout=30, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return False
        return True
    return role == 'manager' and root.find('./ossec_config/client') is None


if __name__ == '__main__' and not valid(*sys.argv[1:]):
    sys.exit('Wazuh configuration check failed; candidate rejected')
