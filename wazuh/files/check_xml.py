"""Validate candidate structure without printing configuration or replacing a live file."""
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
    if role == 'agent':
        addresses = root.findall('./ossec_config/client/server/address')
        return bool(addresses) and all((a.text or '').strip() not in ('', 'MANAGER_IP') for a in addresses)
    return role == 'manager' and root.find('./ossec_config/client') is None


if __name__ == '__main__' and not valid(*sys.argv[1:]):
    sys.exit('Refusing invalid Wazuh XML or role mismatch')
