"""Exercise APT TLS trust in a disposable, loopback-only agent lab."""
import functools
import http.server
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

from acceptance import ROOT, apply, call, shell, snapshot
from repository import MIRROR, PILLAR_FILE, SOURCE, configure


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Run only in the isolated agent test guest')
    assert shell('hostname') == 'wazuh-agent-lab'
    old = PILLAR_FILE.read_text()
    before = snapshot('agent')
    original = SOURCE.read_bytes()
    assert MIRROR.as_uri().encode() in original
    trust = Path('/etc/apt/apt.conf.d/99wazuh-lab-ca')
    assert not trust.exists() and not trust.is_symlink()
    with tempfile.TemporaryDirectory() as work:
        cert = Path(work) / 'lab.crt'
        key = Path(work) / 'lab.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)], check=True, stderr=subprocess.DEVNULL)
        key.chmod(0o600)
        cert.chmod(0o644)
        Path(work).chmod(0o711)  # APT drops privileges for downloads.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(MIRROR))
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler) as server:
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            uri = f'https://127.0.0.1:{server.server_port}/'
            try:
                configure(uri=uri)
                offset = (ROOT / 'salt.log').stat().st_size
                failed = call('state.apply', 'wazuh.repository', fail=True)
                assert b'Certificate verification failed' in (ROOT / 'salt.log').read_bytes()[offset:]
                assert any(x['__id__'] == 'wazuh-repository' and x['result'] is False for x in failed.values())
                assert SOURCE.read_bytes() == original
                with trust.open('x') as out:
                    out.write(f'Acquire::https::127.0.0.1::CaInfo "{cert}";\n')
                assert 'wazuh-repository' in apply('wazuh.repository')
                assert uri.encode() in SOURCE.read_bytes()
                assert uri.rstrip('/') in shell('apt-cache', 'policy', 'wazuh-agent')
                apply('wazuh', repeat=True)
                assert before == snapshot('agent')
            finally:
                try:
                    if SOURCE.read_bytes() != original:
                        configure()
                        apply('wazuh.repository')
                        assert SOURCE.read_bytes() == original
                finally:
                    trust.unlink(missing_ok=True)
                    PILLAR_FILE.write_text(old)
                    server.shutdown()
                    worker.join(timeout=5)
    assert snapshot('agent') == before
    print('HTTPS: untrusted certificate rejected, scoped CA accepted, original source restored')


if __name__ == '__main__':
    main()
