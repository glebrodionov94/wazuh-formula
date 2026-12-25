"""Verify APT activation against a private, signed, offline Wazuh 4.x mirror."""
import hashlib
import json
import shutil
from pathlib import Path

from acceptance import PILLAR, ROOT, apply, call, shell, snapshot

SOURCE = Path('/etc/apt/sources.list.d/wazuh-salt.sources')
MIRROR = Path('/opt/wazuh-mirror')
PILLAR_FILE = PILLAR / 'wazuh-ci.sls'
KEY = ROOT / 'wazuh-formula/lab-wazuh.asc'
SLS = 'wazuh.repository'


def configure(**override):
    cfg = {'uri': MIRROR.as_uri(), 'key_source': 'salt://' + KEY.name,
           'key_sha256': hashlib.sha256(KEY.read_bytes()).hexdigest()}
    cfg.update(override)
    PILLAR_FILE.write_text(json.dumps({'wazuh_repository': cfg,
                                      'wazuh_deploy': {'role': 'agent', 'manager_address': '127.0.0.1'}}))


def main():
    if not __debug__ or shell('systemd-detect-virt', '-c') != 'systemd-nspawn' or {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('Run only in the isolated agent test guest')
    assert shell('hostname') == 'wazuh-agent-lab'
    assert not Path('/etc/apt/sources.list').exists(), 'Disable the unsigned fixture first'
    assert not SOURCE.exists(), 'Requires a fresh test source path'
    old = PILLAR_FILE.read_text()
    before = snapshot('agent')
    bad = Path('/opt/wazuh-invalid-mirror')
    bad.mkdir(mode=0o755)
    try:
        configure()
        high = call('state.show_sls', SLS)
        assert 'wazuh-repository' in high
        assert 'wazuh-repository' in apply(SLS, dry=True)
        assert not SOURCE.exists()
        for override in ({'uri': 'http://example.org'}, {'uri': 'https://example.org/\nTrusted: yes'},
                         {'key_sha256': '0' * 64}, {'key_source': 'salt://not-found.asc'},
                         {'trusted': True}, {'uri': 'file:///opt/../etc'}):
            configure(**override)
            call('state.show_sls', SLS, fail=True)
            assert not SOURCE.exists()
        configure()
        assert 'wazuh-repository' in apply(SLS)
        good = SOURCE.read_bytes()
        assert b'Signed-By:' in good and b'BEGIN PGP PUBLIC KEY BLOCK' in good
        assert b'trusted: yes' not in good.lower()
        assert '/opt/wazuh-mirror' in shell('apt-cache', 'policy', 'wazuh-agent')
        apply(SLS, repeat=True)
        apply('wazuh', dry=True, repeat=True)
        apply('wazuh', repeat=True)
        apply('wazuh', repeat=True)
        # A different valid key, pinned correctly but not the signer, must fail
        # even when APT already has an authenticated index for this exact URI.
        other = KEY.with_name('lab-other.asc')
        data = Path('/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc').read_bytes()
        with other.open('xb') as out:
            out.write(data)
        try:
            configure(key_source='salt://' + other.name, key_sha256=hashlib.sha256(data).hexdigest())
            assert 'wazuh-repository' in call('state.show_sls', SLS)
            offset = (ROOT / 'salt.log').stat().st_size
            failed = call('state.apply', SLS, fail=True)
            assert any(x['__id__'] == 'wazuh-repository' and x['result'] is False for x in failed.values())
            assert b'NO_PUBKEY' in (ROOT / 'salt.log').read_bytes()[offset:]
            assert SOURCE.read_bytes() == good and snapshot('agent') == before
        finally:
            other.unlink()
        # A corrupt signature must never replace a previously verified source.
        shutil.copytree(MIRROR / 'dists', bad / 'dists')
        release = bad / 'dists/stable/InRelease'
        changed = release.read_bytes().replace(b'Origin:', b'Origyn:', 1)
        assert changed != release.read_bytes()
        release.write_bytes(changed)
        configure(uri=bad.as_uri())
        for _ in range(2):
            offset = (ROOT / 'salt.log').stat().st_size
            failed = call('state.apply', 'wazuh', fail=True)
            assert b'BADSIG' in (ROOT / 'salt.log').read_bytes()[offset:]
            rejected = {x['__id__'] for x in failed.values() if x['result'] is False}
            assert {'wazuh-repository', 'wazuh-package', 'wazuh-service'} <= rejected
            assert SOURCE.read_bytes() == good and snapshot('agent') == before
        configure()
        apply(SLS, repeat=True)
        assert snapshot('agent') == before
        print('APT: verified signed source, invalid input, two failed rotations, stable agent')
    finally:
        PILLAR_FILE.write_text(old)
        shutil.rmtree(bad)


if __name__ == '__main__':
    main()
