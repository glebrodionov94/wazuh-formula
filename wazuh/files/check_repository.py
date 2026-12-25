"""Validate the candidate Deb822 source before Salt replaces the active one."""
import subprocess
import sys
from pathlib import Path


def main(path):
    candidate = Path(path)
    if not candidate.is_absolute() or candidate.suffix != '.sources' or not candidate.is_file():
        raise SystemExit('Expected a temporary Deb822 source file')
    # Scope the update to this file. Keep unrelated repositories and cached lists intact.
    args = [
        '/usr/bin/apt-get', '-o', 'Dir::Etc::sourcelist=' + str(candidate),
        '-o', 'Dir::Etc::sourceparts=-', '-o', 'APT::Get::List-Cleanup=false',
        '-o', 'Acquire::AllowInsecureRepositories=false',
        '-o', 'Acquire::AllowDowngradeToInsecureRepositories=false',
        '-o', 'Acquire::https::Verify-Peer=true', '-o', 'Acquire::https::Verify-Host=true',
        '-o', 'Acquire::Retries=1', '-o', 'Acquire::https::Timeout=15',
        '--error-on=any', 'update',
    ]
    try:
        subprocess.run(args, check=True, timeout=180, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit('Wazuh APT validation failed; source not activated') from exc


if __name__ == '__main__':
    main(sys.argv[1])
