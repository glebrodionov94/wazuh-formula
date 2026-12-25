# Isolated acceptance checks

Use **disposable** systemd-nspawn Debian 12 amd64 guests on an approved test VM.
Only loopback may be present. Do not point at a real minion, pillar or live manager.
All tests modify their guest. Do not use Python `-O` or disable assertions.

1. Bound guest disk use with a separate filesystem; reserve space outside it.
   Do not rely on memory limits to protect disk. A default manager may expand a
   vulnerability feed into a temporary TAR over 10 GiB before database import.
   Supply an approved full lab configuration as `/srv/lab/wazuh-formula/lab-manager.conf`
   with vulnerability detection disabled for the manager test only. Keep the
   file untracked. Never start the default feed in a space-constrained guest.
2. Provide `salt-call` (3008.2 tested), Python 3, a local package source for
   4.14.12-1 verified from signed package metadata and dependencies, and this
   checkout at `/srv/lab/wazuh-formula`. The harness writes `conf` and `pillar`
   under `/srv/lab`. Run as root inside the guest from `/srv/lab` with `umask 077`.
   Use separate guests for `manager` and `agent`, not a role switch.
3. Run `python3 wazuh-formula/tests/acceptance.py manager` or substitute `agent`.
   Then `python3 wazuh-formula/tests/negative.py manager` or `agent`. The scripts
   verify dry-run snapshots, clean repeat apply, service identity, role/version
   input checks and rejected malformed XML. Run through guest systemd if entering
   via nsenter so the package manager can create its transient scope.
4. Install the extension in the guest Salt environment. Rotate lab credentials,
   configure a disposable local `default` manager profile in `conf/minion` (0600),
   verify the CA and API, then run `python3 wazuh-formula/tests/resources.py`.
   The test creates a unique temporary group, updates XML, checks dry-run and
   repeat behavior, removes that group and restores the lab pillar. Inspect guest
   logs and residual test groups if interrupted.
5. In the same manager lab, with saltext-wazuh 1.2.0+ available to both Salt
   and the test interpreter, run `python3 wazuh-formula/tests/memberships.py`
   **before** stopping the manager. This creates a unique never-connected
   inventory entry and two groups, checks additive and exact changes, rejects
   an ID/name mismatch and removes the fixtures. It does not start an agent
   process or prove an endpoint handshake.

This does not test enrollment, multi-node behavior, vulnerability data ingestion,
recovery after power loss, or a production Vault deployment.
