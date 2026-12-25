# Isolated acceptance checks

## Render-only checks (no API calls or state.apply)

Run `python3 tests/render.py` from a trusted checkout as an unprivileged user
on a Debian 12 amd64 test VM with Salt 3008.2, saltext-wazuh 1.2.0 available
to Salt, and no Wazuh manager or agent package installed. Use `umask 077`.
The script creates temporary local Salt roots and calls only `state.show_sls`.
It checks both deployment roles, group validation, preservation of quoted IDs,
additive and exact membership options, duplicate IDs and trailing newlines.
It does not prove that the manager API is reachable or that an agent connects.

## Mutating integration checks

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

## Signed repository and agent configuration

Use the loopback-only guest named `wazuh-agent-lab`. Supply an untracked
`/srv/lab/wazuh-formula/lab-wazuh.asc` and an offline mirror at
`/opt/wazuh-mirror` with independently authenticated Wazuh InRelease,
`dists/stable/main/binary-amd64/Packages.gz` and the referenced agent package.
Do not re-sign vendor metadata. Use the default Debian archive public keys,
APT 2.6, English diagnostics and a fresh Salt lab log. Run from `/srv/lab`:

- On an **empty** agent guest without APT sources, package lists or cached
  agent packages, run `python3 wazuh-formula/tests/bootstrap.py`. It checks
  the combined dry-run, first install and repeat, including unit enablement.
- On a **converged** agent guest with lab pillar, no `/etc/apt/sources.list`
  and no existing `wazuh-salt.sources`, run `python3 wazuh-formula/tests/repository.py`.
  This covers an unrelated pinned signer against a cached mirror, bad input,
  two corrupted signature attempts, recovery and unit identity. Use a separate
  fixture or set aside only the disposable source created by the bootstrap test.
- With the signed file mirror active, `python3 wazuh-formula/tests/https_mirror.py`
  serves that mirror on loopback with an ephemeral certificate. It tests TLS
  rejection, temporary trust scoped to APT for 127.0.0.1 and restoration. Check
  for stale `/etc/apt/apt.conf.d/99wazuh-lab-ca` if interrupted. No public
  network is used. A missing optional Packages.bz2 may fall back to Packages.gz.
- `python3 wazuh-formula/tests/test_config.py` compares native candidate checks
  for a valid port and a port above 65535. `negative.py agent` also checks the
  latter through Salt with unchanged configuration and service identity.

## Service failure and recovery

Run `python3 wazuh-formula/tests/recovery.py` only in the same disposable,
unregistered agent guest after convergence. This deliberately stops the unit
and injects a temporary failing `ExecStartPre` under `/run/systemd/system`.
The apply must fail for the service only. Once the fault is removed, dry-run
should plan only the service; apply restores it and the next apply is a no-op.
The script checks the configuration timestamp as well as content and the unit
invocation. If interrupted, inspect the lab-only `90-salt-lab-failure.conf`
drop-in, remove it, reload systemd, then dry-run and reapply. This does not
test automatic rollback of a bad configuration or a failed package upgrade.

## Version and platform checks

- Run `python3 tests/manager_xml.py` alongside `tests/render.py`. The Windows
  cases set Windows grains and load only a test-local empty package inventory.
  These checks do not execute Winrepo, Windows ACLs or the Service Control Manager.
- In a bounded, loopback-only `wazuh-lab` guest after 4.14 acceptance and
  `saltutil.sync_states`, run `python3 wazuh-formula/tests/manager_settings.py`.
  This deliberately changes the alert threshold, verifies convergence and
  restores it. Check the original file if interrupted.
- For `tests/linux5.py agent` and `tests/linux5.py manager`, use clean disposable
  Debian guest fixtures named `wazuh-five-lab`, no enrollment or credentials,
  the 5.0.0-1 signed offline repository under `/opt/repo` and an exported public
  key at `/srv/lab/wazuh-formula/lab-wazuh.asc`. Run from `/srv/lab` via guest
  systemd. The scripts use `wazuh.config` and exercise a single failing service
  prerequisite independently; they do not enable a live cluster.
