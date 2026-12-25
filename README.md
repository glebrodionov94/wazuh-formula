# Wazuh Salt formula

Manage **one role per host**. Pin the version for each platform. There is no
implicit upgrade from 4.x or conversion of existing enrollment credentials.

| Target | Manager | Agent | Evidence |
| --- | --- | --- | --- |
| Debian 12 amd64, `4.14.12-1` | yes | yes | separate package/service labs |
| Debian 12 amd64, `5.0.0-1` | yes | yes | package, config, missing prerequisites; no live 5.0 cluster |
| Windows x64, `4.14.12` / `5.0.0` | refused | candidate | Salt render and MSI checks on Linux, not a Windows install |

An independent controller state reconciles API groups through
[saltext-wazuh](https://github.com/glebrodionov94/saltext-wazuh). This does not install a dashboard or indexer. A running 5.0 deployment requires its own compatible indexer and PKI.

## Contract

| SLS | Scope |
| --- | --- |
| `wazuh` | Optional repository → package → configuration → enabled service |
| `wazuh.package` | Install the exact version, requiring the managed source if configured |
| `wazuh.repository` | Opt-in Deb822 source with inline public key and signature check |
| `wazuh.config` | Stage package and configuration without requesting a service start |
| `wazuh.service` | Require configuration; watch managed configuration changes |
| `wazuh.memberships` | Separate controller phase: assign existing groups to registered inventory IDs |
| `wazuh.resources` | On a trusted controller only: create groups, optionally reconcile `agent.conf` |

On Debian, by default provision a signed APT source and refresh its metadata separately.
Alternatively opt into the source below. Before rollout check `apt-cache policy
wazuh-manager wazuh-agent` for conflicting origins. This formula does not install
the Salt extension, hold packages, migrate versions or switch roles. Installed
version mismatch fails at render time. Exclude Wazuh from unattended upgrades
separately.

## Optional signed APT source

On Debian 12 amd64, verify the signing key fingerprint against an independent
trusted channel. Put the **public** ASCII-armored key (one block, LF endings)
in a reviewed Salt file root, then run `sha256sum` on those exact bytes. Put
the lowercase digest in a separately reviewed common pillar, replacing the
placeholder below. Do not fetch a key and automatically trust its digest.

```yaml
wazuh_repository:
  key_source: salt://keys/wazuh.asc
  key_sha256: 'REPLACE_WITH_64_LOWERCASE_HEX_DIGITS'
  uri: https://packages.wazuh.com/4.x/apt/
```

`uri` defaults to the URL shown for 4.x and to
`https://packages.wazuh.com/production/5.x/apt/` for version `5.0.0-1`.
Set `wazuh_deploy.version` even when applying the repository separately. Credential-free HTTPS or an absolute `file:///`
mirror must provide signed `stable/main` metadata and amd64 packages. Provision
CA trust separately. Remove duplicate definitions of this source yourself.
`Signed-By` applies only to `/etc/apt/sources.list.d/wazuh-salt.sources`, not
the global keyring. It does not prevent other configured repositories from
supplying the same package; manage origin preferences separately.

Apply `wazuh.repository` alone to stage trust, or include this pillar with
`wazuh`. Render checks the supplied key digest. Dry-run does not contact the
mirror. When the source content changes, a real apply runs a scoped `apt-get
update` against the proposed source before replacing the file. This can change
APT lists and run APT hooks. Failure blocks dependent states and leaves the
previous source definition in place. Correct the input and apply again. This
is not periodic metadata refresh; schedule that separately. Removing the pillar
stops management, not trust: explicitly retire the file when decommissioning.

## Pillar

Load common values first and plain host YAML second. See [examples](examples/).
The deployment map reads `wazuh_deploy` through the template mapstack. Keep API
profiles in the controller's private configuration under `wazuh:profiles`, not
in formula parameters. Do not store credentials, private keys or enrollment
passwords in the Salt fileserver. Use your existing Vault/SDB provider.

### Linux manager configuration

Publish the repository root including `_states/` in your Salt fileserver. Sync
**reviewed** custom states to the manager before rendering or applying the
`manager` mapping (repeat after updates):

```sh
salt-call --local --retcode-passthrough saltutil.sync_states saltenv=base extmod_whitelist=wazuh_manager_config
salt-call --local sys.list_state_functions wazuh_manager_config
```

```yaml
wazuh_deploy:
  role: manager
  version: 5.0.0-1
  manager:
    node_name: manager01
    log_format: plain
    remote_port: 1517
    indexer_url: https://indexer.example.org:9200
```

The state edits existing scalar elements only. It preserves unrelated bytes,
including local cluster keys, comments and certificate paths. It refuses
missing or ambiguous targets (including multiple indexer hosts), conflicting
listener ports and unknown options. Serialize changes on each host. Back up
configuration, credentials and CA material privately before rollout. Atomic
replacement does not preserve custom ACLs or xattrs. There is no automatic
rollback after a service failure.

- Both: `node_name`, `cluster_name`, `cluster_port`, `log_format` (`plain`,
  `json`, `plain,json`), `disconnect_time`, `enrollment_port` (auth), `remote_port`.
- 4.x: `/var/ossec/etc/ossec.conf`, `remote_port` is the secure listener
  (normally 1514). To set this port, the same `<remote>` block must contain
  a single explicit `<connection>secure</connection>`; a syslog listener is not
  a substitute. `log_alert_level` and `queue_size` are supported.
  The editor runs `wazuh-remoted` and `wazuh-analysisd` in test mode.
- 5.0: `/etc/wazuh-manager/wazuh-manager.conf`, `remote_port` is HTTPS
  (normally 1517); `bind_address` (IPv4) and one `indexer_url` are supported.
  The editor runs `wazuh-manager-conf --skip-file-checks validate -f` on the
  candidate. The service additionally requires `wazuh-manager-resolve-credentials
  --check` to pass. Provision `/etc/wazuh-manager/local.env`, SANs, indexer CA
  and credentials separately, per the [5.0 installation guide](https://github.com/wazuh/wazuh-documentation/blob/5.0/source/installation-guide/wazuh-manager/step-by-step.rst).
  Never place the cluster key or local.env in Git or Salt file roots.
- Alternatively set only `accept_package_config: true` to leave the package
  configuration alone, or (4.x only) supply `config_source` with a **complete**
  trusted `salt://` file. Review listeners, disk use, vulnerability feeds and
  credentials before activation. Package defaults are not a hardening policy.

### Linux and Windows agents

Use exactly one of `preserve_agent_config: true`, `config_source` (complete
non-secret UTF-8 `salt://` file), or `manager_address` with optional integer
`manager_port`. The address template **replaces all local policy**. 4.x uses
`client/server` and TCP 1514; 5.0 uses `agent/manager/endpoint` and port 1517
with `/wazuh-manager/`. Use preservation for externally enrolled endpoints.
File management uses minion backups; protect the local cache and existing ACLs.

For Windows, publish [the Winrepo definition](winrepo/wazuh-agent.sls) to your
configured Windows repository (for example `salt://win/repo-ng/wazuh-agent.sls`).
Refresh `pkg.refresh_db` and inspect `pkg.get_package_info wazuh-agent` for the
pinned version and SHA-256 before applying. Do not mix competing definitions.
The MSI ProductVersion has **no Debian revision**. The formula targets
`WazuhSvc` and `C:\Program Files (x86)\ossec-agent\ossec.conf` only; no APT,
POSIX permissions or Linux validation commands. Test Windows ACLs, service
behavior and XML on a canary before use. Windows runtime is not qualified.

For 5.0, apply `wazuh.package` first. Use a protected token file outside Salt
file roots with `/var/ossec/bin/wazuh-agent-auth --token-file <path>` or
`wazuh-agent-auth.exe --token-file <path>` in the Windows installation directory.
Remove the token file securely after use. Then use `preserve_agent_config: true`
and apply `wazuh`. The service guard checks for nonempty `client.keys`, not a
successful handshake. Verify the manager reports the expected identity as
`active`. No token values belong in pillar, Salt command arguments or Git.

## Apply and verify

On the intended node with an isolated, reviewed Salt configuration and file roots:

```sh
salt-call --local --retcode-passthrough state.show_sls wazuh
salt-call --local --retcode-passthrough state.apply wazuh test=True
salt-call --local --retcode-passthrough state.apply wazuh
salt-call --local --retcode-passthrough state.apply wazuh
```

Compare the unit's `InvocationID` before and after the second apply; expect no
changes. `--local` itself does **not** isolate the target OS. A changed Linux agent file
must pass structural checks and `wazuh-agentd -t -c` against the temporary
candidate before replacement. Failure, missing binary or timeout blocks the
change. Check protected local Wazuh logs for diagnostics. This covers the agent
connection parser, not all other daemons. Full-file manager checks are structural only.
After a manager change verify `wazuh_manager.validate` and API health. On
failure, restore a reviewed last-known-good file, reapply and verify health;
there is no automatic rollback. Upgrade/cluster orchestration is outside scope.

For resources use the same flow with `wazuh.resources` only after API readiness.
Install saltext-wazuh 1.3.0 or a compatible build on that controller, configure
a named least-privilege profile with verified TLS, and check
`sys.list_state_functions wazuh_group`. Group omission never deletes a group.
The optional `source` is a complete shared configuration; validate it on a
canary before targeting populated groups. Creation and XML upload are not an
atomic transaction: a failed upload reports any verified creation. Fix the
failure and apply again. No delete or implicit membership changes are performed.

## Membership reconciliation

Requires saltext-wazuh **1.2.0+** on the controller. Apply `wazuh.resources`
first if groups need to be created. Then render, dry-run and apply
`wazuh.memberships` separately. A missing group or agent is an error; this SLS
does not provision agents, distribute keys or restart endpoints.

```yaml
wazuh_memberships:
  profile: default
  agents:
    edge-01:
      identifier: '001'
      groups: [linux, monitoring]
      exact: false
```

Use the exact registered name and the full quoted string ID. Duplicate IDs,
unknown options, empty group sets and non-boolean `exact` are rejected. The
name/ID check is mandatory in this SLS. `exact: false` only adds groups;
`exact: true` removes unlisted non-default groups after verifying the desired
memberships. Removing an entry from pillar does not delete anything. Serialize
changes per agent: API operations are not atomic and the manager can change
between reads and writes. Inspect partial results before reapplying.

## Validation and release boundary

See [lab tests](tests/README.md). This is a scoped candidate, not certification
of a fleet rollout. Before deployment verify your exact package mirror, workload,
PKI, secrets provider, least-privilege access, enrollment, recovery procedure
and disk headroom. There are no hosted test workflows in this repository.

## Origin

Adapted from [saltstack-formulas/template-formula](https://github.com/saltstack-formulas/template-formula/tree/8ece00bcb1b665a94bba2c70cfe8de61f8afcfcf)
under Apache-2.0. Retains the upstream mapstack, matcher and CLI helpers and
package/config/service entry points. Wazuh-specific defaults, map, validation,
resource reconciliation and tests replace the sample components. See LICENSE.
