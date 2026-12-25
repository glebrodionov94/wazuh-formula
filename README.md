# Wazuh Salt formula

A Debian 12 amd64 formula for **one** Wazuh 4.x manager or agent per node.
An independent controller state reconciles API groups through
[saltext-wazuh](https://github.com/glebrodionov94/saltext-wazuh). No external search service is required for these states.

## Contract

| SLS | Scope |
| --- | --- |
| `wazuh` | Optional repository → package → configuration → enabled systemd service |
| `wazuh.package` | Install the exact version, requiring the managed source if configured |
| `wazuh.repository` | Opt-in Deb822 source with inline public key and signature check |
| `wazuh.config` | Require package, validate XML structure before replacing `ossec.conf` |
| `wazuh.service` | Require configuration; watch managed configuration changes |
| `wazuh.memberships` | Separate controller phase: assign existing groups to registered inventory IDs |
| `wazuh.resources` | On a trusted controller only: create groups, optionally reconcile `agent.conf` |

By default, provision a signed APT source and refresh its metadata separately.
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

`uri` defaults to the URL shown. Credential-free HTTPS or an absolute `file:///`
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

- `role`: `manager` or `agent`; `version`: exact `4.x.y-n` Debian version.
- `config_source`: trusted `salt://` path to the **complete** UTF-8 `ossec.conf`,
  not a fragment. A managed file replaces existing content with mode `0640`
  and local minion backup. Protect cache and backups. Test on a canary first.
- Manager: supply the complete configuration or explicitly set
  `accept_package_config: true` to leave the existing/package file untouched.
  The latter can enable expensive feeds, open listeners and start with vendor
  credentials. Use only after independent capacity, firewall and credential review.
- Agent: use a complete configuration or `manager_address` to render a minimal
  connection-only configuration. The minimal template **replaces** existing
  local monitoring settings. Provision enrollment, trust and your monitoring policy
  separately; a running service does not prove enrollment.

## Apply and verify

On the intended node with an isolated, reviewed Salt configuration and file roots:

```sh
salt-call --local --retcode-passthrough state.show_sls wazuh
salt-call --local --retcode-passthrough state.apply wazuh test=True
salt-call --local --retcode-passthrough state.apply wazuh
salt-call --local --retcode-passthrough state.apply wazuh
```

Compare the unit's `InvocationID` before and after the second apply; expect no
changes. `--local` itself does **not** isolate the target OS. A changed agent file
must pass structural checks and `wazuh-agentd -t -c` against the temporary
candidate before replacement. Failure, missing binary or timeout blocks the
change. Check protected local Wazuh logs for diagnostics. This covers the agent
connection parser, not all other daemons. Manager checks are structural only.
After a manager change verify `wazuh_manager.validate` and API health. On
failure, restore a reviewed last-known-good file, reapply and verify health;
there is no automatic rollback. Upgrade/cluster orchestration is outside scope.

For resources use the same flow with `wazuh.resources` only after API readiness.
Install saltext-wazuh 1.1.0 or a compatible build on that controller, configure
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
