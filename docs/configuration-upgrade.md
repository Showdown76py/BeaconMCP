# Migrate an existing configuration

The YAML format remains **version 1**. The loader now rejects several previously ignored settings. Validation and startup leave the YAML unchanged. Database migrations happen when the server opens the real databases. Plan a [matched backup and rollback](updates.md#back-up-before-changing-code) before that first launch.

## Preflight on a copy

1. Record the current revision, installation type, interpreter, service account, working directory and configuration paths. Inventory any service-manager, shell and container overrides. Inspect them privately.
2. Take a protected copy of the original YAML and its adjacent `.env`. Include any separate secret sources and preserve original ownership, permissions and ACLs. Use an isolated candidate checkout or image with the new dependencies.
3. Edit the copy. Give it a separate durable test directory if you plan to do more than the offline checks. The real registry and databases must never be shared with a second running process.
4. As the service user, run these checks against the candidate. Replace the example absolute path with the path to your copy.

```sh
beaconmcp validate-config --config /srv/beaconmcp-review/beaconmcp.yaml
beaconmcp check-startup --config /srv/beaconmcp-review/beaconmcp.yaml
```

`validate-config` reports unknown settings together before resolving active placeholders. Fix all reported paths. Duplicate keys, syntax errors or unsupported versions can stop parsing earlier. The redacted output omits or masks values. **Do not save that output as your new YAML.**

`check-startup` imports the real app and probes `/health` in process. It copies the selected client file when present and uses temporary databases. It cannot certify migrations of your existing databases, write access to production paths, network connectivity or the correctness of backend credentials. Use the same startup environment in staging to test those separately.

## Check the changes that can block startup

| Area | Action before switching |
| --- | --- |
| YAML document | Use a single mapping. Omit `version` or set it to `1` or `"1"`. Remove duplicate explicit keys, recursive aliases, non-scalar keys and excessive nesting or alias expansion. Ordinary merges with explicit overrides still work. |
| Names and structure | Use the exact field names and types in [Configuration](configuration.md). Top-level sections are `server`, `proxmox`, `ssh`, `bmc`, `features` and `infrastructure`. Remove or correct unknown nested fields. Reserve `x-` for inert top-level extensions. |
| Environment | Move `.env` beside the selected YAML. A parent directory is no longer searched. Exported variables take precedence. Set `BEACONMCP_CONFIG` before starting the CLI. Replace deprecated `TARKAMCP_*` names with their `BEACONMCP_*` counterparts. |
| Placeholders | Supply every referenced value as a nonempty variable, including lowercase and mixed-case names that older loaders could treat literally. A placeholder must fill the entire scalar. Keep account names, addresses, identifiers, paths and secrets as strings. |
| Booleans and numeric limits | Write `true` or `false` explicitly. An omitted setting gets its default. An empty boolean scalar can mean false. Use integer ports 1–65535, positive transfer limits, finite nonnegative budgets, nonnegative named-token lifetime and refresh lifetime 1–86400 seconds. |
| Addresses | Use hosts or IPs, adding a port only where supported. Put only authorities in `allowed_hosts`, and HTTP(S) origins in `allowed_origins` and the dashboard `public_url`. No wildcard public port, path, query or credentials. Fix invalid proxy IPs and CIDRs. |
| Client access | If you add `server.access`, set `default_role` and use supported roles with owner IDs under `clients`. An absent policy preserves admin access. Verify the effective tools for a low-privilege client before inviting new users. |
| Approvals | Choose `default` or `extended`. Custom `confirm_tools` must use known tool names and replace the entire profile list. Strict mode blocks a required call from a client without a form. An attempted prompt that fails always stops the call. |
| Dashboard | Review both `features.dashboard.enabled` and `BEACONMCP_DASHBOARD_ENABLED`. Dynamic registration needs the dashboard. Retain the original 32-byte base64 session key even without a Gemini key. Use `mcp_mode: local` for chat. |
| OIDC | Use `builtin` with the provider disabled, or `both` or `sso` with the provider enabled. SSO-only needs a rule without `client`. Use the exact issuer, including its trailing slash. Check callback URLs, client authentication and claim names. A disabled provider block is inert until enabled. |
| Updates | Use `branch` or `release`. Review `enabled`, `allow_self_update` and `require_signed` before the next start. Keep self-update off for externally managed deployments. |

### Preserve an anchor

If an old top-level `defaults: &ops` block only provided a YAML anchor, change its key to `x-defaults` and leave the anchor name and merge references intact. The loaded SSH host still uses the merged fields. Never mask a misspelled access or TLS setting with `x-`.

```yaml
version: 1
x-defaults: &ops
  user: ops
  key_file: ~/.ssh/beaconmcp
ssh:
  known_hosts: /etc/beaconmcp/known_hosts
  hosts:
    - <<: *ops
      name: relay
      host: 192.0.2.10
```

A placeholder used only in an inert extension is ignored. Once merged into an active section it must resolve. Free-form `infrastructure` notes are visible to admins. Keep credentials out of them.

### Migrate inventory and credentials

- **Proxmox** requires unique node names. Use `user@realm!name` token IDs. Set `verify_ssl: true` or the path to a verified CA bundle. A missing bundle or an invalid boolean is an error. Verify that API redirects are unnecessary.
- **SSH** requires declared hosts or explicit Proxmox inheritance. Replace the legacy top-level username and password with `ssh.hosts` entries. Give each host or inherited default one password or one unencrypted key. There is no implicit SSH agent, default identity or per-user SSH config fallback. Provision known host keys before enabling strict checking.
- **SSH routing** uses a single plain `{id}` in `vmid_to_ip`. Duplicate names are invalid. An address matching multiple credentials requires an explicit name. Inherited nodes drop the API port and IPv6 brackets. An existing host with the same name or address takes precedence. For LXC operations provide SSH to the node by its Proxmox name.
- **Controllers** require unique IDs. An iLO `jump_host` must name an enabled SSH host. Remove this field from other types. For a multi-system Redfish, iDRAC or Supermicro controller, set the exact `system_id` string, for example `"001"`. Do not set it on other backends. Explicit management ports now apply to iLO and IPMI as well as Redfish.
- **TLS** needs an explicit decision for each endpoint. Set `verify_tls: true` for HTTPS controllers and install their CA. The supplied templates choose certificate checks, while omitted legacy settings can leave them off.
- **Callbacks** must be supported by authorization as well as registration. Move custom-scheme redirects to a supported HTTPS origin or an HTTP loopback callback. Review registered URLs and reconnect affected clients.
- **Staging** reserves temporary-name aliases even on case-sensitive filesystems. Rename conflicting operator-managed files before reusing them. Keep transfer storage separate from credentials.

If no YAML exists, the deprecated loader still looks for `PVE1_HOST`. It can import complete `PVE1_` through `PVE9_` host, token ID and token secret triples, `PVE_VERIFY_SSL`, direct iLO credentials and an optional `INFRA_YAML_PATH`. Legacy `SSH_USER` and `SSH_PASSWORD` no longer create hosts. `ILO_JUMP_HOST` does not create a tunnel. Move these settings to explicit YAML before relying on them.

## Preserve identities and persistent state

| State | Expected behavior on upgrade |
| --- | --- |
| `clients.json` | Keep the registry and its parent directory writable by the service. A successful TOTP use records the latest accepted step there. Duplicate or malformed identities can block startup. Pre-2FA built-in entries without a seed remain unusable. SSO and delegated registrations have different ownership rules. |
| `tokens.db` | Existing named tokens retain their values and expiry. The table migrates from raw credentials to hashes and display prefixes. OAuth records now carry owner and consent metadata. Legacy direct grants can remain valid. Connectors without verifiable owner consent need a new authorization. The named-token format has no downgrade path. |
| `dashboard.db` | The current schema is 9. Upgrades from before schema 8 retire browser sessions once, so users sign in again. Conversation history remains. Schema 9 adds message status and per-client turn coordination. A newer unsupported schema is refused. |
| SSH state | Preserve the managed `ssh_known_hosts` file beside the registry and any explicitly configured trust file. Recheck service-account access to private keys and CA bundles. |
| Audit and transfers | Use dedicated paths. Audit output falls back to stderr if a file cannot open. Keep names and ownership distinct. Let transfers finish before stopping. In-memory links and command handles are lost on restart. |

Backups can contain raw credentials even after an upgrade. Protect all generations, including SQLite sidecars and older registry copies. See [Client registry compatibility](client-registry-compatibility.md) for missing, empty and restored registries.

### Docker and systemd paths

The current Compose file keeps the named `beaconmcp-state` volume. The runtime home is now `/state`. Check where the previous container actually kept its registry, databases, logs, transfer files, trust file and keys. Move any required files from its old writable layer or custom mounts **before** replacing the container. Account for the new read-only root filesystem. Keep the volume private and writable by UID/GID 10001, and make the YAML group-readable to the service. Recreate the container after replacing a single-file YAML bind mount.

For an existing systemd installation, preserve its actual unit and paths until you can test the switch. The fresh installer does not convert an older root-run unit. To adopt the packaged service, stage a separate fresh host or prepare the account, private state and configuration permissions explicitly. Stop the old service before copying live state. Move only the verified state files to `/var/lib/beaconmcp`, including the trust database. Relocate keys out of home directories hidden by `ProtectHome`. Keep code root-owned, the YAML and `.env` readable by `beaconmcp`, and the databases owner-only. Verify the installed wrapper and unit against [the new installation layout](installation.md#systemd) before enabling traffic.

## Edit, switch and recover

`beaconmcp init` preserves an unchanged file byte for byte. Supported scalar edits retain comments and aliases. Structural edits in anchored files require a text editor. Other structural edits can reformat the file. Renaming a target changes its identity. Review credentials and any advanced fields explicitly.

The editor protects backups and checks for concurrent changes. It preserves supported ownership and access metadata, including POSIX ACLs on supported Linux filesystems. Use real paths when a privileged symlink save is refused. Permissions for newer files can be tighter than those on the originals. Check the service can read them. The YAML and environment file are two separate writes. After an interruption inspect both together.

Before starting, compare the effective paths, roles, tool confirmations, TLS flags, key material and update channel. After starting, verify the expected clients, sign-in, service health and one permitted read. To roll back a configuration-only edit, restore the original YAML, environment and permissions as a set, validate and restart. After a database upgrade follow [the full recovery procedure](updates.md#roll-back) with the matching old binary and state.
