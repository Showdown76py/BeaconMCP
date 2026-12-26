# Configure BeaconMCP

Use [Installation](installation.md) for a complete first configuration. This reference describes **runtime defaults when keys are absent**. The [example YAML](../beaconmcp.yaml.example), wizard, installer and container can set different values. The snippets below are fragments to merge into one document.

## Where to run it

Keep BeaconMCP on a trusted management host with access to the targets you declare. Run a single application process per state directory. Pending sign-ins, confirmation state, command handles, throttles and single-use transfer links can live in process memory.

| Task | Required route from BeaconMCP |
| --- | --- |
| Query Proxmox or submit a lifecycle change | Proxmox HTTPS API, normally TCP 8006, using a scoped API token |
| Run a command in a VM or read and write a small VM file | Proxmox API and a running, permitted QEMU Guest Agent inside the VM |
| Run a command or move a large file in an LXC container | Proxmox API and SSH to the node by its Proxmox name, with permission to run the necessary `pct` operations |
| Move a large file to or from a VM | Proxmox API and a matching SSH host for the guest with SFTP enabled |
| Manage a standalone host | SSH to that declared host |
| Query or control hardware | HTTPS to iLO or Redfish, optionally via an SSH jump for iLO, or IPMI over the management network |
| Use SSO, chat or update checks | Outbound connectivity to the configured provider, Gemini or Git remote respectively |

The configured capabilities and the caller's role determine what `tools/list` returns. The server checks authorization again on dispatch. See [Tools](tools.md) for argument and result contracts.

## File selection and environment

1. Set `--config` on the command you run, for example `beaconmcp validate-config --config /etc/beaconmcp/config.yaml`. Otherwise the CLI uses `BEACONMCP_CONFIG`, then `./beaconmcp.yaml`, then `/etc/beaconmcp/config.yaml`. A missing explicit path is an error. The editor defaults to a local draft instead of editing the system fallback.
2. The CLI loads `.env` beside the selected YAML. Existing process variables win. Export `BEACONMCP_CONFIG` **before** launch to select another directory. Set the same working directory, service user and environment for validation and startup.
3. Use a single YAML mapping with `version: 1` and at least one configured Proxmox node, available SSH host or BMC. Field names are case-sensitive. Duplicate keys and unknown settings are rejected. Standalone anchor and extension blocks use a top-level `x-` prefix. See [Migrating configuration](configuration-upgrade.md).
4. Write secrets as complete scalar placeholders such as `token_secret: ${PVE1_TOKEN_SECRET}`. Use an environment name beginning with a letter or underscore, followed by letters, digits or underscores. The name is case-sensitive. Missing and empty active references fail. A prefix or suffix prevents substitution. Use full paths in variables, and quote identifiers that YAML could convert to numbers or booleans.

Run `beaconmcp validate-config` and `beaconmcp check-startup`, then restart the service or recreate the container. Inspect warnings even after a successful validation. The redacted summary still reveals topology. Keep it private.

## Server

All keys in this section are under `server`. A nonempty YAML host or origin list wins over its comma-separated environment fallback. An empty list selects the fallback or built-in defaults. It does **not** disable access.

| Key | Runtime default and behavior |
| --- | --- |
| `host`, `port` | `0.0.0.0` and `8420`. Set `127.0.0.1` explicitly for a local proxy. Ports range from 1 to 65535. `serve --host` and `--port` take precedence over `BEACONMCP_HOST` and `BEACONMCP_PORT`, then YAML. |
| `allowed_hosts` | `127.0.0.1:*`, `localhost:*`, `[::1]:*`. Fallback `BEACONMCP_ALLOWED_HOSTS`. Entries are bare authorities without a scheme. `:*` requires an explicit numeric port. Add the exact public hostname and the local host used for dashboard calls or metrics. |
| `allowed_origins` | `https://claude.ai`, `https://chat.openai.com` and `https://gemini.google.com`. Fallback `BEACONMCP_ALLOWED_ORIGINS`. Include only needed origins. Use schemes and optional ports, with no path or trailing slash. |
| `trusted_proxies` | Empty. List the IPs or CIDRs of immediate proxies you control. `cloudflare` expands to the bundled edge ranges. Add the direct tunnel endpoint where applicable. |
| `auth_mode`, `oidc` | Built-in sign-in without OIDC. See [SSO](#sso-openid-connect). |
| `allow_dynamic_registration` | `false`. Requires the dashboard when enabled. A single-use connector link authorizes one registration. Enabling this with an SSO identity rule also opens registration without a link. |
| `session_key` | No default. For the dashboard use `BEACONMCP_SESSION_KEY`, 32 random bytes encoded in base64. Keep one stable value and protect its backups. |
| `access` | Omitted means admin rights for all authenticated owners. See [Roles](#roles). |
| `confirm_profile`, `confirm_tools`, `confirm_strict` | `default`, no override and `false`. [Confirmations](#confirmations) describes the effects of form support and per-call checks. |

The host guard checks the raw `Host` on HTTP routes except `/health` and also checks a trusted forwarded host. An invalid host returns 421. The MCP transport separately validates an incoming `Origin`. BeaconMCP does not implement a general browser CORS preflight service.

HTTPS OAuth callback URLs must start at an exact allowed origin followed by a slash. A `:*` entry cannot authorize an arbitrary HTTPS callback port. HTTP callbacks are limited to `localhost`, `127.0.0.1` or `[::1]`. Registered callbacks must also match the client's registration, apart from the loopback HTTP port exception. Custom URL schemes are unsupported by the HTTP authorization flow.

### Reverse proxy trust

The direct peer must be trusted before `X-Forwarded-Host` or `X-Forwarded-For` affects the effective host or client address. The address parser walks the chain from the right, past trusted proxies. Without this configuration a shared proxy can put all users under the same source rate limits.

The scheme has a wider compatibility rule. The first `X-Forwarded-Proto` value can be `http` or `https`. With no trusted proxies declared, any peer can report it. With a list, declared peers and non-global peers can still report it. Keep the port private and overwrite these headers at your boundary. The scheme affects OAuth, passkeys and secure cookies. See [the nginx example](installation.md#reverse-proxy-and-tls) and [Cloudflare](cloudflare.md).

### Storage and lifetimes

Use distinct paths on persistent storage. The service needs a private writable directory for registry replacement, locks and SQLite sidecars. Do not mix the transfer directory with keys or databases. Use absolute paths for shared services.

| Setting | Default | Environment override |
| --- | --- | --- |
| `server.clients_file` | `/opt/beaconmcp/clients.json` | `BEACONMCP_CLIENTS_FILE` |
| `server.tokens_db` | `tokens.db` beside the effective client file | `BEACONMCP_TOKENS_DB` |
| Dashboard and passkey database | `/opt/beaconmcp/dashboard.db` | `BEACONMCP_DASHBOARD_DB` |
| `server.audit_log` | `/opt/beaconmcp/audit.log`. Use `-` for stderr only. | `BEACONMCP_AUDIT_LOG` |
| `server.named_token_ttl` | 2,592,000 seconds (30 days). Zero keeps new named tokens valid until revoked. | `BEACONMCP_NAMED_TOKEN_TTL` |
| `server.refresh_token_ttl` | 86,400 seconds. Range 1 to 86,400. | `BEACONMCP_REFRESH_TOKEN_TTL` |
| `server.transfers_dir` | `~/.cache/beaconmcp/transfers` under the service account | YAML only |
| `server.transfers_max_mb` | 500 MiB. Positive integer. | YAML only |

The OAuth refresh lifetime is an idle timeout. Rotating a refresh token starts another idle window inside the same 24-hour sign-in. It cannot extend the original deadline. Named token lifetimes are independent. Changing a default does not revoke existing credentials. See [Tokens](security.md#tokens) and [Audit trail](security.md#audit-trail).

Each authenticated transfer identity gets separate staging space. Download links share a pending byte budget, and each transfer has a size limit. The setting is not a quota for every file on disk. A reverse proxy can impose a smaller request limit. Treat a link like a secret until used or expired. After a restart, mint a new link. Reserve internal names and their case variants, including `.clients`, `.dlinks`, `upload-` and `fetch-` followed by a generated ID, and the private `.stage-<32 hex digits>.part` pattern.

## Roles

Provision a built-in owner with `beaconmcp auth create --name "Lab reader"` or let an eligible SSO user sign in. Use `beaconmcp auth list` to identify the owner. Map the exact client ID in YAML, then restart. The CLI has no role argument. On an `auth` subcommand, `--clients-file` overrides both the environment and YAML. Use the same registry as the server. The account running the CLI controls the registry through filesystem permissions.

```yaml
server:
  access:
    default_role: observer
    clients:
      beaconmcp_example_ops: operator
      beaconmcp_example_owner: admin
```

| Role | Infrastructure access |
| --- | --- |
| `observer` | Inventory, status, health, task views, selected read-only panels and session termination. No shell, file access or power operations. |
| `operator` | Observer access plus `proxmox_vm_start`, `proxmox_vm_restart` and a normal `proxmox_vm_stop`. Force-stop, bulk actions and hardware controls require admin. |
| `admin` | All available capabilities, including shell commands, applicable maintenance tools and administrator-only infrastructure notes. |

An explicit `access` block requires `default_role`. Unknown owner IDs take that role. The policy applies across all configured targets. It cannot limit an owner to one node or VM. Scope backend credentials independently. A connector inherits its owner’s role. Reauthorize an OAuth connector after an owner change or a privilege increase. An existing grant cannot be used to approve a higher role. Review direct credentials separately during changes.

## Confirmations

The profile selects operations. `confirm_strict` controls the case where a selected call requires approval but the client cannot present an MCP form.

- `default` covers BMC power-off and reset, snapshot rollback and deletion, forced backup restore, self-update and guest creation or changes that touch sensitive host settings.
- `extended` also covers commands, file operations and links, additional guest lifecycle actions, backups and BMC power-on. Polling a command or inspecting an existing link does not start another operation.
- `confirm_tools` replaces the profile list, including when set to `[]`. Use exact registered tool names. Argument conditions still apply. Snapshot dry runs do not prompt.
- `confirm_strict: true` refuses a call requiring a prompt when form elicitation is unavailable. With `false` the call proceeds through the remaining checks. A failed, cancelled, declined or unanswered prompt stops execution in either mode.
- Self-update also needs a reviewed full revision and explicit approval. Without a usable form, where policy permits fallback, the caller must supply a literal boolean `confirm: true`.

A panel click cannot answer an MCP confirmation. The host must handle the form. Dashboard chat has a separate approval flow. A role denial takes precedence over any approval. See [Confirmation profiles](confirmation-profiles.md) and [Reviewing tool calls](security.md#reviewing-tool-calls).

## Proxmox

```yaml
proxmox:
  verify_ssl: true
  nodes:
    - name: atlas
      host: pve.example.com:8006
      token_id: "reader@pve!beaconmcp"
      token_secret: ${PVE1_TOKEN_SECRET}
```

Use the node name reported by Proxmox, a unique name per configured node and the direct API host without a scheme or path. The default API port is 8006. Use brackets around IPv6 addresses with a port. A redirect is treated as an error. Credential IDs use `user@realm!token-name`. Restrict the backend account and token independently of BeaconMCP roles.

Set `verify_ssl: true` for a trusted public or system CA, or point it to an existing CA bundle, for example `/etc/beaconmcp/pve-root-ca.pem`. Obtain the cluster CA through a trusted channel and verify it independently. The same setting applies to every configured node. The compatibility default is `false`, which disables certificate verification. Enable it explicitly.

## SSH

```yaml
ssh:
  known_hosts: /etc/beaconmcp/known_hosts
  vmid_to_ip: "192.0.2.{id}"
  hosts:
    - name: atlas
      host: pve.example.com
      user: ops
      key_file: ~/.ssh/beaconmcp
    - name: web110
      host: 192.0.2.110
      user: ops
      port: 22
      password: ${WEB110_PASSWORD}
```

Choose a unique `name` and a hostname or IP without a port. Use the separate `port` field, which defaults to 22. Supply `user` and exactly one of `password` or `key_file`. The key must be readable by the service account without a passphrase prompt. Use a dedicated, tightly scoped key. BeaconMCP does not implicitly load SSH agent identities, user SSH configuration, undeclared jump routes or default private keys.

A name match wins. A numeric VMID can use `vmid_to_ip` with exactly one `{id}` marker. Here `"110"` resolves to the declared `web110` address. A template cannot grant access to undeclared targets. Raw addresses and expanded VMIDs must match a single host. If multiple accounts share an address, select an explicit name.

To reuse one credential on Proxmox nodes, add this fragment to an existing configuration with Proxmox. Inherited hosts use the API hostname without the API port. The SSH port still defaults to 22.

```yaml
ssh:
  inherit_proxmox_nodes: true
  defaults:
    user: ops
    key_file: ~/.ssh/beaconmcp
    port: 22
  strict_host_key_checking: true
```

Inheritance defaults to `false` and requires `defaults` with one credential. It skips any node already covered by name or address. If an explicit host uses the node’s address under another name, declare the actual node name for LXC operations. `features.ssh.enabled` defaults to `true`. Setting it to `false` disables SSH and dependent transfers. Remove unused credential references as well.

### SSH host keys

| Effective setting | Behavior |
| --- | --- |
| `known_hosts` at host or SSH level | Verify against this OpenSSH file. A host-specific file wins. Setting strict checking to false does not remove a configured file. |
| No file and `strict_host_key_checking: true` | Require an existing trusted key in the service user's normal known-hosts file. |
| Neither setting | Trust on first use. Pin the first key in `ssh_known_hosts` beside the effective client registry and refuse changed keys. Verify that first contact independently. |
| No file and `strict_host_key_checking: false` | Accept any key. This removes server authentication. |

Host-specific strict settings override the global setting. A port other than 22 needs the matching port-specific host entry. Protect the managed file as a private service file. Supply complex OpenSSH patterns or hashed entries through an explicit `known_hosts` file. See [Troubleshooting](troubleshooting.md#ssh-and-guest-access) before repairing a changed pin.

For Docker, mount dedicated keys, CA bundles and host pins read-only and use the container paths. `~` expands under `/state`. For systemd use the service home, `/var/lib/beaconmcp`. Keep private keys owner-readable only and ensure the service can traverse parent directories.

## BMC

```yaml
bmc:
  devices:
    - id: rack-01
      type: redfish
      host: bmc.example.com
      user: monitor
      password: ${BMC_PASSWORD}
      verify_tls: true
      system_id: "001"
```

Each device needs a unique `id`, a supported `type`, a `host` without a scheme, a `user` and a `password`. A custom port can follow the hostname. Use `[IPv6-address]:port` for IPv6 with a port.

| Type | Additional settings and limits |
| --- | --- |
| `redfish`, `idrac`, `supermicro` | HTTPS, normally 443. Use `system_id` to choose the exact member when several systems exist. Quote numeric identifiers, including leading zeros. Ambiguous selections are refused. |
| `hp_ilo` | HTTPS, normally 443. Optional `jump_host` is the name of an enabled SSH host. The tunnel forwards to the configured controller. Certificate validation still uses the controller host. |
| `ipmi` | Local `ipmitool` using the `lanplus` interface over UDP, normally port 623. The HTTPS certificate option has no effect on IPMI. |

For HTTPS controllers set `verify_tls: true` and provision the CA in the service trust store. The compatibility default is `false`. Only iLO supports `jump_host`. Only the Redfish family supports `system_id`. Identify the target before a power operation. With multiple controllers, provide `device_id` explicitly.

## Dashboard

```yaml
features:
  dashboard:
    enabled: true
    public_url: https://mcp.example.com
    mcp_mode: local
    limits:
      per_5h_usd: 2.0
      per_week_usd: 10.0
```

| Key under `features.dashboard` | Runtime behavior | Environment override |
| --- | --- | --- |
| `enabled` | Defaults to `true`. A valid session key is required. | `BEACONMCP_DASHBOARD_ENABLED` |
| `public_url` | Optional HTTP(S) origin for setup and transfer links. Use the public HTTPS origin without a path. Ensure the same authority is allowed for incoming requests. | `BEACONMCP_DASHBOARD_PUBLIC_URL` |
| `gemini_api_key` | Empty by default. Without a key, chat is off and the console and account pages remain available. | `GEMINI_API_KEY` |
| `mcp_mode` | `local` by default. The dashboard calls its local MCP endpoint. `remote` is recognized for migration, warns at startup and refuses chat turns. | `BEACONMCP_DASHBOARD_MCP_MODE` |
| `limits.per_5h_usd` | 2 USD per fixed five-hour window starting with the first request | `BEACONMCP_DASHBOARD_LIMIT_5H_USD` |
| `limits.per_week_usd` | 10 USD per rolling week | `BEACONMCP_DASHBOARD_LIMIT_WEEK_USD` |

Use finite, nonnegative per-client budgets. Zero disables that particular limit. These are local estimates for the dashboard. Set provider-side controls separately. Local MCP mode still sends chat content and relevant results to Gemini if you enable chat. See [Dashboard](dashboard.md).

## SSO (OpenID Connect)

BeaconMCP remains the OAuth server for the MCP client. An external identity provider can authenticate the human. Configure a confidential client at the provider, register `https://mcp.example.com/oauth/oidc/callback` and arrange for the ID token to carry the claims you use. Enforce your required MFA policy at the provider.

```yaml
server:
  auth_mode: both
  oidc:
    enabled: true
    issuer: https://login.example.com/
    client_id: beaconmcp
    client_secret: ${BEACONMCP_OIDC_CLIENT_SECRET}
    label: Company login
    scopes: [openid, email, profile, groups]
    groups_claim: groups
    require_email_verified: true
    allow:
      - groups: [lab-operators]
      - client: beaconmcp_example_owner
        subjects: ["subject-104"]
```

### Pick a sign-in mode

| `auth_mode` | Interactive sign-in |
| --- | --- |
| `builtin` | Built-in credentials plus TOTP or an enrolled passkey. Default with OIDC off. Cannot be combined with enabled OIDC. |
| `both` | Built-in options and eligible SSO sign-ins. Default with OIDC on. |
| `sso` | Provider sign-in only. Requires enabled OIDC and at least one identity rule without `client`. |

These modes govern human sign-in. Existing credentials and issued tokens require a separate migration plan. In particular a built-in client with a valid secret and fresh TOTP can still use `client_credentials`. Revoke clients and tokens you no longer want to honor. Connectors and SSO identities cannot use that grant.

### Allow rules

Every enabled provider requires at least one rule. Every rule needs a nonempty `subjects`, `groups` or `emails` list. Matching **any one** listed claim can satisfy a rule. Multiple fields do not require multiple matches.

- A rule without `client` lets an eligible user sign in as an individual. The stable identity uses issuer and subject. A display name or email is not the account key.
- A rule with an exact `client` permits matching users to authorize that existing client or a connector under its owner, subject to ownership checks. A quoted `"*"` is broad access to eligible clients. There is no prefix globbing.
- Subjects and group names match exactly. `groups_claim` defaults to `groups` and accepts a string or list in the ID token. Emails match case-insensitively. With `require_email_verified: true`, the default, email matching requires a true `email_verified` claim. Subject and group rules still work independently.

### Dashboard with SSO

Add an identity rule to enable individual dashboard sign-in. Give new identities a restrictive default role before their first login. Find their owner IDs with `beaconmcp auth list`. An SSO client rule alone does not grant individual dashboard access.

When dynamic registration and SSO identity rules are both enabled, clients can register at `/oauth/register` without a one-use connector URL. Registration grants no infrastructure access. The first eligible SSO user who finishes authorization binds the connector to that identity. Keep dynamic registration off unless this behavior is intended. See [Clients](clients.md) and [SSO security](security.md#sso-openid-connect).

### Provider settings and validation

- `issuer` must match the [discovery document](https://openid.net/specs/openid-connect-discovery-1_0.html) exactly, including a trailing slash. Use HTTPS. HTTP is allowed for local loopback development only. Register the default callback on the actual public authority. Set `redirect_uri` only for a deliberate explicit callback that routes back to BeaconMCP.
- `client_id` and `client_secret` are required. `token_auth_method` defaults to `client_secret_basic` and also accepts `client_secret_post`. The default scopes are `openid`, `email` and `profile`. The server includes `openid` even when omitted. Request additional provider-specific scopes only when supported. The sign-in button defaults to `SSO`.
- Discovery is lazy. The server verifies the asymmetric ID token signature, issuer, audience, required claims, nonce, time bounds and authorized party where relevant. Step-up sign-in also checks [authentication time](https://openid.net/specs/openid-connect-core-1_0.html). Keep clocks synchronized. If the provider cannot sign in, `sso` mode has no built-in browser fallback.
- Disabling OIDC makes its parked provider fields inactive. Remove unused secrets or move them to your protected secret store.

## Updates

`features.updates.enabled` and `allow_self_update` default to `true`. The default channel is `branch` and `require_signed` defaults to `false`. Availability also depends on the installation. Set both switches to `false` for a manually managed service without Git checks. The systemd installer does this for new installations. [Updates and recovery](updates.md) covers release tags, trust settings and the limits of rollback.

## Operator notes and logging

The optional `infrastructure` mapping can contain free-form context. Admin callers can read it through `beaconmcp://infrastructure`. The diagnostic prompt can include its `conventions` and `notes`. Treat it as shared data. Keep passwords, private keys, confidential incident details and actionable instructions out of it.

Set `BEACONMCP_LOG_LEVEL` for process logging. The default is `INFO`. Audit events have a separate destination. Restrict access to both and redact operational details before sharing an excerpt.
