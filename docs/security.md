# Security

Start with an observer account on a test instance. Keep the service, its backups and
its [configuration](configuration.md) as private as the machines it can administer.
An admin can run commands, replace guest files and interrupt workloads.

## Assign roles before connecting a client

**Omitting `server.access` gives every authenticated owner admin access.**
To restrict access, merge this fragment into the existing `server` section. Replace
the example IDs with owner IDs from `beaconmcp auth list` using the service's
configuration. Validate the file and restart the service after changing roles.

```yaml
server:
  access:
    default_role: observer
    clients:
      beaconmcp_example_ops: operator
      beaconmcp_example_admin: admin
  confirm_profile: extended
  confirm_strict: true
```

| Role | Infrastructure access |
| --- | --- |
| `observer` | Cluster, node, guest, storage, task and BMC status, selected panels and `security_end_session`. Inventory details can still be sensitive. |
| `operator` | Observer access plus `proxmox_vm_start`, `proxmox_vm_stop` and `proxmox_vm_restart` for one guest. Stop accepts only a graceful shutdown. Omit `force` or send the JSON boolean `false`. |
| `admin` | All configured tools, including shell, transfers, bulk actions, BMC power controls and updates when enabled. |

The [role checks](../src/beaconmcp/access.py) apply to tool discovery and execution.
Roles cover the configured inventory as a whole. Separate instances and upstream
credentials if users need different sets of machines. A connector inherits its
owner's role. Giving a connector ID a separate entry cannot narrow that role.
Users can still manage their own credentials in the dashboard.

## Reviewing tool calls

Check the owner, destination, node, guest or device ID, operation and arguments.
Read the entire command and confirm what an overwrite, hard stop or rollback
would discard. If a summary hides part of the call, inspect the original request
before approving. Treat logs, files and model suggestions as untrusted input.

Keep approval enabled in the client. The default server profile covers selected
operations and `confirm_strict` defaults to `false`. A client without form support
can therefore run many calls without a dialog. Even strict mode relies on the
client to ask a person. See [confirmation profiles](confirmation-profiles.md)
for exact coverage, chat and panel behavior.

## TOTP

Store the enrollment QR code or seed like a password. Keep the authenticator
separate from the client secret. Enter six digits on BeaconMCP's sign-in page,
never in a chat. A successful time step is spent across that owner and their
connectors, including after a restart. Wait for a new code if you just signed in.

BeaconMCP checks the current 30-second step and adjacent steps. Five wrong
codes for one owner from the same IP trigger a five-minute lockout. Ten
failures across sources also block unfamiliar IPs. A source that recently
passed verification keeps its own five-attempt limit. Reusing an accepted
step adds no strike. Lockouts are process-local. See [unattended jobs](totp-automation.md).

## Passkeys

For a built-in dashboard account, first supply the client ID and secret. Then
use TOTP or an enrolled passkey. For browser OAuth, the application presents
its secret at token exchange. The browser asks for the owner's second factor
and shows the consent page.

Enroll after built-in verification and manage passkeys at `/app/tokens`.
[WebAuthn](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API)
requires a secure context. Choose the HTTPS hostname before enrollment.
BeaconMCP derives the relying-party ID from the host. A hostname change can
require a new credential. Keep TOTP for recovery and for creating a named
token or connector URL and approving a dashboard update.

## SSO (OpenID Connect)

Require MFA at the identity provider. Use the exact issuer, including its
trailing slash, as specified by [OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation).
Register `/oauth/oidc/callback` on the public HTTPS origin unless you override
the redirect URI. Keep email verification enabled when matching email claims.

- An allow rule without `client` grants a matching identity its own account.
  Use its local ID from `beaconmcp auth list` for role overrides.
- A rule naming a built-in client lets a match authorize that client or a
  connector it owns. `client: "*"` broadens this to other eligible clients.
  Prefer exact rules. Check the redirect URI, role and client before consenting.
- `auth_mode: both` permits built-in sign-in alongside OIDC. `sso` requires an
  identity rule and closes built-in browser sign-in. Existing built-in script
  clients can still use `client_credentials`. Revoke any you no longer need.
- With identity rules and dynamic registration enabled, the main issuer accepts
  [new registrations](clients.md). Only an allowed SSO identity can claim one
  by approving it. Registration alone grants no tools.

For SSO users, issuing a token or connector URL and approving a dashboard
update require an [`auth_time`](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)
less than ten minutes old. Sign in again if prompted. Without that claim these
actions stay blocked. Disabling an account upstream does not revoke local
sessions or tokens. Revoke the local account too and remove its sign-in rule
or provider access to prevent a new sign-in.

## Tokens

| Credential | Lifetime and recovery |
| --- | --- |
| OAuth authorization code | One use within 60 seconds of consent. The review ticket lasts ten minutes. Restart the flow after a server restart. |
| OAuth access and refresh tokens | Both expire within 24 hours of the code exchange. The refresh idle limit is `server.refresh_token_ttl`, 1–86,400 seconds, default 86,400. |
| Script grant | `client_credentials` issues one 24-hour access token for a built-in client with a fresh TOTP. It never issues a refresh token. |
| Named API token | Up to three active tokens per owner at `/app/tokens`. `server.named_token_ttl` defaults to 30 days. Zero keeps tokens valid until revoked. |

Store a rotated refresh token before the next request. Serialize refreshes.
A retry within 60 seconds can return the same pair on the issuing process.
Reuse outside that window, after a restart or on another worker can revoke
the whole sign-in. See [refresh token rotation](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).

A browser OAuth grant records the owner and approved role. If either changes
before the code exchange, start over. After issuance, a downgrade limits
access. A change of owner or promotion above the role approved at sign-in
requires fresh consent.
Named tokens and script credentials follow the owner's current role. Review
them before promoting anyone. See [upgrade and reconnection](client-registry-compatibility.md).

## Session and file storage

- `server.clients_file` contains hashed client secrets and readable TOTP seeds.
  The token database stores digests of named and OAuth tokens. These credentials
  survive restarts. Protect both stores, SQLite side files and backups.
- The dashboard stores a digest of a random browser cookie. The cookie lasts
  up to 90 days, is `HttpOnly`, scoped to `/app` and marked `Secure` over HTTPS.
  It uses `SameSite=Lax` for dashboard SSO and `Strict` otherwise. Dashboard
  forms also use CSRF protection.
- The dashboard database encrypts the session's client secret and MCP bearer
  with a 32-byte key (`BEACONMCP_SESSION_KEY`, base64). Keep that key separate
  from database backups. Conversation history, passkey public keys and
  registration data also live in that database. Protect the whole file.
- The internal bearer lasts at most 24 hours and the server forgets it on
  restart. Renew with TOTP or return through SSO. Changing the key requires
  a full sign-in. The dashboard cannot start without a valid key.
  Use one process for browser flows, approvals,
  internal bearers, running commands and temporary links.

## Network and infrastructure trust

Use [HTTPS](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
outside loopback. Restrict direct access to the listener. Specify allowed
hosts, trusted proxies and client origins. Keep `/metrics` and `/health` private.
Neither requires a bearer. See [proxy configuration](cloudflare.md).

- Set `proxmox.verify_ssl` to `true` or a trusted CA bundle path and enable
  `verify_tls` on each Redfish or iLO device. Both settings default to `false`.
  Use names covered by the certificates. IPMI uses a different transport.
- Pin SSH host keys with `ssh.known_hosts`. An explicit file takes precedence.
  Otherwise `strict_host_key_checking: true` uses the service account's
  `~/.ssh/known_hosts`, an omitted setting trusts the first key and rejects
  changes, and `false` accepts any key. Verify first-use keys independently.
  Keep the managed `ssh_known_hosts` file private and free of symlinks.
- Configure the SSH destination and exactly one credential per host. Use a
  password or a private key the service can read without a passphrase.
  Protect the key file. SSH connections, including iLO jumps, ignore local
  OpenSSH configuration, agent identities and default private keys.
- A transfer URL authorizes whoever holds it to read or write the indicated
  file once. Revoking the issuing bearer does not retract a published link.
  Keep URLs out of logs, chat transcripts and support reports.

## Audit trail

Check `server.audit_log` for JSON events such as `tool.call`,
`auth.authorize.ok` and `auth.token.refresh.reuse`. Restrict access and verify
collection. The file is best effort. If it cannot be opened, check stderr.
Avoid sending raw requests, cookies, callback queries or credentials to a log
collector.

For a lost device, revoke its named token or connector in the dashboard.
`security_end_session` revokes the calling bearer and its OAuth family where
applicable. Signing out of the dashboard ends that browser session.
For an exposed owner credential, revoke the [registry entry](client-registry-compatibility.md)
and review its connectors, recent jobs and upstream state. Revocation cannot
undo a command that has already started.
