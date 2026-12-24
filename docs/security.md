# Security

> Never let a model execute shell commands on infrastructure you care about without reading the
> command first.

BeaconMCP exposes tools that cause irreversible changes: `ssh_run`, `proxmox_run`, `bmc_power_off`,
`proxmox_vm_stop`, `proxmox_vm_create`, `vm_bulk_action`, and more. Models do not reliably grasp
consequences — an errant `rm -rf`, a `systemctl stop` on the wrong unit, a `pct destroy` where `pct
stop` was meant.

## Reviewing tool calls

- **Disable auto-approve** on every external MCP client (Assistant Desktop, Gemini CLI, ChatGPT
  MCP). Keep per-call approval on and refuse "always allow this tool".
- **Read the `command` argument** before approving any `ssh_run` or `proxmox_run`. The question to
  ask: if this ran against the wrong VM or host, could I recover?
- **Prefer read-only tools** for exploration (`cluster_overview`, `cluster_health`, `*_list_*`,
  `*_status`, `proxmox_get_logs`). They cannot break anything and are never gated behind a
  confirmation.

The integrated chat at `/app/chat` forces a human confirmation for every code-execution tool
(`ssh_run`, `proxmox_run`, `proxmox_write_file` and the transfer tools) and every destructive one
(`vm_bulk_action`, `proxmox_vm_stop`, snapshot rollback/delete, backup restore, `bmc_power_off`,
`bmc_power_reset`, and `beaconmcp_self_update` with `confirm=True`). Writing a guest file counts as code execution: `~/.ssh/authorized_keys` and
`/etc/cron.d/` are one hop from a shell. Skipping the modal is reserved for calls that cannot
change anything — polling by `exec_id` alone, `dry_run=True` on the snapshot tools that implement
it, and the read shape of `proxmox_vm_config`. The full list is in
[dashboard.md](dashboard.md#mandatory-confirmation-for-dangerous-tools). Read the arguments on the
confirmation card even when you're clicking through fast. No answer within 5 minutes counts as a
refusal.

Outside the chat, BeaconMCP itself asks for a confirmation on a short list of tools
(`server.confirm_tools`, see [configuration.md](configuration.md)), including guest create/config
calls that carry host-reaching keys. MCP 2026-07-28 clients get it as an `input_required`
round trip, the answer is bound to that exact call so it can't be replayed on other arguments.
Clients without form elicitation (claude.ai today) are not
asked and the tool runs; set `server.confirm_strict: true` to refuse instead. The dashboard chat and
panels are not affected by strict mode: their sessions accept the server's dialog, and the chat
card is raised for every call the server would ask about, so the human is still asked once.

The interactive panels are the one place a gated tool runs without that modal, and only for a
closed list: starting, stopping and restarting a single guest, and resizing its CPU or memory.
That is a different question from the one the modal answers — the modal exists because the model's
input is untrusted, and a panel button is a human click on a labelled control. Everything else a
panel asks for is refused outright, including any `proxmox_vm_config` key that is not sizing. The
boundary is enforced server-side, not in the frame:
[dashboard.md](dashboard.md#interactive-panels-mcp-apps).

## Tokens

A `/app/tokens` bearer grants arbitrary shell access on your Proxmox nodes for its full lifetime
(`server.named_token_ttl`, 30 days by default). Don't hand one to a client you don't fully control,
and revoke it from `/app/tokens` the moment it leaks.

`systemctl restart beaconmcp` invalidates dashboard sessions and other internal bearers, but **named
API tokens survive restarts** — they live in `server.tokens_db`. Revoke them individually from
`/app/tokens`, or delete `tokens.db` before restarting to kill all of them at once.

OAuth access tokens and refresh tokens also survive restarts. They are stored in the same
`tokens.db`, hashed with SHA-256, so the file alone does not hand out working credentials. Refresh
tokens are only issued on the `authorization_code` grant (never on `client_credentials`, which keeps
its TOTP-on-every-exchange rule). Each refresh rotates the token; replaying an already-used refresh
token revokes every access and refresh token of that sign-in (`auth.token.refresh.reuse` in the
audit log), and the client has to go through the authorization page again. The one exception is a
replay within 60 s of the rotation, which is read as the same client retrying after a network
timeout and gets the pair the first call minted. Deleting a client, or calling
`security_end_session`, drops its refresh tokens too.

**A sign-in never outlives 24 h.** Every access and refresh token of a sign-in expires 24 h after
the `authorization_code` exchange, whatever `server.refresh_token_ttl` says (it is capped at 24 h and
`0` is refused): a refresh can carry a connector up to that point but never past it, so claude.ai,
ChatGPT or Le Chat ask for your TOTP once a day. Refresh tokens persist across restarts within that
day only, and rotated-out tokens disappear with the sign-in they belonged to.

`beaconmcp auth revoke` takes effect immediately, server running or not: the server re-reads
`clients.json` when it changes on disk, and the revoked client's bearers, refresh tokens and named
API tokens are refused from its next request on.

The server and CLI must use the same client-store path on a POSIX host
(Linux, Docker, or macOS); writes use an inter-process lock and atomic
replacement. Do not remove the adjacent lock file while any process is
running. New dynamically registered clients retain and require their
registered callback URI; existing clients without URI metadata keep the
configured trusted-origin policy. Reconnect existing clients if you need
the per-registration URI check.

`security_end_session` lets a client revoke its own bearer at the end of a task, which is a cheap way
to shrink the replay window.

## TOTP

Keep the TOTP seed in an authenticator app on a device you physically control: Google Authenticator,
Authy, 1Password, Aegis, a YubiKey with OTP. Type the 6-digit code by hand into the authorization
page or the dashboard.

Do **not** generate codes programmatically with `oathtool` / `pyotp` / a shell alias, and do not
store the raw seed in a `.env`, in a secrets manager, or anywhere near the client secret. Any of
those collapses two factors into one and removes the entire point of the second one.

Unattended services (scheduled jobs, CI pipelines) sometimes genuinely need machine-held TOTP. That
case, with its required precautions, is covered separately in
[totp-automation.md](totp-automation.md). Read it end to end before deciding.

## Passkeys

A passkey (WebAuthn) replaces the **TOTP factor**, never the client secret. Both login pages keep the
same two-factor shape:

1. `client_id` + `client_secret`
2. a 6-digit code **or** a passkey assertion

That ordering is what makes a stolen passkey worthless on its own, and it is also a practical
constraint: the dashboard session encrypts the client secret so it can re-mint MCP bearers later, so
a fully usernameless login could not build a working session anyway.

Where they work:

| Page | Sign in with a passkey | Enrol a passkey |
|------|------------------------|-----------------|
| `/app/login` | Link under the 2FA step | On the post-2FA screen |
| `/oauth/authorize` | Link under the 2FA step | On the approval screen |

Credentials are stored in the dashboard database (`passkeys` table): a credential id, a **public**
key and a signature counter. Nothing secret leaves the authenticator.

Things worth knowing before you enrol:

- **Passkeys are bound to the hostname.** The relying-party ID is derived from the request host, so
  a credential registered on `beacon.example` will not work on `beacon.internal` or on a raw IP that
  differs from the one used at registration. Settle on your public hostname first. Only hosts listed
  in `server.allowed_hosts` ever reach the enrolment page (every route answers `421` otherwise), and
  `X-Forwarded-Host` is honoured only from a declared `server.trusted_proxies` peer, so a credential
  cannot be bound to a hostname you did not declare.
- **A secure context is required.** Browsers only expose the WebAuthn API over HTTPS or on loopback.
  On a plain-HTTP LAN deployment the passkey buttons are hidden and TOTP stays the only path in.
- **Keep TOTP working.** Passkeys are an alternative, not a replacement: losing every enrolled device
  must not lock you out. The authenticator seed remains the recovery path.
- **Dynamically-registered clients delegate**, exactly like TOTP: a client created through the DCR
  bootstrap is authorized by its *owner's* passkeys, so the second factor never leaves the owner.
- Registrations, revocations and passkey sign-ins are recorded in the audit log
  (`dashboard.passkey.*`, `auth.passkey.*`, and `login`/`authorize` events tagged `via=passkey`).

Passkey ceremonies are rate-limited per IP by the same limiter that guards `/app/login`. A TOTP
lockout does not block them: a passkey cannot be guessed, so it stays the owner's way in while
someone burns the client's TOTP budget.

## SSO (OpenID Connect)

With `server.oidc` on, a sign-in at your identity provider can stand in for the 6-digit code on
`/oauth/authorize`, and with an identity rule it becomes the account itself: dashboard, own
connectors, no client secret at all (setup in
[configuration.md](configuration.md#sso-openid-connect)). That moves trust to the provider:
whoever controls an account matched by an `allow` rule gets what that rule grants, so require MFA
at the provider and keep the rules narrow.

- **Deny by default.** No rule, no access. A rule names one BeaconMCP client; an account that
  matches a rule for another client is refused. `client: "*"` is the explicit exception: it covers
  every client, see below.
- **Unverified emails don't count** unless you turn `require_email_verified` off, because an
  unverified email is whatever the user typed at the provider.
- **`auth_mode: sso` closes the builtin paths for humans.** `/app/login` and `/oauth/authorize`
  refuse client secrets, TOTP codes and passkeys. `client_credentials` stays for scripts, so keep
  those clients few and their secrets in a vault.
- **SSO users are isolated from each other.** Each identity gets its own hidden client; an SSO
  account can only authorize its own connectors, never a builtin client without a matching
  `client` rule, and never a connector another SSO account already authorized.
- **Access ends with the session, not with the provider.** BeaconMCP doesn't hear about an account
  disabled at the provider. Rules are checked at every sign-in, an OAuth sign-in lasts 24 h at
  most, and a dashboard session ends at its TTL. To cut someone off now, find their client in
  `beaconmcp auth list` (kind `sso user`, with the provider subject printed under it) and run
  `beaconmcp auth revoke <client id>`: it drops their connectors and tokens too.
- **Step-up without TOTP.** For an SSO user, a new API token, a new connector URL or a self-update
  needs an authentication at the provider less than 10 minutes old, read from the id_token's
  `auth_time`, and nothing else. "Sign in again" sends `max_age=0`, so the provider must
  authenticate the person again rather than reuse its own session; an id_token without a fresh
  `auth_time` is refused. A provider that sends no `auth_time` leaves these actions refused
  (fails closed).
- **API tokens outlive the rules.** A named token an SSO user minted keeps working for its
  lifetime (`server.named_token_ttl`, forever with `0`) even after the account leaves the
  provider group. Revoking the SSO user's client (`beaconmcp auth revoke`) drops them.
- **With SSO on, the dashboard session cookie is `SameSite=Lax`**, like most panels with SSO:
  the provider sends the browser back through a cross-site redirect, which a `Strict` cookie would
  not survive. Every state-changing dashboard request still needs the CSRF token, and the cookie
  stays `HttpOnly`, `Secure` behind HTTPS and scoped to `/app`. Without SSO it stays `Strict`.
- **A connector is claimed on the click.** An open-DCR client becomes an SSO user's only when they
  click **Finish signing in**, never on the provider round trip alone.
- **The approval screen still needs a click.** A provider session that signs you in silently lands
  on the same "Finish signing in" screen as TOTP and passkeys, and nothing is issued before it.
- **TOTP and passkeys stay available**, so a provider outage never locks you out, and a TOTP lockout
  does not block SSO (an IdP login cannot be guessed).
- **The approval screen shows where the code goes.** Above "Finish signing in" it prints the
  redirect host in large type, then the full redirect URI and the client name and id. That host is
  what you check before you click.
- SSO sign-ins are audited as `auth.authorize.2fa` with `via=oidc`, the provider's `sub` and the
  rule that let them in (`rule=<client id>`, or `rule=*` for the wildcard); failures as
  `auth.authorize.fail` with an `oidc:` reason. The round trip shares the per-IP login limiter.

### Wildcard rules and dynamic registration

A `client: "*"` rule lets a matching account authorize any BeaconMCP client, including one created
after the rule was written or registered through DCR. That is what makes "register automatically"
connectors work without a client id or secret typed by hand, and it is also the trade-off: the
client identity no longer narrows anything, the SSO account and the click do.

The phishing case is a client you did not set up: someone gets a client registered, sends you an
authorize link, and your provider session signs you in silently. With an exact rule that client
would get no SSO button; with a wildcard it does, and the only thing standing between it and a
token is the approval screen. What limits it:

- Without an identity rule, DCR is not open on the main issuer (`/oauth/register` answers 403).
  Registration only goes through a single-use bootstrap slug minted by a signed-in dashboard user.
  With an identity rule and `allow_dynamic_registration`, anyone can register, but such a client
  has no TOTP or passkey path: only an SSO identity can authorize it, and it then belongs to that
  account. Either way the proposed `redirect_uris` must already be on the trusted-origin allowlist
  (`server.allowed_origins`), so a code can only be sent to an origin you listed.
- The approval screen always needs a click, and it puts the redirect host first. Don't finish an
  authorization you didn't start, or one whose host you don't recognize.
- Scope the wildcard to an admin-only group that your provider grants with fresh MFA, and watch the
  audit log for `rule=*` on clients you don't know.

If you can't accept that, keep exact rules: a DCR client is still covered by its owner's rule.

Manage enrolled credentials from `/app/tokens`, or drop them all for a client with:

```sql
DELETE FROM passkeys WHERE client_id = 'beaconmcp_...';
```

## Audit trail

`server.audit_log` records tool calls, dashboard logins, OAuth authorizations and client revocations
as JSON lines, in a file created owner-only (0600). It's the first place to look after something
unexpected happens. See [configuration.md](configuration.md#server).
