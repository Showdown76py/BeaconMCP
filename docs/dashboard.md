# BeaconMCP dashboard

Open `/app/overview` on your BeaconMCP server. You can check equipment, investigate a task, set up a
client and review server policy without a Gemini key. The optional **Assistant** adds conversations and
interactive panels.

See [screenshots and example journeys](dashboard-demo/README.md) or the
[design system](design-system.md).

| I need to… | Open | What to check first |
|---|---|---|
| Find a guest or check physical power | **Overview** · `/app/overview` | Last refresh, missing nodes, guest ID |
| Find out whether an operation finished | **Operations** · `/app/operations` | Node, start time and Proxmox task ID (UPID) |
| Ask about infrastructure | **Assistant** · `/app/chat` | Account role and what will go to Gemini |
| Explain a spending limit | **Usage & cost** · `/app/usage` | Active window and recorded spend |
| Configure a client, token or passkey | **API access** · `/app/tokens` | Server URL and client authentication method |
| Manage dynamic OAuth registration | **Connectors** · `/app/connectors` | Pending links and registered clients |
| Review permissions or an update | **Settings** · `/app/settings` | Signed-in identity, role and server policy |

Assistant and Connectors appear only when configured. On a phone, open **Menu** to switch pages. With a
keyboard, use **Skip to content** to bypass navigation. Escape closes the mobile menu and returns focus
to its button. **Theme** offers System, Light and Dark.

## Enabling

The HTTP dashboard is enabled by default. Follow the [installation guide](installation.md) to create a
stable `BEACONMCP_SESSION_KEY` (32 random bytes encoded in Base64) or configure `server.session_key`.
Keep it private and available across restarts. Serve remote users over HTTPS. Behind a proxy, allow the
public hostname, preserve the public host and scheme and trust forwarded headers only from your proxy.
See [configuration](configuration.md) and [security](security.md).

Merge this fragment into an existing configuration with an inventory. Replace `https://lab.example` with
the public origin. Omit `public_url` to use the request origin. Keep credentials, paths such as `/mcp`,
queries and fragments out of that value.

```yaml
features:
  dashboard:
    enabled: true
    public_url: https://lab.example
    mcp_mode: local
    limits:
      per_5h_usd: 2.0
      per_week_usd: 10.0
```

Run `beaconmcp validate-config --config ./beaconmcp.yaml` in the service environment. Review the
warnings as well as the exit status, then restart the service. Validation alone cannot establish that
the address is reachable or credentials work. Environment overrides include
`BEACONMCP_DASHBOARD_PUBLIC_URL` and `BEACONMCP_DASHBOARD_MCP_MODE`. Use `local` for the assistant. The
configuration parser recognizes `remote` but the assistant cannot use it.

To remove the dashboard, first disable `server.allow_dynamic_registration`, then set
`features.dashboard.enabled: false` or `BEACONMCP_DASHBOARD_ENABLED=false` and restart. OAuth
authorization can still run independently of the dashboard.

## Sign in and renew access

Open `/app/login`. With at least one configured Proxmox node, SSH host or management controller, the
default destination is Overview. Opening a supported page directly, such as Operations or Settings,
returns you there after sign-in. An embedded installation with no inventory defaults to Assistant if
configured, otherwise API access.

- **Built-in sign-in.** Enter the client ID and secret for your account, then a six-digit authenticator
  code. If enrolled, choose **Use a registered passkey** at the verification step. On the success
  screen, check the account and select **Open BeaconMCP**. A connector’s credentials cannot sign you in
  here. Administrators can issue an account with
  `beaconmcp auth create --name "Dashboard" --config ./beaconmcp.yaml` on the server. Protect the
  resulting secret and authenticator setup code.
- **Single sign-on (SSO).** Follow **Continue with** and the provider name. The provider handles
  sign-in. BeaconMCP checks the configured identity rules. The provider determines which verification
  steps you see.
- **Fresh verification.** Creating a token or private registration link and applying an update require
  a new authenticator code or an SSO sign-in time reported by the provider within the last ten minutes.
  Each code works once. Wait for the next one after signing in. If the provider omits `auth_time`,
  signing in again may still leave the action unavailable.

The browser session lasts up to 90 days. Its internal tool credential lasts 24 hours and may need
renewal after a service restart. At `/app/refresh`, enter a fresh authenticator code or follow the SSO
redirect. **Settings** shows both expiry times in server time. **Sign out** ends this browser session
and its internal credential. Named tokens, other sessions and the provider’s own session have separate
lifetimes.

## Passkeys

For a built-in account, open **API access → Passkeys → Add passkey**, choose a recognizable device name
and select **Register passkey**. Complete the browser prompt on a supported secure origin, normally
HTTPS or localhost. Return to the list to verify the entry. You can keep up to ten credentials per
account and remove a lost device there. Keep your authenticator available for renewal and sensitive
actions.

A cancelled browser prompt creates no usable sign-in on its own. If the result is unclear, refresh the
list before trying again. An SSO session cannot enroll a local passkey.

## Inspect infrastructure without an assistant

**Overview** loads a snapshot of the configured Proxmox nodes, guests and storage. Use **Refresh**
before relying on an old reading. If a refresh fails, the last successful data can remain on screen.
Check the timestamp and notice. Totals cover the guests that reported. Missing measurements are unknown,
and a shared pool can appear on several nodes.

1. Find a guest by name or ID. Narrow the results by node and state. Open the guest and use
   **Check again** to check its current state.
2. For a physical machine, find its management controller and select **Check power**. This reads power
   state on demand.
3. Under **SSH hosts**, inspect the configured host key policy. The server can use a specified
   known-hosts file, the service account’s known hosts or trust on first use. A warning identifies
   disabled verification. Verify host keys through a trusted channel before adding or replacing them.
   Opening Overview makes no SSH connection.
4. If equipment is missing, expand **Diagnose missing equipment**. Check API reachability, certificate
   trust and inventory permissions. The administrator’s live check, `beaconmcp doctor`, contacts
   configured targets, runs `echo OK` over SSH and can pin a new host key on first use. Use it only with
   permission.

### Recover from an interrupted operation

A submitted operation can still be running after the browser loses its connection.
**Check the existing task before retrying.**

1. Open **Operations**. The recent list contains up to 20 Proxmox tasks per node. Search by task, ID or
   node. Use **Pending or running** to find active work, or **Needs attention** to investigate failures,
   warnings and unknown outcomes.
2. If you have the UPID, expand **Look up a task by UPID**, choose the matching node and enter the full
   identifier. From an assistant result, **Check task on …** can fill these fields for you. Verify both
   values, then select **Check task**.
3. Use **Check again** to read the same task. A UPID acknowledges submission. Wait for a terminal
   outcome, then confirm the current guest state. If the task is missing or unknown, compare the time
   and node with Proxmox history and logs. Check each guest of a batch separately.

These checks never repeat a submitted operation. With administrator access and configured SSH hosts,
**SSH sessions** lists sessions for the current client. It provides no terminal.

## Connect an MCP client

Open **API access → Connect a client**. Under **By client**, pick the application and choose
**Show guide**. **By method** groups the alternatives by authentication mechanism. Confirm support in
your installed client and protect credentials in its secret store or a private environment variable. The
examples use placeholders. See [client setup](clients.md).

### Bearer tokens

1. Choose **New token**. Give it a distinct name, for example `Laptop editor`. Complete fresh
   verification and choose **Create token**.
2. **Save the token now.** Use **Copy token**, or **Show token** for manual selection, then **Done**.
   The list retains a prefix for identification. If you lose the token, revoke it and issue a
   replacement.
3. Configure the client with the displayed MCP URL and bearer authentication. Verify the tool list. To
   retire a credential, match its name and prefix, expand **Revoke**, confirm the exact token and check
   the refreshed list.

Each account can have three active named tokens. The default lifetime is 30 days and tokens survive
ordinary restarts. `server.named_token_ttl` or `BEACONMCP_NAMED_TOKEN_TTL` sets the lifetime in seconds.
Zero leaves tokens valid until revoked. A bearer carries the owner’s permissions. Revoke a leaked token
immediately.

### Connectors and OAuth consent

Dynamic client registration requires `server.allow_dynamic_registration: true` and the dashboard. For a
private registration, open **Connectors**, enter a name, complete fresh verification and select
**Create link**. Paste the entire private URL ending in `/mcp/c/<slug>` into one trusted client. The
link permits one registration within 15 minutes. Keep it private even after setup. An account can have
up to 50 pending links.

Where open registration with SSO is enabled, eligible clients can use the regular `/mcp` URL instead.
OAuth clients need S256 PKCE and an allowed callback URL, either trusted HTTPS or loopback HTTP.
Registration alone grants no tool access.

At `/oauth/authorize`, verify the client and callback before signing in. Read the client ID, permissions
and deadline on the consent screen. Choose **Allow access** only for the expected request or **Deny** to
decline it. Both choices can return you to the client. If the destination is unfamiliar, close the tab.
The review expires after ten minutes and can be used once. Any passkey you already registered remains on
the account even if you decline.

If the client loses its connection, use **Refresh lists**. Cancel an unused link under
**Pending links**. For a completed registration, revoke the specific client under
**Registered clients**. Revocation invalidates its tokens and reconnecting requires a new registration.

## Assistant

Set `GEMINI_API_KEY` in the service environment or configure `features.dashboard.gemini_api_key`, then
restart. **Usage & cost** reports whether a key is configured. Model requests can include your message,
conversation history, tool output and reviewed panel context. Consider whether infrastructure details
may leave your environment. Keep secrets out of prompts and logs.

Try “Which guests on this node are stopped? Only read inventory.” A starter fills the composer for
review. In **Assistant settings**, choose a model and thinking effort. The default selection is
`gemini-3.6-flash` with low effort. The other configured choices are `gemini-3.5-flash-lite` and
`gemini-3.1-pro-preview`. Availability depends on your provider account. Higher effort may add cost and
delay. **Allow Google Search for the next message** is off by default. Queries may disclose
infrastructure details and incur extra fees.

Open **History** to find, rename or delete a conversation. Unsent drafts stay in memory while switching
conversations in the same page. Deleting a conversation leaves recorded usage and submitted tasks
intact. **Stop reply** interrupts the stream. It cannot undo a dispatched tool. If the outcome is
uncertain, [check the existing task](#recover-from-an-interrupted-operation).

### How a request reaches MCP

The browser streams replies from BeaconMCP. For each turn the
[MCP bridge](../src/beaconmcp/dashboard/mcp_bridge.py) opens a Streamable HTTP session to the local
`/mcp` endpoint with your internal credential. The server lists the tools available to that session,
sends their declarations to Gemini and handles calls and approvals itself. Gemini receives tool results.
The browser and embedded panels do not need the internal bearer. If initialization fails, check sign-in,
permissions and local access to the MCP endpoint before changing the external client URL.

## Mandatory confirmation for dangerous tools

Tool output, logs, configuration files and search results can contain untrusted instructions. Before
selecting **Approve once**, read the tool name, target, impact and complete arguments. For a shell
command, check the exact command and host. **Reject** or press Escape if the action is unexpected.
Missing or expired approval does not authorize execution. A rejection applies to the pending call only.

The assistant combines its own approval rules with the server’s
[confirmation policy](confirmation-profiles.md). Examples include starting shell commands, guest file
transfers, stopping or restarting a guest, rolling back a snapshot, writing VM configuration and
applying an update. Reading task status, polling an existing command or retrieving configuration has a
different effect. Some mutations can run without a dialog. See the
[argument-specific checks](../src/beaconmcp/dashboard/chat.py) and **Settings → Server policy**.

A confirmation cannot grant additional infrastructure permissions. The assistant’s extra checks apply to
model requests in this dashboard. Configure per-call review in external clients separately. With
`server.confirm_strict` off, a client that cannot display a dialog can run some sensitive requests
without a prompt. Strict mode refuses requests requiring confirmation when a response cannot be
collected.

## Interactive panels (MCP Apps)

Ask the assistant to show the cluster, a guest or its logs. The corresponding tools are
`cluster_overview_interactive`, `proxmox_vm_panel` and `proxmox_logs_panel`. **Expand** opens more
space. **Collapse** returns to the conversation. **Close** releases the panel. In history,
**Open live panel** retrieves current data. Treat any saved conversation text as historical.

- **Cluster.** Check missing nodes before comparing guests or summing storage. Open the exact guest to
  inspect it.
- **Guest.** Review the node, ID and current state before a start, restart or graceful stop. A
  permitted sizing change shows the proposed values. Check the saved configuration after submission.
  Some changes take effect after restart. Follow a returned UPID with **Check status**.
- **Logs.** Confirm the source and time range. Severity inferred from text is only a hint. Look up a
  task’s actual result before taking action.

The dashboard accepts only bundled panel resources. Each runs in a scripts-only sandbox with a content
security policy. The host checks the sending frame. Calls pass through the authenticated, CSRF-protected
dashboard relay and the server’s role and confirmation checks. The
[relay policy](../src/beaconmcp/dashboard/chat.py) permits specific reads, individual guest lifecycle
requests without force and tightly limited sizing arguments. It refuses calls requiring a server
confirmation. A panel cannot invoke an arbitrary shell command. Other MCP hosts set their own policies.

A panel’s request to the assistant can fill an empty draft for you to edit and send. It never submits
that message automatically. Use **Review panel context** to inspect up to eight pending context entries
before your next message, or **Remove** to exclude them. Without a compatible host, live controls are
unavailable.

## Usage limits and cost

**Usage & cost** shows estimated Gemini spending for the signed-in account. The default five-hour window
starts with the first recorded turn after the previous window closes and allows $2. The $10 weekly limit
covers a rolling seven days. The estimate uses [local rates](../src/beaconmcp/dashboard/usage.py) and
excludes provider discounts and search charges. Check your provider’s billing records for actual
charges.

Change `features.dashboard.limits.per_5h_usd` and `features.dashboard.limits.per_week_usd` in the
[configuration fragment](#enabling), or use `BEACONMCP_DASHBOARD_LIMIT_5H_USD` and
`BEACONMCP_DASHBOARD_LIMIT_WEEK_USD`. Zero disables the corresponding cap. In-flight requests can take
recorded spending above a limit. When blocked, inspect both windows before retrying. You can still
inspect infrastructure directly.

## Settings and maintenance

Check **Settings → Session** for your effective infrastructure role. With `server.access` omitted,
existing accounts retain administrator access. To limit access, configure `server.access.default_role`
and exact account IDs under `server.access.clients`. Named tokens follow the account. A connector may
need new consent after a role increase.

| Role | Infrastructure access |
|---|---|
| `observer` | Selected inventory, health and task status reads |
| `operator` | Observer access plus individual guest start, restart and graceful stop |
| `admin` | All configured tools and server maintenance, subject to server policy |

**Server policy** shows the confirmation profile, capabilities and certificate warnings. A configured
`server.confirm_tools` list replaces the profile’s selection. To change policy, edit the active server
configuration, validate it and restart the service.

**Updates** is available to administrators when update checks are enabled. Choose **Check for updates**
to inspect the running revision, checkout and target. Before applying anything, read the
[update and rollback guide](updates.md), back up configuration and state, and resolve any local changes
or signature warnings. If self-update is enabled and eligible, choose **Review and apply**, compare the
exact revisions again and complete fresh verification. If the server is busy, approval expires after
five minutes in the queue. An SSO session still needs recent provider authentication when the work
starts. Signing out cannot stop an update already in progress. A restart can interrupt open sessions.
Reconnect and verify the running revision before declaring success.

## Stored data

The default dashboard database is `/opt/beaconmcp/dashboard.db`. Override it with
`BEACONMCP_DASHBOARD_DB`. SQLite holds sessions, passkey records, registration state, conversations,
tool records and usage. The browser has an HttpOnly session cookie. The database holds a digest of its
identifier and encrypts the stored built-in secret and internal bearer using the session key. Other
data, including conversation text, can be readable in the database.

Named and OAuth tokens use a separate SQLite store, by default `tokens.db` next to
`server.clients_file`. Override it with `server.tokens_db` or `BEACONMCP_TOKENS_DB`. Treat the
configuration, key, client registry, databases, SQLite side files and backups as sensitive. Use a
consistent SQLite backup. Older session migrations can require a new sign-in.

## Keyboard and browser support

With JavaScript disabled, basic sign-in, authenticator renewal, OAuth consent and credential forms
remain available. Use the disclosure to copy a newly issued value manually. Enable JavaScript for live
measurements and refresh, passkey ceremonies, update checks, the assistant and interactive panels. If a
live view fails, check sign-in and the visible error before retrying. See
[troubleshooting](troubleshooting.md) and
[tested interactions and limits](design-system.md#verification).
