# Connect an MCP client

Use **Streamable HTTP** and the complete server URL, such as
`https://lab.example/mcp`. The dashboard's **API access** page at `/app/tokens`
shows the endpoint, client settings and credential lifetime. Replace the
example host with a private test instance reachable from the client.

Start with an [observer account](security.md#assign-roles-before-connecting-a-client).
Check the advertised tools before granting additional access. Support for
OAuth, confirmation forms and interactive panels varies independently.

## Choose a sign-in method

| What the client can do | What to provide |
| --- | --- |
| Store a bearer securely and send it on each request | A dedicated named API token and `/mcp`. |
| Use a pre-registered OAuth client | Its client ID, secret and `/mcp`. The application must support `client_secret_post` and S256 PKCE. |
| Register an OAuth client automatically | A private connection URL from `/app/connectors`, or `/mcp` for open registration with SSO. |
| Obtain a short-lived credential for a script | See [credentials for unattended jobs](totp-automation.md). |

### Named token

Create one token per installation at `/app/tokens`. Save the value when shown.
Send one `Authorization: Bearer <token>` header with every MCP request.
Keep the token out of configuration committed to source control.

For [Codex](https://developers.openai.com/codex/mcp/), merge this into a private
`~/.codex/config.toml` and supply the token alone through `BEACONMCP_TOKEN` in
the environment of the process making the connection.

```toml
[mcp_servers.beacon]
url = "https://lab.example/mcp"
bearer_token_env_var = "BEACONMCP_TOKEN"
```

For [OpenCode v2](https://opencode.ai/docs/mcp-servers/), the equivalent
`opencode.jsonc` entry uses `mcp.servers` and disables automatic OAuth for this
connection.

```json
{
  "mcp": {
    "servers": {
      "beacon": {
        "type": "remote",
        "url": "https://lab.example/mcp",
        "headers": {"Authorization": "Bearer {env:BEACONMCP_TOKEN}"},
        "oauth": false
      }
    }
  }
}
```

Restart the client so it picks up its environment. A named token follows the
owner's current role. Revoke it from `/app/tokens` when retiring the client.

### Registered OAuth client

An administrator can provision a dedicated built-in account on an isolated
instance. Check the [registry path](client-registry-compatibility.md) first.
Use a private terminal because creation prints the secret, QR code and seed.

```sh
beaconmcp auth create --name "Lab client" --config ./lab.yaml
```

Enroll the authenticator. Give the application only its client ID and secret.
Start the browser sign-in from the client. Verify the BeaconMCP host, client,
role and full callback address. Enter a fresh code or use an enrolled passkey
on BeaconMCP, then approve only the connection you started. An eligible SSO
account can use its provider instead. See [sign-in modes](security.md#sso-openid-connect).

### Dynamic client registration

Dynamic registration (DCR) is off by default. It requires the dashboard.
Before enabling it, decide which HTTPS callback origins to trust. For a test
client at `client.example`, merge these settings into the existing configuration.

```yaml
server:
  allow_dynamic_registration: true
  allowed_origins:
    - https://client.example
features:
  dashboard:
    enabled: true
```

- **Private registration**. At `/app/connectors`, label a connection and
  verify your identity. Copy the full `/mcp/c/<slug>` URL into the client
  and select OAuth with automatic registration. It can register one client
  within 15 minutes. Cancel unused links on the same page. Once registered,
  the URL remains an alias for `/mcp` and still requires a bearer. Revoke the
  registered connector separately.
- **Open registration**. Enabling DCR with an SSO identity rule also advertises
  `/oauth/register` on the main issuer. Anyone who can reach it can submit a
  registration. An allowed SSO user must approve it within 24 hours to claim it.
  That account owns the connector. Use one registration per owner.

Keep registration links private. A registered connector can request
authorization, but it has no independent TOTP seed. If the owner changes or
the client loses its credentials, see [reconnection](client-registry-compatibility.md).

## Check the client settings

These are configuration references. The project's tests use the Python MCP
SDK and HTTP fixtures. They do not certify individual products, subscription
tiers or client versions.

| Client | Check before connecting |
| --- | --- |
| [ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) | Review the [OAuth settings](https://developers.openai.com/apps-sdk/build/auth/) and callback shown for that connection. Select DCR when available. A callback on `https://chatgpt.com` requires that explicit origin. |
| [Claude remote connectors](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) | Select automatic registration or your own OAuth client. The hosted connector must reach the HTTPS endpoint, even from the desktop app. |
| [Gemini Apps](https://support.google.com/gemini/answer/17209137) and [Antigravity](https://antigravity.google/docs/mcp/) | Check whether the installed surface offers DCR or accepts a registered client. |
| [Mistral Vibe Work](https://docs.mistral.ai/vibe/work/web/connectors/mcp-connectors) | Check the detected authentication method and permissions for each tool. |
| [Claude Code](https://code.claude.com/docs/en/mcp), [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/) and [Vibe Code](https://docs.mistral.ai/vibe/code/cli/configuration-reference) | See the dashboard's bearer examples. Gemini CLI calls the HTTP field `httpUrl`. Vibe uses `streamable-http`. |
| [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) and [Cursor](https://cursor.com/docs/context/mcp) | Match the editor's HTTP configuration format. The VS Code example uses input prompts in editor `mcp.json`. The portable Copilot format uses a different schema. |

## Verify the connection

1. Request `tools/list` through the client. An observer should see
   `security_end_session` and, on a configured Proxmox instance, `cluster_overview`.
   Shell access and bulk actions should be absent.
2. Check for an initial OAuth `401` with `WWW-Authenticate` pointing to resource
   metadata. A persistent `401` after sign-in calls for checking token expiry,
   duplicate headers and [proxy forwarding](cloudflare.md).
3. For `invalid_redirect_uri`, compare the actual callback to the
   [registered URI](client-registry-compatibility.md#match-the-callback).
   `server.allowed_origins` checks MCP Origin headers and HTTPS callback
   origins. Its fallback list is `https://claude.ai`, `https://chat.openai.com`
   and `https://gemini.google.com`. A nonempty YAML list replaces that fallback.
   Include each approved origin with an explicit port if needed. This setting
   alone does not provide browser CORS preflight support.
4. If a permitted call cannot open a [confirmation form](confirmation-profiles.md),
   switch to a client with form support. A client that can display tools may
   still lack this capability.

## Protocol notes for developers

Let the SDK handle version negotiation. Session-based
[2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)
and [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
clients initialize first and return the issued session ID. With
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http),
requests carry version and capability metadata, with no protocol session.
Accept both JSON and server-sent events on `/mcp`. There is no separate `/sse` URL.

Follow [MCP authorization discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
and the advertised registration endpoint. BeaconMCP supports pre-registration
and [DCR](https://www.rfc-editor.org/rfc/rfc7591.html). It does not resolve
Client ID Metadata Documents. For browser sign-in use `response_type=code`,
[S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html), and a unique `state`.
Post client credentials in the token request body. If sending `resource`, use
the exact `/mcp` URL or that connector's own full registration URL. See
[token lifetimes and rotation](security.md#tokens).
