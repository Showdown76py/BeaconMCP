# Run BeaconMCP behind Cloudflare

Use an isolated hostname for testing. Keep the listener private, require
HTTPS at the edge and restrict who can reach the origin. BeaconMCP still
authenticates MCP requests even when Cloudflare Access is enabled.

## Choose the origin connection

- **Cloudflare Tunnel on the same host** can forward to a loopback listener
  such as `http://127.0.0.1:8420`. If the origin hop crosses a network,
  terminate TLS at an origin proxy. Match the expected hostname and trust
  the correct CA using the [Tunnel origin settings](https://developers.cloudflare.com/tunnel/reference/origin-parameters/).
  Keep certificate verification enabled.
- **Proxied DNS to an HTTPS origin** requires a TLS terminator in front of
  BeaconMCP. Use [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)
  with a valid certificate and restrict inbound origin traffic to the intended
  proxy path. A forwarded scheme header alone provides no encryption.

## Configure a same-host tunnel

This fragment assumes `cloudflared` connects from `127.0.0.1` and preserves
`Host: lab.example`. Merge it into the existing [configuration](configuration.md).
Use the hostname and port seen on each hop. Keep the loopback host entry
for local dashboard MCP requests.

```yaml
server:
  host: 127.0.0.1
  port: 8420
  allowed_hosts:
    - lab.example
    - "127.0.0.1:8420"
  trusted_proxies:
    - 127.0.0.1
features:
  dashboard:
    public_url: https://lab.example
```

If the connector runs in another container, loopback refers to that container.
Use a private network and trust the actual connecting proxy address. The
`cloudflare` shorthand expands to a bundled snapshot of edge networks. It
does not identify a local tunnel process. Check [Cloudflare's published ranges](https://www.cloudflare.com/ips/)
when an edge connects directly.

Set the proxy to overwrite forwarded host and scheme values. Preserve the
validated [forwarding chain](https://developers.cloudflare.com/fundamentals/reference/http-headers/)
for the visitor IP. Review the [client origins](clients.md#verify-the-connection)
separately. Validate and restart before signing in.

- `Host` and a trusted `X-Forwarded-Host` must both pass `allowed_hosts`.
  Only `/health` skips the host check. The OAuth issuer follows the effective
  request host and scheme. `public_url` alone cannot repair discovery.
- BeaconMCP trusts `X-Forwarded-Host` and `X-Forwarded-For` only from configured
  peers. It takes the final forwarded host and walks the address chain
  right to left to find the first untrusted IP.
- `X-Forwarded-Proto` is also accepted from non-global peers and, for
  compatibility, from any peer when the proxy list is empty. Set it to the
  actual external scheme and prevent direct access to the listener.

## Preserve authentication and streaming

Route `/mcp`, connector aliases under `/mcp/c/`, discovery under `/.well-known/`
and the necessary `/oauth/` endpoints together. Include `/app/` for dashboard
users and `/transfers/` only if needed. Keep `/metrics` and `/health` private.
Redact authorization headers, cookies, query strings, registration paths
and transfer URLs at every proxy.

If using Access, verify the client can complete its checks during discovery,
registration and token exchange as well as MCP calls. For managed clients
that can send additional headers, [Access service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)
use `CF-Access-Client-Id` and `CF-Access-Client-Secret`. Reserve `Authorization`
for the BeaconMCP bearer. Keep service tokens out of browser code. If a
client cannot meet both policies, use a different approved connection path.

[Bypass caching](https://developers.cloudflare.com/cache/how-to/cache-rules/settings/)
for authenticated and dynamic routes. Forward MCP headers, `WWW-Authenticate`,
JSON and [`text/event-stream` responses](https://developers.cloudflare.com/tunnel/troubleshooting/)
unchanged. Check intermediary timeouts and buffering if progress arrives
only at the end of a tool call.

## Verify the test route

Use a test client without credentials first. Compare the same checks at the
isolated origin and through the test proxy. Use the external hostname for
the proxied checks.

| Observation | Next check |
| --- | --- |
| `GET /.well-known/oauth-protected-resource/mcp` returns JSON | Expect `resource` to equal `https://lab.example/mcp` and the issuer to be `https://lab.example`. Check the same issuer in `/.well-known/oauth-authorization-server`. |
| Initial `POST /mcp` returns `401` | Expected without a bearer. Look for `WWW-Authenticate` with `resource_metadata`. A `cf-ray` hint alone cannot identify the cause. |
| Repeated `401` after sign-in | Check expiry, the exact issuer, and whether a single bearer header reaches the origin. Log only its presence. |
| HTML or a redirect instead of MCP data | Check Access and the [challenge response header](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/). Use [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) to identify any matching rule before making a narrow adjustment. |
| `421` or an unexpected issuer | Compare both host values, the port and scheme, and the direct peer against the configured lists. |

Finish with an observer sign-in and `tools/list`. Keep WAF and rate limits
in place during verification. The local test suite exercises forwarding
and diagnostics with synthetic headers. A specific Cloudflare policy still
needs its own staging check.
