# Client registry and reconnection

Use this guide when upgrading, moving state or recovering access. For a first
connection, see [client setup](clients.md).

## Locate the registry

Run the CLI as the service account with the same configuration, environment
and mounted paths. On a disposable instance with a private `lab.yaml`, check
the registry before changing it.

```sh
beaconmcp auth list --config ./lab.yaml
```

An explicit CLI `--clients-file` wins over `BEACONMCP_CLIENTS_FILE`, then
`server.clients_file`, then `/opt/beaconmcp/clients.json`. A stale environment
override can send a command to a different file even with `--config`.
The registry contains readable TOTP seeds. Keep it in a private directory on
a POSIX host. Writers lock an adjacent `.lock` file and replace the registry
atomically. Leave the lock file in place.

## Recover after a move or upgrade

Stop writers and take a consistent private backup of the registry, token and
dashboard databases, configuration and SSH trust records. Save the session
key separately. Follow the [migration guide](configuration-upgrade.md).
Check storage paths and ownership before starting a replacement instance.

| Situation | What to do |
| --- | --- |
| First installation | Create the first built-in owner or configure an SSO identity rule. A new registry can be initialized. |
| Previously loaded registry disappears or becomes unreadable | Restore the correct file. A process may retain names in memory, but it refuses registry writes and requests needing a current identity fail. A storage error can return `503`. |
| Registry contains a valid empty client list | Treat it as authoritative. It can cause credentials for removed clients to be pruned. Never write an empty list to clear an error. |
| OAuth token belongs to a connector and predates stored owner consent | Authorize the connector once more. Old delegated access and refresh tokens cannot establish the owner. Direct legacy credentials remain subject to the current account and role. |
| Old browser session or new session key | Sign in again. The dashboard migration from schema 7 or earlier clears old sessions. Restarting alone normally requires renewing the internal bearer. |
| Built-in record predating TOTP enrollment | Reprovision the account. Such records are ignored. A derived client legitimately has no seed of its own. |

A restored backup can bring back revoked credentials. Reconcile revocations
and role overrides before admitting clients. Keep the **owner and client IDs**
together. Connector command sessions and staged files are isolated by this
pair. Old connector staging directories are not assigned automatically.
Verify ownership offline before recovering any files. Published transfer
links are separate, temporary credentials. They stay valid until spent,
expired or lost on a process restart.

## Match the callback

New dynamic registrations keep the exact callbacks requested by the client.
The server also checks the configured HTTPS origins at authorization time.
A pre-provisioned or older client without callback metadata still relies on
the trusted-origin policy. Re-register it to pin individual callbacks.

For an HTTP loopback callback, the local port may change between sign-ins
under [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3).
BeaconMCP recognizes `127.0.0.1`, `[::1]` and `localhost`. A different host
spelling, path, encoding or query still requires a separate registration.
The token exchange must repeat the exact URI used for that authorization,
including the port. Custom desktop schemes are refused by the HTTP service.

## Revoke access

Remove an individual connector at `/app/connectors` or a named token at
`/app/tokens`. To retire a local account, verify its ID with `auth list` before
running `beaconmcp auth revoke CLIENT_ID --config ./lab.yaml`. Revoking an
owner also removes its derived clients. The server checks the registry on
the next authenticated request. Review [sessions and audit events](security.md)
for work already underway.
