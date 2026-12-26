# Troubleshoot BeaconMCP

Start with the failing operation, its time, the client ID and any task or command handle. Keep the details in a private incident record. **If a write timed out, check what happened before trying again.** A lost response can follow a successful remote change.

## Find the failing layer

Run the checks under the same account, working directory and configuration as the service. In a Python environment, activate the correct virtual environment first. On the packaged systemd installation, run the wrapper from a root terminal.

```sh
beaconmcp validate-config
beaconmcp check-startup
beaconmcp auth list
curl --noproxy '*' -fsS http://127.0.0.1:8420/health
curl --noproxy '*' -fsS http://127.0.0.1:8420/.well-known/oauth-protected-resource/mcp
```

For the supplied Compose service, use the following equivalents in the checkout. The first two commands also work if the service never started.

```sh
docker compose run --rm --no-deps beaconmcp validate-config
docker compose run --rm --no-deps beaconmcp check-startup
docker compose ps
docker compose exec -T beaconmcp beaconmcp auth list
```

| Result | Next check |
| --- | --- |
| Configuration fails | Fix the named field or missing variable in the selected files. [Review migration changes](configuration-upgrade.md). |
| Validation passes but startup fails | Read the validation warnings. Verify the dashboard key, registry format, installed dependencies and import paths. Use `python -m pip check` inside the correct Python environment. |
| Startup check passes but the daemon fails | The probe uses scratch databases and binds no port. Check real storage ownership, SQLite sidecars, service isolation, occupied port, bind address and effective environment. |
| Health fails locally | Check the service status and actual listening port. The expected body is `{"status":"ok","server":"beaconmcp"}`. Access through a remote proxy is a separate test. |
| Health works but discovery fails | `/health` skips the Host allowlist. Check the actual `Host` and the trusted forwarded host. |
| Discovery works but operations fail | Inspect the caller’s role, confirmation support and backend access. Run the live checks only with permission to contact the declared systems. |

For local logs on Linux use `systemctl status beaconmcp --no-pager` and `journalctl -u beaconmcp -n 100 --no-pager`. For Compose use `docker compose logs --tail 100 beaconmcp`. Inspect logs locally. Never share unfiltered output, environment dumps, QR codes, OAuth URLs, transfer links, client secrets, private keys or raw databases.

`beaconmcp doctor` performs **live** Proxmox version, SSH echo and controller power-status checks. It can record a first-use SSH key. It reports warnings separately and exits with status 1 when a check fails. A successful echo does not establish access to SFTP, `pct` or the guest agent.

## Proxy and OAuth

| Symptom | Check |
| --- | --- |
| HTTP 421 | Add the actual authority to `server.allowed_hosts`. A bare hostname and the same hostname with a port are different entries. `host:*` requires a port. Allow the public host and the host used by local MCP calls. |
| Browser origin rejected | Verify the exact scheme, hostname and port in `server.allowed_origins`. This allowlist also constrains HTTPS OAuth callbacks. It does not configure general CORS preflights. |
| Discovery reports HTTP or the backend hostname | Compare the local and public responses. Inspect the direct proxy IP, forwarded host and scheme. Set the public host explicitly at the trusted edge and overwrite incoming forwarding headers. Keep the backend private. |
| First `/mcp` request returns 401 | This can be normal bearer discovery. Inspect the protected resource metadata. Persistent 401s after sign-in warrant checks for expired or revoked credentials, a changed owner or role, the registry and authorization header forwarding. |
| HTTP 403 at `/oauth/register` | Open registration requires dynamic registration and SSO identity rules. Otherwise provision a built-in client or use an eligible one-time connector URL. Enabling dynamic registration alone does not open this endpoint. |
| `invalid_client` or `unauthorized_client` | Check the credential pair against the correct registry and grant. Connectors and SSO identities cannot use `client_credentials`. After recreating a client, update the configured ID and any role mapping. |
| `invalid_target` | Use the resource advertised for that client. The normal resource is the public origin plus `/mcp`. A connector-specific URL belongs to that connector. Match host, scheme, port and path exactly. |
| Callback rejected or `invalid_grant` | Check the registered redirect URI, PKCE verifier and unexpired one-time code. Exchange the code using the exact URI from authorization. For a failed refresh, use the newest rotated token or start a fresh sign-in. |
| Many users hit HTTP 429 together | Configure the immediate proxy or tunnel in `trusted_proxies` and make it supply a clean client address chain. Wait for the rate-limit window to clear. |
| HTTP 503 at approval or exchange | Check durable access to the registry and token store. Registration capacity can also be exhausted. Restore the correct files and inspect the server-side event before reconnecting. |

Check the public metadata without sending a credential.

```sh
curl -fsS https://mcp.example.com/.well-known/oauth-protected-resource/mcp
curl -fsS https://mcp.example.com/.well-known/oauth-authorization-server
```

If the hostname uses Cloudflare, a `cf-ray` header identifies a routing path. It does not establish why a credential was rejected. Check applicable Access and request transformation policies against the [Cloudflare guide](cloudflare.md). Keep edge protections in place while isolating the affected route.

## Sign-in and permissions

- **TOTP rejected.** Synchronize clocks and verify the owner’s authenticator entry. A code is single-use, including across delegated clients and restarts. Wait for a fresh code. Repeated invalid attempts can lock a source or owner for five minutes. Do not retry in a loop.
- **Passkey unavailable.** Use HTTPS or loopback, the original public hostname and the correct account. Check the optional browser and server support. After SSO, use the provider’s authentication controls. See [Passkeys](security.md#passkeys).
- **SSO denied.** Match the exact issuer, including its trailing slash, and the callback registered at the provider. Check the ID token's subject, groups and verified email with the provider administrator. An individual sign-in requires a rule without `client`. A fresh authentication request needs a valid `auth_time`. Never paste an ID token into a support thread.
- **Role appears wrong.** Compare the owner ID from `auth list` with `server.access.clients`. A connector uses its owner’s policy. Restart after a YAML change and reauthorize when ownership or the approved role changed. The CLI has no role flag.
- **Missing tool.** Check [capabilities and roles](configuration.md#roles) and refresh the MCP client’s tool list. SSH-dependent transfer tools need an enabled, configured SSH inventory. Maintenance tools depend on update settings and admin access.
- **Confirmation unavailable.** A panel click cannot complete an MCP form. Check the host’s form support, the selected profile and the arguments that require approval. A failed prompt stops the call. Use a supported client or the appropriate dashboard workflow. See [Confirmation profiles](confirmation-profiles.md).

## SSH and guest access

| Symptom | Recovery |
| --- | --- |
| Node name works for the API but SSH fails | Declare the same name under `ssh.hosts`, or enable inheritance with a valid `ssh.defaults` credential. The SSH port is independent of the API port. |
| Numeric ID is ambiguous or has no match | Check the single `{id}` marker and declared host addresses. Give a VM an explicit numeric name when necessary. Use an unambiguous host name for `ssh_run`. |
| Authentication fails only in the service | Check the effective account and `HOME`, parent directory permissions, container mounts and systemd home isolation. Configure one password or one unencrypted key. There is no implicit SSH agent or user-config fallback. |
| Changed host key | Stop and verify the replacement through a separate trusted channel. Check the exact hostname and port. Back up the correct pin file, replace only the verified entry and test again. Do not disable host verification. |
| LXC command fails | `proxmox_run` uses SSH to the Proxmox node and runs `pct exec` there. Check the node login, shell, command permissions and container state. The container needs no inbound SSH for this route. |
| QEMU command or small file fails | Check VM status and the enabled, running QEMU Guest Agent. Confirm the guest permits the operation. Without OS information, the command defaults to `/bin/sh -c`. Windows needs OS detection to select `cmd.exe /c`. |
| Command returns `running` or polling fails | Keep the original `exec_id`. Poll with the same client and corresponding tool. A monitoring timeout does not establish that the remote process stopped. After a restart a handle may be gone. Check the remote outcome independently. |
| VM write changes are uncertain | A small guest-agent write accepts at most 45 KiB of UTF-8. Reads are limited to 1 MiB. Check the file before repeating a failed transfer. For larger files use the SSH transfer tools. |

## Proxmox and controllers

A Proxmox API token needs the correct `user@realm!name` and secret. Verify token and user permissions, direct node address, TLS hostname, CA bundle and time synchronization. For missing or contradictory inventory, inspect each affected node. Unknown status is not a stopped guest. A partial cluster overview does not establish that every host is healthy.

A submitted operation may return a task identifier before completion. Inspect `proxmox_task_status` with the same node and full `upid`. If the receipt is missing, use `proxmox_get_tasks` and check the actual guest state before issuing another mutation. Never infer success from a blank, conflicting or mismatched task response.

For BMC errors, check the device type, firmware interface, network route, configured management port and account permissions. A Redfish controller exposing several systems needs an exact `system_id`. Only iLO supports an SSH jump. IPMI requires `ipmitool` in the runtime and a working management-network route. Verify controller certificates and hostnames independently. A transitional or unknown reading is a reason to check again before a power operation.

## Transfers

An upload or download URL is a short-lived bearer credential. Links default to 10 minutes and the configured request is clamped between 1 and 60 minutes. They do not survive restart. Inspect the outcome by calling the same link tool with its `link_id` from the original client.

| Symptom | Check |
| --- | --- |
| Link returns 404 | A link may be unknown, expired, spent or lost on restart. Check the original operation before minting another. |
| Upload returns 400 or 415 | Send a complete raw file body, without multipart form framing. Use the supplied method and correct byte length. |
| Upload returns 409, 500 or 504 | Check whether the guest stopped, whether the destination and permissions are valid and whether the file arrived. Do not assume a timed-out copy left the destination untouched. |
| HTTP 413 or staging budget exceeded | Compare proxy body limits and `server.transfers_max_mb`. Outstanding downloads share a byte budget. Check both storage capacity and the configured cap. |
| Checksum missing | Read `checksum_verified` and any warning. If the guest lacks `sha256sum`, verify the destination separately. A reported checksum mismatch means the file needs investigation. |
| Staged file missing | Use `proxmox_list_transfers` from the original client. Check the active state volume, file name, permissions and private staging directory. Link files are kept outside the public transit listing. |
| Fetch URL refused | Check DNS, scheme, source reachability and each redirect. The fetch guard refuses local, loopback and link-local destinations. Do not route around it. Use an authorized file source or upload link. |

## Dashboard and updates

A missing or invalid `BEACONMCP_SESSION_KEY` can leave validation successful with a warning and prevent startup. Restore the original key from protected storage. After an upgrade from an older browser session schema, one fresh sign-in is expected.

If chat is unavailable, check `GEMINI_API_KEY`, `mcp_mode: local`, current limits and the local MCP authority. An approval can expire while a turn is waiting. Refresh authentication before approving a sensitive action again and check the original result first. For stale content, compare the installed revision with the running service, then refresh cached assets. A successful health response alone does not identify a revision.

For a blocked update, a pending restart, `restart_unconfirmed` or a rollback failure, inspect [Update outcomes](updates.md#read-the-outcome) before retrying. In a container replace the image using the same state volume. On systemd check the actual unit, interpreter and checkout. Preserve the current evidence and the last known-good backup.
