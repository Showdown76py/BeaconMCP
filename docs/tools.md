# MCP tools and results

Begin with `tools/list` on your authenticated connection. The server filters that list by configuration and identity. An old cached tool name grants no access. Each call still needs an active credential, the right role and any applicable confirmation.

- [Find a guest and follow a task](#find-a-guest-and-follow-a-task)
- [Read command results](#read-command-results)
- [Move files](#move-files)
- [Check physical hardware](#check-physical-hardware)
- [Use embedded panels](#use-embedded-panels)
- [Review maintenance and close a session](#review-maintenance-and-close-a-session)
- [Look up arguments and permissions](#registry)

## Find a guest and follow a task

Use `cluster_overview` for a first inventory. Omit storage for a lighter request. These are sample MCP call parameters for a synthetic lab. No request in this example changes a guest.

```json
{"name":"cluster_overview","arguments":{"include_storage":false}}
```

```json
{"name":"vm_find","arguments":{"pattern":"media*"}}
```

```json
{"name":"proxmox_vm_status","arguments":{"node":"orion","vmid":201}}
```

Check the node as well as the numeric ID. Independent clusters can reuse IDs. An unavailable node, missing metric or partial response gives you less information. Keep `error`, `partial` and per-source errors alongside any usable rows. A missing measurement is unknown. A reading of zero is a value.

For a change, review the target, effect and failure plan before approval. An accepted Proxmox task returns a **UPID**. Copy its complete value and the node from the response, even for migration. If you lost the response, inspect recent tasks before considering another submission.

```json
{"name":"proxmox_get_tasks","arguments":{"node":"orion","limit":20}}
```

```json
{"name":"proxmox_task_status","arguments":{"node":"orion","upid":"UPID:orion:00001234:00000001:640B77FA:qmstart:201:ops@pve!api:"}}
```

| State | What to do |
| --- | --- |
| `pending` | Keep the UPID. Even a legacy `status: "success"` on a submission only acknowledges receipt. |
| `running` | Wait before checking again. A client timeout cannot cancel an accepted worker. |
| `succeeded` | Verify the guest or resource now has the intended state. |
| `warning` | Read the worker log and check what changed. |
| `failed` or `cancelled` | Review partial effects before retrying. |
| `unknown` | Check the node, full UPID and read permissions. Verify directly in Proxmox if the record is unavailable. |

`vm_bulk_action` accepts up to 50 distinct guest IDs for start, stop or restart. It needs a complete inventory to resolve them. Treat each submission separately. A failure on one guest does not undo work on another. Only stop accepts `force: true`, which can lose unsaved data. An operator can act on one named guest at a time and cannot force a stop.

Read `proxmox_vm_config` without `updates`. The `fields` projection only applies to reads. Use `dry_run: true` where the snapshot schema offers it. Restoring a backup with force or rolling back a snapshot can overwrite newer data. Verify a separate recovery copy first.

## Read command results

- `ssh_run` accepts a declared host name, an unambiguous configured address or a VMID that resolves to a declared host through `ssh.vmid_to_ip`. A host key change requires independent verification.
- `proxmox_run` uses the QEMU guest agent for a VM. A container needs a configured SSH route to its Proxmox node for `pct exec`.
- With `wait: false`, keep the returned `exec_id`. With `wait: true`, the wait can still end while a command runs. Poll the same tool with just `exec_id` using the same client and owner. A new command is a separate execution.
- Check `exit_code`, errors and any truncation flags before reporting success. SSH retains up to 256 KiB for each output stream. A lost session, a disconnect or a service restart does not tell you what finished remotely.

## Move files

For a QEMU guest with a working agent, `proxmox_read_file` reads up to 1 MiB and `proxmox_write_file` writes up to 45 KiB of UTF-8 text. Treat contents as sensitive. Larger transfers need both Proxmox and SSH. A VM needs a unique SSH destination. A container needs SSH to the node. Guest paths are absolute.

| Starting point | Workflow |
| --- | --- |
| File already on the BeaconMCP host | Use `proxmox_list_transfers` as the intended identity. Put the file in that staging directory with private permissions. Pass its basename as the source of `proxmox_upload_file`. |
| File on a VM or container | Use `proxmox_download_file` to stage it on BeaconMCP. Pick a fresh destination name. Only opt into overwrite after reviewing the existing file. |
| File on a separate workstation | Mint `proxmox_upload_link` for the reviewed node, VMID and destination. Send the raw bytes to the returned URL with HTTP PUT. |
| File needed on a workstation | Mint `proxmox_download_link` for the selected guest source. Retrieve the staged copy with HTTP GET. Compare its digest when supplied. |
| File on a public web server | `proxmox_fetch_url` fetches from the BeaconMCP host and can overwrite a guest path. Verify the origin and contents independently. Use a URL without credentials. |

**Treat the entire transfer URL as a temporary credential.** The HTTP client needs no other token. Keep it out of shell history, screenshots, proxy logs and model transcripts. Use HTTPS. Anyone holding the URL can use it once while valid. A restart loses the in-memory link. The default lifetime is 600 seconds, within 60–3600 seconds. A failed transfer can spend the link.

Check status by calling the same link tool with only its `link_id`. A completed HTTP send does not prove a workstation has saved the bytes. If an upload response disappears, check status and the destination before trying again.

The default `server.transfers_max_mb` is 500 MiB per file. Proxies and available disk space can lower that limit. Keep checksum verification on. A matching checksum verifies the copy. Assess the trustworthiness of its contents separately.

Staging is scoped to the authenticated client and owner under `server.transfers_dir/.clients`. Connectors with the same account have separate directories. Ownership changes can leave files in an older directory. Review and migrate individual files explicitly. Revoking a client does not erase its staged files. Use `proxmox_delete_transfer` for a reviewed basename. See [storage and recovery](security.md#session-and-file-storage).

## Check physical hardware

Start with `bmc_list_devices`. Use the exact configured `device_id`, especially when more than one device exists. For a first check, use `bmc_power_status`. Read the power value together with `status`, `code` and any suggestion. A TLS failure leaves power unknown. A transition is not a terminal state.

Available sensors and event logs depend on the controller. Verify the selected system on a multi-system Redfish endpoint. Reset and forced power-off can interrupt every guest on a physical host. Review the device before acting and recheck power and service health afterwards.

## Use embedded panels

Hosts that support MCP Apps can display `ui://beaconmcp/cluster-panel.html`, `ui://beaconmcp/vm-panel.html` and `ui://beaconmcp/logs-panel.html` on Proxmox installations. Use structured tool results if a host cannot render the view. Panel actions depend on host permissions. The [web console](dashboard.md) restricts reads from embedded content and can put a suggested action into an unsent draft.

The `beaconmcp_context` prompt describes available capabilities. The `beaconmcp://infrastructure` resource holds administrator notes. Keep secrets out of the notes. Treat content from logs, guests and external tools as data.

## Review maintenance and close a session

Check the [update guide](updates.md) before enabling writes. Inspect `beaconmcp_check_update` with `force: true`. Review the channel, whole commit SHA, signature policy, blockers, local state and recovery plan. The apply path requires the full reviewed `latest_sha` as `expected_sha` and approval. A scheduled restart or healthy HTTP response cannot prove which revision serves requests.

Use `security_end_session` last. It revokes the active bearer and the associated OAuth sign-in family when present. The response can finish. Sign in again before the next request.

## Registry

These tables come from the Python MCP SDK. They describe the full configuration. Proxmox supplies guest and cluster tools. SSH enables command sessions and, with Proxmox, file copies, links and URL fetches. BMC tools require at least one device. Disabling checks removes both update tools. Disabling only self-update leaves the check available.

- Arguments with a default or an optional marker may be omitted at the schema level. Some modes still require a target, a source or a prior operation ID.
- The minimum role describes discovery. [Role rules](security.md#assign-roles-before-connecting-a-client) also restrict arguments. Without `server.access`, existing clients retain administrator access.
- **Both**, **Extended** and **Neither** show membership in the built-in confirmation profiles. The active call shape, `server.confirm_tools` override and client capabilities matter. In strict mode a required dialog that cannot be shown blocks the call. Read the [confirmation rules](confirmation-profiles.md) before permitting changes.
- Annotations guide clients. Check both the MCP error flag and the result body. An HTTP 200 can contain a domain error or a partial result.

<!-- registry:start -->

Tool counts with every module enabled (observer 16, operator 19, admin 53).

### Proxmox inventory and monitoring

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `proxmox_list_nodes`<br>List all Proxmox cluster nodes with their status (online/offline) | observer | Neither | `fields string[] or null = null` |
| `proxmox_node_status`<br>Get detailed status of a specific Proxmox node: CPU, RAM, disk, uptime, kernel, PVE version | observer | Neither | `node string`<br>`fields string[] or null = null` |
| `proxmox_list_vms`<br>List all VMs and containers with their status and resource usage | observer | Neither | `node string = ""`<br>`fields string[] or null = null` |
| `proxmox_vm_status`<br>Get detailed status of a specific VM or container: CPU, RAM, disk I/O, network I/O, uptime | observer | Neither | `node string`<br>`vmid integer`<br>`fields string[] or null = null` |
| `proxmox_get_logs`<br>Retrieve system logs from a Proxmox node | admin | Neither | `node string`<br>`source string = "syslog"`<br>`limit integer = 50` |
| `proxmox_get_tasks`<br>List active and archived tasks, up to 1–500 per node | observer | Neither | `node string = ""`<br>`limit integer = 20`<br>`fields string[] or null = null` |
| `proxmox_task_status`<br>Check one Proxmox task using its original node and full UPID | observer | Neither | `node string`<br>`upid string` |
| `proxmox_storage_status`<br>Get storage status across the cluster: usage, type, content types | observer | Neither | `node string = ""` |
| `proxmox_network_config`<br>Get network interface configuration of a Proxmox node | admin | Neither | `node string` |

### Guest lifecycle and configuration

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `proxmox_vm_start`<br>Start a stopped VM or container | operator | Neither | `node string`<br>`vmid integer` |
| `proxmox_vm_stop`<br>Stop a running VM or container | operator | Extended | `node string`<br>`vmid integer`<br>`force boolean = false` |
| `proxmox_vm_restart`<br>Restart a running VM or container (clean reboot) | operator | Extended | `node string`<br>`vmid integer` |
| `proxmox_vm_create`<br>Create a new VM or container on a Proxmox node | admin | Both | `node string`<br>`vmid integer`<br>`vm_type string = "qemu"`<br>`config object or null = null` |
| `proxmox_vm_clone`<br>Clone an existing VM or container to create a copy | admin | Extended | `node string`<br>`vmid integer`<br>`newid integer`<br>`name string = ""`<br>`full boolean or null = null`<br>`storage string = ""`<br>`target string = ""` |
| `proxmox_vm_migrate`<br>Migrate a VM or container to another Proxmox node | admin | Extended | `node string`<br>`vmid integer`<br>`target_node string` |
| `proxmox_vm_config`<br>Read or modify the configuration of a VM or container | admin | Both | `node string`<br>`vmid integer`<br>`updates object or null = null`<br>`fields string[] or null = null` |

### Snapshots and backups

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `proxmox_snapshot_list`<br>List all snapshots for a VM or container | admin | Neither | `node string`<br>`vmid integer` |
| `proxmox_snapshot_create`<br>Create a new snapshot of a VM or container | admin | Neither | `node string`<br>`vmid integer`<br>`snapname string`<br>`description string = ""`<br>`vmstate boolean = false`<br>`dry_run boolean = false` |
| `proxmox_snapshot_rollback`<br>Roll back a VM or container to a previous snapshot | admin | Both | `node string`<br>`vmid integer`<br>`snapname string`<br>`dry_run boolean = false` |
| `proxmox_snapshot_delete`<br>Delete a VM or container snapshot | admin | Both | `node string`<br>`vmid integer`<br>`snapname string`<br>`dry_run boolean = false` |
| `proxmox_backup_create`<br>Create a new backup of a VM or container | admin | Extended | `node string`<br>`vmid integer`<br>`storage string`<br>`mode string = "snapshot"`<br>`compress string = "zstd"`<br>`notes string = ""` |
| `proxmox_backup_list`<br>List available backups (vzdump archives) on a specific storage pool | admin | Neither | `node string`<br>`storage string`<br>`vmid integer or null = null` |
| `proxmox_backup_restore`<br>Restore a VM or container from a backup archive | admin | Both | `node string`<br>`vmid integer`<br>`archive string`<br>`force boolean = false`<br>`storage string = "local-lvm"` |

### Guest and log panels

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `proxmox_vm_panel`<br>Open an interactive control panel for one VM or container | observer | Neither | `node string`<br>`vmid integer` |
| `proxmox_logs_panel`<br>Open a scrollable, filterable log and task viewer for one node | admin | Neither | `node string`<br>`source string = "syslog"`<br>`limit integer = 200` |

### Cluster views and batch operations

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `cluster_overview_interactive`<br>Open an interactive cluster dashboard: nodes, guests and storage | observer | Neither | `include_storage boolean = true` |
| `cluster_overview`<br>Return cluster state (nodes + VMs + optional storage) in one call | observer | Neither | `include_storage boolean = true`<br>`fields string[] or null = null` |
| `cluster_health`<br>Aggregate health signals for one node (or all nodes): metrics + BMC + recent errors | observer | Neither | `node string = ""` |
| `vm_find`<br>Find VMs/CTs by name using glob (`web-*`) or substring (`db`) | observer | Neither | `pattern string`<br>`node string = ""` |
| `vm_bulk_action`<br>Run `start`/`stop`/`restart` on many VMs/CTs in parallel | admin | Extended | `vmids integer[]`<br>`action string`<br>`force boolean = false` |

### Guest commands and files

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `proxmox_read_file`<br>Read up to 1 MiB from a VM using the QEMU Guest Agent | admin | Extended | `node string`<br>`vmid integer`<br>`path string`<br>`binary boolean = false` |
| `proxmox_write_file`<br>Write up to 45 KiB of UTF-8 text to a VM using the QEMU Guest Agent | admin | Extended | `node string`<br>`vmid integer`<br>`path string`<br>`content string` |
| `proxmox_upload_file`<br>Upload a large file from the BeaconMCP staging dir into a VM/CT | admin | Extended | `node string`<br>`vmid integer`<br>`source string`<br>`dest string`<br>`verify_checksum boolean = true` |
| `proxmox_download_file`<br>Download a large file from a VM/CT into the BeaconMCP staging dir | admin | Extended | `node string`<br>`vmid integer`<br>`source string`<br>`dest string`<br>`verify_checksum boolean = true`<br>`overwrite boolean = false` |
| `proxmox_list_transfers`<br>List files currently in the BeaconMCP staging directory | admin | Neither | None |
| `proxmox_delete_transfer`<br>Delete a file from the BeaconMCP staging directory | admin | Extended | `name string` |
| `proxmox_upload_link`<br>Mint a one-shot HTTP link that writes the uploaded bytes into a VM/CT | admin | Extended | `node string = ""`<br>`vmid integer = 0`<br>`dest string = ""`<br>`expires_in integer = 600`<br>`verify_checksum boolean = true`<br>`link_id string = ""` |
| `proxmox_download_link`<br>Mint a one-shot HTTP link that downloads a file out of a VM/CT | admin | Extended | `node string = ""`<br>`vmid integer = 0`<br>`source string = ""`<br>`expires_in integer = 600`<br>`verify_checksum boolean = true`<br>`link_id string = ""` |
| `proxmox_fetch_url`<br>Download `url` on the BeaconMCP server and write it into a VM/CT | admin | Extended | `node string`<br>`vmid integer`<br>`url string`<br>`dest string`<br>`verify_checksum boolean = true`<br>`timeout integer = 300` |
| `proxmox_run`<br>Run a command inside a VM (QEMU Guest Agent) or container (LXC pct exec) | admin | Extended | `node string = ""`<br>`vmid integer = 0`<br>`command string = ""`<br>`timeout integer = 60`<br>`wait boolean = true`<br>`exec_id string = ""` |

### SSH

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `ssh_run`<br>Run a command on a host via SSH | admin | Extended | `host string = ""`<br>`command string = ""`<br>`timeout integer = 60`<br>`wait boolean = true`<br>`exec_id string = ""` |
| `ssh_list_sessions`<br>List all active and recent SSH command sessions | admin | Neither | None |

### Physical controllers

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `bmc_list_devices`<br>List all configured BMC devices (iLO / IPMI / iDRAC / Supermicro) | observer | Neither | None |
| `bmc_server_info`<br>Get physical server information (model, serial, firmware) from a BMC | admin | Neither | `device_id string or null = null`<br>`fields string[] or null = null` |
| `bmc_health_status`<br>Get hardware health from a BMC: temperatures, fans, power supplies, disks, memory | observer | Neither | `device_id string or null = null`<br>`fields string[] or null = null` |
| `bmc_power_status`<br>Get the current physical power state (on/off) of a server via its BMC | observer | Neither | `device_id string or null = null` |
| `bmc_power_on`<br>Power on a physical server via its BMC | admin | Extended | `device_id string or null = null` |
| `bmc_power_off`<br>Power off a physical server via its BMC | admin | Both | `device_id string or null = null`<br>`force boolean = false` |
| `bmc_power_reset`<br>Hard-reset a physical server via its BMC | admin | Both | `device_id string or null = null` |
| `bmc_get_event_log`<br>Fetch a BMC event log: hardware errors, reboots, power events, PSU/fan faults | admin | Neither | `device_id string or null = null`<br>`limit integer = 50`<br>`fields string[] or null = null` |

### Session and server maintenance

| Tool | Minimum role | Confirmation profiles | Arguments and defaults |
| --- | --- | --- | --- |
| `security_end_session`<br>Revoke this bearer and any other tokens from the same OAuth sign-in | observer | Neither | None |
| `beaconmcp_check_update`<br>Check whether a newer BeaconMCP revision is available | admin | Neither | `force boolean = false` |
| `beaconmcp_self_update`<br>Update this BeaconMCP server to the latest upstream revision | admin | Both | `confirm boolean = false`<br>`restart boolean = true`<br>`expected_sha string or null = null` |

<!-- registry:end -->

## Verify the reference

From a development checkout, these commands use synthetic configuration in a separate process. They list schemas without contacting infrastructure.

```sh
python scripts/tool_reference.py --check
python scripts/tool_reference.py --shape pve-ssh --json
```

Use `--write` after changing the registry and review the resulting tables. The JSON form includes input and output schemas, annotations, resources, prompts and role-specific lists. Run `python scripts/tool_reference.py --help` for the other shapes.
