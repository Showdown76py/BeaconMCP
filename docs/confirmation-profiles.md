# Confirmation profiles

A [role](security.md#assign-roles-before-connecting-a-client) determines whether a
caller may use a tool. A confirmation profile selects the calls that ask for
approval. `server.confirm_strict` controls what happens when the client cannot
show a form. Each setting works independently.

For a client that supports forms, merge this fragment into `server` to require
approval for the extended list. Validate and restart before testing.

```yaml
server:
  confirm_profile: extended
  confirm_strict: true
```

## Calls that ask for approval

The `default` profile includes the following eight tools.

| Tools | When the server asks |
| --- | --- |
| `bmc_power_off`, `bmc_power_reset` | Every call. Review the resolved device ID. |
| `proxmox_snapshot_rollback`, `proxmox_snapshot_delete` | Unless `dry_run` is true. |
| `proxmox_backup_restore` | When `force` is true. |
| `proxmox_vm_create`, `proxmox_vm_config` | When `config` or `updates` contains a sensitive setting, such as a host device, an existing disk or a hook script. |
| `beaconmcp_self_update` | Every call, including calls with `confirm` omitted. Use `beaconmcp_check_update` for a preview. |

The `extended` profile adds these seventeen tools.

| Tools | When the server asks |
| --- | --- |
| `ssh_run`, `proxmox_run` | Starting a command. Polling an existing `exec_id` alone skips the dialog. |
| `proxmox_vm_stop`, `proxmox_vm_restart`, `proxmox_vm_migrate`, `proxmox_vm_clone`, `vm_bulk_action` | Every call. |
| `proxmox_read_file`, `proxmox_write_file`, `proxmox_upload_file`, `proxmox_download_file`, `proxmox_fetch_url`, `proxmox_delete_transfer` | Every call. |
| `proxmox_upload_link`, `proxmox_download_link` | Creating a link. Checking an existing `link_id` skips the dialog. |
| `proxmox_backup_create`, `bmc_power_on` | Every call. |

Neither profile covers `proxmox_vm_start` or `proxmox_snapshot_create`.
An explicit `server.confirm_tools` list **replaces the whole profile**.
Include every tool you want to keep. An empty list turns off server dialogs.
Per-call conditions still apply. Only the three snapshot tools honor `dry_run`
for this decision. See the [conditions in code](../src/beaconmcp/confirm.py).

## What the client must do

| Client behavior | `confirm_strict: false` (default) | `confirm_strict: true` |
| --- | --- | --- |
| No form capability or URL mode only | A selected call can run without a dialog. Self-update has an extra check below. | Refuse the selected call. |
| Form accepted with boolean `confirm: true` | Continue with tool-specific checks. | Same. |
| Declined, dismissed, false, malformed or failed dialog | Refuse. | Refuse. |

[2025-11-25 clients](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation)
receive an `elicitation/create` request. The server waits up to five minutes.
[2026-07-28 clients](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)
receive `input_required` and resubmit the same call with the answer and request
state. The Python SDK binds that state to the request and authenticated identity.
Its default lifetime is ten minutes within one process. Changing the arguments
or restarting the server requires a new request.

**Self-update** requires the full reviewed `latest_sha` as `expected_sha`.
Approving the server form sets `confirm` to true. If the tool is excluded
from the profile, applying an update requires the explicit JSON boolean
`"confirm": true` in the original call. For a selected update, only non-strict
mode permits that fallback when the client lacks forms or a legacy transport
is known in advance to lack a return channel. A failed dialog never triggers
this fallback. A boolean alone gives no assurance that a human reviewed the
[update](updates.md).

## Dashboard approvals

[Dashboard](dashboard.md) chat asks for the server's selected calls plus its
own mandatory checks, including shell commands, guest file writes and bulk
actions. An unanswered chat request expires after five minutes. Only its
originating session can answer it.

Embedded panels can request specific reads and limited single-guest actions
such as starting a guest or changing its CPU or memory, subject to role.
A panel cannot answer a server confirmation. If the policy requires one,
use chat or a client that supports forms. The inspection API also refuses
calls requiring confirmation.
