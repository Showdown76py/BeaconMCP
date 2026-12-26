from __future__ import annotations

import re
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..audit import _redact
from ..confirm import _falsy
from ..utils import filter_fields
from .client import ProxmoxClient, valid_segment
from .monitoring import guest_config, guest_id, guest_status, metric
from .tasks import submission


_RESERVED_OPTIONS = {"node", "vmid", "node_name", "path", "method", "self"}


def _detect_backup_type(client: ProxmoxClient, node: str, archive: str) -> str | None:
    storage, sep, path = archive.partition(":")
    if not sep or not valid_segment(storage) or any(
        part in ("", ".", "..") for part in path.split("/")
    ):
        return None

    # storage and namespace names may themselves contain vm or ct
    name = path.rsplit("/", 1)[-1].lower()
    if name.startswith("vzdump-qemu-") or path.startswith("backup/vm-"):
        return "qemu"
    if name.startswith("vzdump-lxc-") or path.startswith("backup/ct-"):
        return "lxc"
    match = re.search(r"(?:^|/)(vm|ct)/[0-9]+(?:/[^/]+)?$", path)
    if match:
        return "qemu" if match[1] == "vm" else "lxc"

    content = client.get(node, f"nodes/{node}/storage/{storage}/content", content="backup")
    if not isinstance(content, list):
        return None
    matches = [item for item in content if isinstance(item, dict) and item.get("volid") == archive]
    if len(matches) != 1:
        return None
    item = matches[0]
    subtype = str(item.get("subtype") or item.get("vmtype") or "").lower()
    if subtype in ("qemu", "lxc"):
        return subtype
    fmt = str(item.get("format") or "").lower().split(".", 1)[0]
    return {"vma": "qemu", "qemu": "qemu", "tar": "lxc", "lxc": "lxc"}.get(fmt)


def register_vm_tools(mcp: MCPServer, client: ProxmoxClient) -> None:
    """Register all Proxmox VM/CT lifecycle management tools."""

    @mcp.tool()
    def proxmox_vm_start(node: str, vmid: int) -> dict[str, Any]:
        """Start a stopped VM or container.

        Use when a VM/CT needs to be powered on.
        Provide the node name and VMID. Auto-detects VM vs container.
        The returned UPID means the task was submitted. Check proxmox_task_status for completion.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/start")
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action="start",
        )

    @mcp.tool()
    def proxmox_vm_stop(node: str, vmid: int, force: bool = False) -> dict[str, Any]:
        """Stop a running VM or container.

        Use to shut down a VM/CT. Set force=true for an immediate hard stop
        (equivalent to pulling the power cord -- use only when a clean shutdown fails).
        Default is a clean ACPI shutdown for VMs or clean stop for containers.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        endpoint = "stop" if force else "shutdown"
        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/{endpoint}")
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action=endpoint, force=force,
        )

    @mcp.tool()
    def proxmox_vm_restart(node: str, vmid: int) -> dict[str, Any]:
        """Restart a running VM or container (clean reboot).

        Sends an ACPI reboot signal for VMs or a clean restart for containers.
        Check proxmox_task_status before considering a separate recovery action.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        # lxc also uses reboot on pve 7+
        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/reboot")
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action="restart",
        )

    @mcp.tool()
    def proxmox_vm_create(node: str, vmid: int, vm_type: str = "qemu", config: dict[str, Any] | None = None) -> dict[str, Any]:
        """Create a new VM or container on a Proxmox node.

        Use to provision new virtual machines or containers.
        Set vm_type to 'qemu' for a VM or 'lxc' for a container.
        Pass configuration as a dict (e.g., {"cores": 2, "memory": 4096, "net0": "virtio,bridge=vmbr0"}).
        Refer to Proxmox API docs for available config options per VM type.
        """
        if vm_type not in ("qemu", "lxc"):
            return {"error": f"Invalid vm_type '{vm_type}'. Use 'qemu' for VMs or 'lxc' for containers."}

        if guest_id(vmid) is None:
            return {"error": "Use a Proxmox VMID between 100 and 999999999."}
        create_params = dict(config or {})
        if _RESERVED_OPTIONS.intersection(create_params):
            return {"error": "Set node and VMID outside the guest configuration."}
        # pve 8 defaults to privileged and proxmoxer omits nulls
        if vm_type == "lxc" and create_params.get("unprivileged") is None and _falsy(create_params.get("restore")):
            create_params["unprivileged"] = 1
        result = client.post(node, f"nodes/{node}/{vm_type}", vmid=vmid, **create_params)
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, type=vm_type, action="create",
        )

    @mcp.tool()
    def proxmox_vm_clone(
        node: str,
        vmid: int,
        newid: int,
        name: str = "",
        full: bool | None = None,
        storage: str = "",
        target: str = "",
    ) -> dict[str, Any]:
        """Clone an existing VM or container to create a copy.

        Use to duplicate a VM/CT. Provide the source VMID, the new VMID for the clone,
        and optionally a name. The clone inherits the source configuration.
        Optional, sent to Proxmox only when given (works for both QEMU and LXC):
        - full: True for a full (independent) copy, False for a linked clone. Left
          unset, Proxmox decides (linked for a template, full otherwise).
        - storage: target storage for the cloned disks. Only meaningful for a full
          clone. Do not combine with full=false.
        - target: node that will hold the clone (defaults to the source node).
          A cross-node clone needs the source disks on shared storage, or a full clone.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        if guest_id(newid) is None or newid == vmid:
            return {"error": "Choose a new VMID between 100 and 999999999."}
        if full is False and storage:
            return {"error": "Storage cannot be selected for a linked clone."}
        kwargs: dict[str, Any] = {"newid": newid}
        if name:
            # PVE uses `name` for QEMU VMs and `hostname` for LXC containers.
            kwargs["name" if vm_type == "qemu" else "hostname"] = name
        if full is not None:
            kwargs["full"] = 1 if full else 0
        if storage:
            kwargs["storage"] = storage
        if target:
            kwargs["target"] = target

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/clone", **kwargs)
        return submission(
            node, result, guest_kind=vm_type, src_vmid=vmid, new_vmid=newid, name=name, action="clone",
        )

    @mcp.tool()
    def proxmox_vm_migrate(node: str, vmid: int, target_node: str) -> dict[str, Any]:
        """Migrate a VM or container to another Proxmox node.

        Use to move a VM/CT from one node to another (e.g., for maintenance or load balancing).
        Running QEMU guests use live migration. Stop containers first.
        Provide the current node, VMID, and the target node name.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        if not valid_segment(target_node) or target_node == node:
            return {"error": "Choose another node in the same cluster."}
        params: dict[str, Any] = {"target": target_node}
        if guest["status"] == "running" and vm_type == "qemu":
            params["online"] = 1
        elif guest["status"] != "stopped":
            return {"error": "Stop the guest first. Live migration requires a running QEMU VM."}
        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/migrate", **params)
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, src_node=node, dst_node=target_node, action="migrate",
        )

    @mcp.tool()
    def proxmox_vm_config(
        node: str,
        vmid: int,
        updates: dict[str, Any] | None = None,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Read or modify the configuration of a VM or container.

        Without 'updates': returns current settings with credential fields masked.
        With 'updates': applies the provided config changes (e.g., {"memory": 4096, "cores": 4}).
        Use to inspect or change VM settings like memory, CPU cores, network, disks, etc.
        Pass ``fields=[...]`` (read-only mode) to trim the returned ``config``
        blob -- helpful because full VM configs can be large (dozens of
        disk/net/hostpci keys). Ignored when ``updates`` is given.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        if updates is None:
            data = guest_config(client, node, vm_type, vmid)
            if "error" in data:
                return data
            return {
                "vmid": vmid,
                "node": node,
                "type": vm_type,
                "config": _redact(filter_fields(data, fields)),
            }

        if _RESERVED_OPTIONS.intersection(updates):
            return {"error": "Set node and VMID outside the guest configuration."}
        if not updates or any(value is None for value in updates.values()):
            return {"error": "Supply non-null settings. Use delete to remove options."}
        result = client.put(node, f"nodes/{node}/{vm_type}/{vmid}/config", **updates)
        if isinstance(result, dict) and "error" in result:
            return result
        if result is not None:
            return {"error": "Unexpected configuration response. Read back the settings before retrying."}
        return {"vmid": vmid, "node": node, "action": "config_update", "applied": _redact(updates)}

    @mcp.tool()
    def proxmox_snapshot_list(node: str, vmid: int) -> dict[str, Any]:
        """List all snapshots for a VM or container.

        Returns the snapshot hierarchy including names, descriptions, and creation times.
        """
        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        result = client.get(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot")
        if isinstance(result, dict) and "error" in result:
            return result

        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            return {"error": "Invalid snapshot list."}
        return {"vmid": vmid, "node": node, "snapshots": result}

    @mcp.tool()
    def proxmox_snapshot_create(
        node: str,
        vmid: int,
        snapname: str,
        description: str = "",
        vmstate: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Create a new snapshot of a VM or container.

        Use this before risky operations (OS upgrades, risky commands) to establish a safe checkpoint.
        Set vmstate=true to capture RAM (slower, only for running QEMU VMs).
        """
        if not valid_segment(snapname):
            return {"error": "Invalid snapshot name."}
        if dry_run:
            return {"status": "dry_run", "message": f"Would create snapshot {snapname!r} for VM/CT {vmid} on {node}."}

        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        params = {"snapname": snapname}
        if description:
            params["description"] = description
        if vmstate:
            if vm_type == "lxc":
                return {"error": "vmstate=True is only supported for QEMU VMs, not LXC containers."}

            if guest["status"] != "running":
                return {"error": "vmstate=True requires the VM to be running to capture RAM."}

            params["vmstate"] = 1

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot", **params)
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action="snapshot_create", snapname=snapname,
        )

    @mcp.tool()
    def proxmox_snapshot_rollback(node: str, vmid: int, snapname: str, dry_run: bool = False) -> dict[str, Any]:
        """Roll back a VM or container to a previous snapshot.

        Restores the guest to the exact state of the named snapshot.
        Use proxmox_snapshot_list to find the correct snapname.
        """
        if not valid_segment(snapname):
            return {"error": "Invalid snapshot name."}
        if dry_run:
            return {"status": "dry_run", "message": f"Would roll back VM/CT {vmid} on {node} to snapshot {snapname!r}."}

        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}/rollback")
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action="snapshot_rollback", snapname=snapname,
        )

    @mcp.tool()
    def proxmox_snapshot_delete(node: str, vmid: int, snapname: str, dry_run: bool = False) -> dict[str, Any]:
        """Delete a VM or container snapshot.

        Removes the snapshot from the storage backing the VM.
        """
        if not valid_segment(snapname):
            return {"error": "Invalid snapshot name."}
        if dry_run:
            return {"status": "dry_run", "message": f"Would delete snapshot {snapname!r} from VM/CT {vmid} on {node}."}

        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest
        vm_type = guest["type"]

        result = client.delete(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}")
        return submission(
            node, result, guest_kind=vm_type, vmid=vmid, action="snapshot_delete", snapname=snapname,
        )

    @mcp.tool()
    def proxmox_backup_create(node: str, vmid: int, storage: str, mode: str = "snapshot", compress: str = "zstd", notes: str = "") -> dict[str, Any]:
        """Create a new backup of a VM or container.

        Args:
            storage: The storage pool where the backup will be saved (e.g. 'local', 'pbs', 'nfs').
            mode: 'stop', 'suspend', or 'snapshot' (default). Availability depends on storage.
            compress: Compression algorithm ('zstd', 'lzo', 'gzip', or '0' for none).
            notes: Optional backup notes template (Proxmox variables such as {{guestname}}
                   are expanded). Pass literal newlines and backslashes; BeaconMCP escapes
                   them for the API. The escaped template must not exceed 1024 characters.
        """
        if notes:
            # PVE accepts a single-line notes-template with escaped newlines and
            # literal backslashes. Escape before checking the API size limit.
            notes_template = notes.replace("\r\n", "\n").replace("\r", "\n").replace("\\", "\\\\").replace("\n", "\\n")
            if len(notes_template) > 1024:
                return {"status": "error", "error": "Backup notes template exceeds 1024 characters after escaping."}

        guest = guest_status(client, node, vmid)
        if "error" in guest:
            return guest

        params = {
            "vmid": vmid,
            "storage": storage,
            "mode": mode,
            "compress": compress,
        }
        if notes:
            params["notes-template"] = notes_template

        result = client.post(node, f"nodes/{node}/vzdump", **params)
        return submission(
            node, result, guest_kind=guest["type"], status="success", vmid=vmid, action="backup_create", storage=storage,
        )

    @mcp.tool()
    def proxmox_backup_list(node: str, storage: str, vmid: int | None = None) -> dict[str, Any]:
        """List available backups (vzdump archives) on a specific storage pool.

        Args:
            storage: The storage pool to query (e.g. 'local', 'pbs', 'nfs').
            vmid: Filter backups by a specific VM/CT.
        """
        if not valid_segment(storage):
            return {"error": "Invalid storage identifier."}
        params = {"content": "backup"}
        if vmid is not None:
            params["vmid"] = vmid

        data = client.get(node, f"nodes/{node}/storage/{storage}/content", **params)
        if isinstance(data, dict) and "error" in data:
            return data

        if not isinstance(data, list) or any(
            not isinstance(row, dict) or not row.get("volid") for row in data
        ):
            return {"error": "Invalid backup inventory."}

        backups = []
        for backup in data:
            backups.append({
                "volid": backup.get("volid"),
                "vmid": backup.get("vmid"),
                "format": backup.get("format"),
                "size_gb": metric(backup.get("size"), 1024**3, 2),
                "ctime": backup.get("ctime"),
                "notes": backup.get("notes", ""),
            })

        return {"node": node, "storage": storage, "backups": backups}

    @mcp.tool()
    def proxmox_backup_restore(node: str, vmid: int, archive: str, force: bool = False, storage: str = "local-lvm") -> dict[str, Any]:
        """Restore a VM or container from a backup archive.

        Args:
            archive: The full volume ID of the backup archive (e.g. 'local:backup/vzdump-qemu-100-2023_10_25-00_00_00.vma.zst').
                     Use proxmox_backup_list to find the correct 'volid'.
            force: If True, overwrites an existing VM/CT if it already exists.
            storage: Target storage for the restored disks (default 'local-lvm').
        """
        if guest_id(vmid) is None:
            return {"status": "error", "error": "Use a Proxmox VMID between 100 and 999999999."}
        guest_type = _detect_backup_type(client, node, archive)
        if guest_type is None:
            return {
                "status": "error",
                "error": (
                    "Could not determine if the backup is for 'qemu' or 'lxc'. "
                    "Pass a volid from proxmox_backup_list (its 'volid' field)."
                ),
            }
        endpoint = f"nodes/{node}/{guest_type}"

        params = {
            "vmid": vmid,
            "force": 1 if force else 0,
            "storage": storage,
        }

        if guest_type == "lxc":
            params.update(ostemplate=archive, restore=1)
        else:
            params["archive"] = archive

        result = client.post(node, endpoint, **params)
        return submission(
            node, result, guest_kind=guest_type, status="success", vmid=vmid, action="backup_restore", archive=archive,
        )
