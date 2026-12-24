from __future__ import annotations

import re
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..confirm import _falsy
from ..utils import filter_fields
from .client import ProxmoxClient


def _detect_vm_type(client: ProxmoxClient, node: str, vmid: int) -> str | None:
    """Detect whether a VMID is a QEMU VM or LXC container."""
    for vm_type in ("qemu", "lxc"):
        data = client.get(node, f"nodes/{node}/{vm_type}/{vmid}/status/current")
        if isinstance(data, dict) and "error" in data:
            continue
        if isinstance(data, dict) and data.get("status"):
            return vm_type
    return None


def _detect_backup_type(client: ProxmoxClient, node: str, archive: str) -> str | None:
    """Return 'qemu' or 'lxc' for a backup volid, or None if undeterminable.

    Tries cheap string heuristics first (vzdump filenames + Proxmox Backup
    Server's ``vm/<id>`` / ``ct/<id>`` namespaces), then falls back to a
    storage-content lookup that reads the archive's ``subtype`` -- robust
    against renamed or non-standard archive names.
    """
    a = archive.lower()
    if "vzdump-qemu-" in a or "backup/vm-" in a:
        return "qemu"
    if "vzdump-lxc-" in a or "backup/ct-" in a:
        return "lxc"
    # PBS namespaces: the guest-type segment is always followed by the
    # numeric VMID (``backup/vm/100/...``, ``backup/ns/<ns>/ct/200/...``).
    # Anchoring on the id avoids misreading a *namespace* named "vm"/"ct".
    m = re.search(r"(?:^|/)(vm|ct)/\d+(?:/|$)", a)
    if m:
        return "qemu" if m.group(1) == "vm" else "lxc"

    # Fallback: look the volid up in its source storage's content listing and
    # read the type Proxmox itself reports.
    src_storage = archive.split(":", 1)[0] if ":" in archive else ""
    if not src_storage:
        return None
    content = client.get(
        node, f"nodes/{node}/storage/{src_storage}/content", content="backup",
    )
    if not isinstance(content, list):
        return None
    for item in content:
        if not isinstance(item, dict) or item.get("volid") != archive:
            continue
        subtype = (item.get("subtype") or item.get("vmtype") or "").lower()
        if subtype in ("qemu", "lxc"):
            return subtype
        fmt = (item.get("format") or "").lower()
        if "vma" in fmt or "qemu" in fmt:
            return "qemu"
        if "tar" in fmt or "lxc" in fmt:
            return "lxc"
    return None


def register_vm_tools(mcp: MCPServer, client: ProxmoxClient) -> None:
    """Register all Proxmox VM/CT lifecycle management tools."""

    @mcp.tool()
    def proxmox_vm_start(node: str, vmid: int) -> dict[str, Any]:
        """Start a stopped VM or container.

        Use when a VM/CT needs to be powered on.
        Provide the node name and VMID. Auto-detects VM vs container.
        Returns the task UPID on success for tracking the operation.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/start")
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "start", "upid": result}

    @mcp.tool()
    def proxmox_vm_stop(node: str, vmid: int, force: bool = False) -> dict[str, Any]:
        """Stop a running VM or container.

        Use to shut down a VM/CT. Set force=true for an immediate hard stop
        (equivalent to pulling the power cord -- use only when a clean shutdown fails).
        Default is a clean ACPI shutdown for VMs or clean stop for containers.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        endpoint = "stop" if force else "shutdown"
        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/{endpoint}")
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": endpoint, "force": force, "upid": result}

    @mcp.tool()
    def proxmox_vm_restart(node: str, vmid: int) -> dict[str, Any]:
        """Restart a running VM or container (clean reboot).

        Use when a VM/CT needs to be rebooted. Sends an ACPI reboot signal for VMs
        or a clean restart for containers. If the VM is unresponsive, stop it with force=true first,
        then start it again.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        # Both QEMU and LXC use /status/reboot (PVE 7+). LXC does not expose /status/restart.
        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/status/reboot")
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "restart", "upid": result}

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

        create_params = dict(config or {})
        # Without the key, PVE 9 creates the container unprivileged but PVE 8
        # creates it privileged. Ask for unprivileged on both; an explicit
        # ``unprivileged: 0`` goes through the confirmation gate instead. A
        # restore keeps the backup's own value, as PVE does.
        if vm_type == "lxc" and "unprivileged" not in create_params and _falsy(create_params.get("restore")):
            create_params["unprivileged"] = 1
        result = client.post(node, f"nodes/{node}/{vm_type}", vmid=vmid, **create_params)
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "type": vm_type, "action": "create", "upid": result}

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
          clone; combined with a linked clone Proxmox rejects or ignores it.
        - target: node that will hold the clone (defaults to the source node).
          A cross-node clone needs the source disks on shared storage, or a full clone.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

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
        if isinstance(result, dict) and "error" in result:
            return result
        return {
            "src_vmid": vmid,
            "new_vmid": newid,
            "name": name,
            "node": node,
            "action": "clone",
            "upid": result,
        }

    @mcp.tool()
    def proxmox_vm_migrate(node: str, vmid: int, target_node: str) -> dict[str, Any]:
        """Migrate a VM or container to another Proxmox node.

        Use to move a VM/CT from one node to another (e.g., for maintenance or load balancing).
        The VM can be running (live migration) or stopped.
        Provide the current node, VMID, and the target node name.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/migrate", target=target_node)
        if isinstance(result, dict) and "error" in result:
            return result
        return {
            "vmid": vmid,
            "src_node": node,
            "dst_node": target_node,
            "action": "migrate",
            "upid": result,
        }

    @mcp.tool()
    def proxmox_vm_config(
        node: str,
        vmid: int,
        updates: dict[str, Any] | None = None,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Read or modify the configuration of a VM or container.

        Without 'updates': returns the full current configuration.
        With 'updates': applies the provided config changes (e.g., {"memory": 4096, "cores": 4}).
        Use to inspect or change VM settings like memory, CPU cores, network, disks, etc.
        Pass ``fields=[...]`` (read-only mode) to trim the returned ``config``
        blob -- helpful because full VM configs can be large (dozens of
        disk/net/hostpci keys). Ignored when ``updates`` is given.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        if updates is None:
            data = client.get(node, f"nodes/{node}/{vm_type}/{vmid}/config")
            if isinstance(data, dict) and "error" in data:
                return data
            return {
                "vmid": vmid,
                "node": node,
                "type": vm_type,
                "config": filter_fields(data, fields),
            }

        result = client.put(node, f"nodes/{node}/{vm_type}/{vmid}/config", **updates)
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "config_update", "applied": updates}

    @mcp.tool()
    def proxmox_snapshot_list(node: str, vmid: int) -> dict[str, Any]:
        """List all snapshots for a VM or container.

        Returns the snapshot hierarchy including names, descriptions, and creation times.
        """
        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        result = client.get(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot")
        if isinstance(result, dict) and "error" in result:
            return result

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
        if dry_run:
            return {"status": "dry_run", "message": f"Would create snapshot {snapname!r} for VM/CT {vmid} on {node}."}

        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        params = {"snapname": snapname}
        if description:
            params["description"] = description
        if vmstate:
            if vm_type == "lxc":
                return {"error": "vmstate=True is only supported for QEMU VMs, not LXC containers."}

            status_data = client.get(node, f"nodes/{node}/{vm_type}/{vmid}/status/current")
            is_running = isinstance(status_data, dict) and status_data.get("status") == "running"
            if not is_running:
                return {"error": "vmstate=True requires the VM to be running to capture RAM."}

            params["vmstate"] = 1

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot", **params)
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "snapshot_create", "snapname": snapname, "upid": result}

    @mcp.tool()
    def proxmox_snapshot_rollback(node: str, vmid: int, snapname: str, dry_run: bool = False) -> dict[str, Any]:
        """Roll back a VM or container to a previous snapshot.

        Restores the guest to the exact state of the named snapshot.
        Use proxmox_snapshot_list to find the correct snapname.
        """
        if dry_run:
            return {"status": "dry_run", "message": f"Would roll back VM/CT {vmid} on {node} to snapshot {snapname!r}."}

        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        result = client.post(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}/rollback")
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "snapshot_rollback", "snapname": snapname, "upid": result}

    @mcp.tool()
    def proxmox_snapshot_delete(node: str, vmid: int, snapname: str, dry_run: bool = False) -> dict[str, Any]:
        """Delete a VM or container snapshot.

        Removes the snapshot from the storage backing the VM.
        """
        if dry_run:
            return {"status": "dry_run", "message": f"Would delete snapshot {snapname!r} from VM/CT {vmid} on {node}."}

        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        result = client.delete(node, f"nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}")
        if isinstance(result, dict) and "error" in result:
            return result
        return {"vmid": vmid, "node": node, "action": "snapshot_delete", "snapname": snapname, "upid": result}

    @mcp.tool()
    def proxmox_backup_create(node: str, vmid: int, storage: str, mode: str = "snapshot", compress: str = "zstd", notes: str = "") -> dict[str, Any]:
        """Create a new backup of a VM or container.

        Args:
            storage: The storage pool where the backup will be saved (e.g. 'local', 'pbs', 'nfs').
            mode: 'stop', 'suspend', or 'snapshot' (default is 'snapshot' for zero downtime).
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

        vm_type = _detect_vm_type(client, node, vmid)
        if not vm_type:
            return {"error": f"VM/CT {vmid} not found on node '{node}'. Check VMID and node name."}

        params = {
            "vmid": vmid,
            "storage": storage,
            "mode": mode,
            "compress": compress,
        }
        if notes:
            params["notes-template"] = notes_template

        result = client.post(node, f"nodes/{node}/vzdump", **params)
        if isinstance(result, dict) and "error" in result:
            return {"status": "error", "error": result["error"]}
        return {"status": "success", "vmid": vmid, "node": node, "action": "backup_create", "storage": storage, "upid": result}

    @mcp.tool()
    def proxmox_backup_list(node: str, storage: str, vmid: int | None = None) -> dict[str, Any]:
        """List available backups (vzdump archives) on a specific storage pool.

        Args:
            storage: The storage pool to query (e.g. 'local', 'pbs', 'nfs').
            vmid: Filter backups by a specific VM/CT.
        """
        params = {"content": "backup"}
        if vmid is not None:
            params["vmid"] = vmid

        data = client.get(node, f"nodes/{node}/storage/{storage}/content", **params)
        if isinstance(data, dict) and "error" in data:
            return data

        if not isinstance(data, list):
            return {"backups": []}

        backups = []
        for backup in data:
            backups.append({
                "volid": backup.get("volid"),
                "vmid": backup.get("vmid"),
                "format": backup.get("format"),
                "size_gb": round(backup.get("size", 0) / 1073741824, 2),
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
        if isinstance(result, dict) and "error" in result:
            return {"status": "error", "error": result["error"]}
        return {"status": "success", "vmid": vmid, "node": node, "action": "backup_restore", "archive": archive, "upid": result}
