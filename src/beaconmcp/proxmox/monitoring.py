from __future__ import annotations

import math
import re
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..utils import filter_fields
from .client import ProxmoxClient, parallel_map, valid_segment
from .tasks import list_tasks, task_entries, task_status


_MB = 1024**2
_GB = 1024**3


def metric(value: Any, divisor: float = 1, digits: int = 1) -> float | None:
    if type(value) not in (int, float) or value < 0:
        return None
    try:
        scaled = value / divisor
    except OverflowError:
        return None
    return round(scaled, digits) if math.isfinite(scaled) else None


def _rows(rows: list[dict[str, Any]], fields: list[str] | None) -> list[dict[str, Any]]:
    return [row if "error" in row else filter_fields(row, fields) for row in rows]


def _verified(data: Any, node: str) -> bool:
    return (
        isinstance(data, dict)
        and "error" not in data
        and not data.get("errors")
        and not data.get("partial")
        and data.get("node", node) == node
    )


def node_summaries(client: ProxmoxClient, *, include_peers: bool = False) -> list[dict[str, Any]]:
    nodes = client.configured_nodes
    results = {}
    peers = {}
    for source, data in zip(nodes, parallel_map(lambda n: client.get(n, "nodes"), nodes)):
        if isinstance(data, dict) and "error" in data:
            results[source] = {"name": source, "status": "unreachable", "error": data["error"]}
            continue
        for row in data if isinstance(data, list) else []:
            if not isinstance(row, dict) or not valid_segment(row.get("node")):
                continue
            name = row["node"]
            if name != source and (not include_peers or name in nodes):
                continue
            target = results if name == source else peers
            if not _verified(row, name) or (name == source and name in results):
                target[name] = {
                    "name": name, "status": "unknown", "error": "Incomplete or conflicting node inventory.",
                }
                continue
            target[name] = {
                "name": name,
                "status": row.get("status") or "unknown",
                "cpu": metric(row.get("cpu"), 0.01),
                "mem_used_gb": metric(row.get("mem"), _GB),
                "mem_total_gb": metric(row.get("maxmem"), _GB),
                "uptime_h": metric(row.get("uptime"), 3600),
            }
        if source not in results:
            results[source] = {
                "name": source,
                "status": "unknown",
                "error": "The configured node is missing from its own inventory.",
            }
    return [*results.values(), *peers.values()]


def node_status(client: ProxmoxClient, node: str) -> dict[str, Any]:
    data = client.get(node, f"nodes/{node}/status")
    if isinstance(data, dict) and data.get("error"):
        return {"error": data["error"]}
    if not data or not _verified(data, node):
        return {"error": "Invalid Proxmox node status."}
    cpu = data.get("cpuinfo")
    result = {
        "node": node,
        "cpu_cores": cpu.get("cores") if isinstance(cpu, dict) else None,
        "cpu_model": cpu.get("model") if isinstance(cpu, dict) else None,
        "cpu_pct": metric(data.get("cpu"), 0.01),
        "uptime_h": metric(data.get("uptime"), 3600),
        "kernel_version": data.get("kversion"),
        "pve_version": data.get("pveversion"),
    }
    for key, prefix in (("memory", "mem"), ("swap", "swap"), ("rootfs", "rootfs")):
        values = data.get(key)
        for reading in ("used", "total"):
            value = values.get(reading) if isinstance(values, dict) else None
            result[f"{prefix}_{reading}_gb"] = metric(value, _GB)
    return result


def guest_id(value: Any) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{2,8}", value):
        return int(value)
    return value if type(value) is int and 100 <= value <= 999_999_999 else None


def _guest_matches(data: Any, node: str, kind: str, vmid: int) -> bool:
    return (
        _verified(data, node)
        and data.get("type", kind) == kind
        and guest_id(data.get("vmid", vmid)) == vmid
    )


def guest_config(client: ProxmoxClient, node: str, kind: str, vmid: int) -> dict[str, Any]:
    data = client.get(node, f"nodes/{node}/{kind}/{vmid}/config")
    if isinstance(data, dict) and data.get("error"):
        return {"error": data["error"]}
    if not _guest_matches(data, node, kind, vmid):
        return {"error": "Invalid guest configuration."}
    return data


def guest_status(client: ProxmoxClient, node: str, vmid: int) -> dict[str, Any]:
    if guest_id(vmid) is None:
        return {"error": "Use a Proxmox VMID between 100 and 999999999."}
    for kind in ("qemu", "lxc"):
        data = client.get(node, f"nodes/{node}/{kind}/{vmid}/status/current")
        if isinstance(data, dict) and "error" in data:
            if len(data) == 1 and "does not exist" in str(data["error"]).lower():
                continue
            return {"error": data["error"] or "Invalid guest status."}
        if (
            not _guest_matches(data, node, kind, vmid)
            or not isinstance(data.get("status"), str)
            or not data["status"].strip()
        ):
            return {"error": f"Could not verify {kind} {vmid} on node '{node}'."}
        return {**data, "type": kind}
    return {"error": f"VM/CT {vmid} not found on node '{node}'. Check the VMID and node name."}


def _guest_metrics(vm: dict[str, Any], kind: str) -> dict[str, Any]:
    return {
        "name": vm["name"] if isinstance(vm.get("name"), str) else "",
        "status": vm.get("status"),
        "type": kind,
        "cpu_pct": metric(vm.get("cpu"), 0.01),
        "mem_used_mb": metric(vm.get("mem"), _MB, 0),
        "mem_max_mb": metric(vm.get("maxmem"), _MB, 0),
        "uptime_h": metric(vm.get("uptime"), 3600),
    }


def guest_inventory(client: ProxmoxClient, nodes: list[str]) -> dict[str, list[dict[str, Any]]]:
    queries = [(node, kind) for node in nodes for kind in ("qemu", "lxc")]

    def read(query: tuple[str, str]) -> Any:
        node, kind = query
        return client.get(node, f"nodes/{node}/{kind}")

    by_node: dict[str, list[dict[str, Any]]] = {n: [] for n in nodes}
    for (node, kind), data in zip(queries, parallel_map(read, queries)):
        entries = by_node[node]
        if not isinstance(data, list):
            error = data.get("error") if isinstance(data, dict) else None
            entries.append({"type": kind, "error": error or "Invalid guest inventory."})
            continue
        for vm in data:
            vmid = guest_id(vm.get("vmid")) if isinstance(vm, dict) else None
            if vmid is None or not _guest_matches(vm, node, kind, vmid):
                entries.append({"type": kind, "error": "Invalid guest in inventory."})
                continue
            disk = vm.get("disk")
            entries.append({
                "vmid": vmid,
                **_guest_metrics(vm, kind),
                # qemu reports 0 when disk usage is unavailable
                "disk_used_gb": None if kind == "qemu" and disk == 0 else metric(disk, _GB),
            })
    for entries in by_node.values():
        entries.sort(key=lambda v: v.get("vmid", 0))
    return by_node


def _flag(value: Any) -> bool | None:
    if value in (0, "0"):
        return False
    if value in (1, "1"):
        return True
    return None


def storage_inventory(client: ProxmoxClient, nodes: list[str]) -> dict[str, list[dict[str, Any]]]:
    by_node: dict[str, list[dict[str, Any]]] = {n: [] for n in nodes}
    pending = []
    for node, data in zip(nodes, parallel_map(lambda n: client.get(n, f"nodes/{n}/storage"), nodes)):
        if not isinstance(data, list):
            error = data.get("error") if isinstance(data, dict) else None
            by_node[node].append({"error": error or "Invalid storage inventory."})
            continue
        for pool in data:
            if not isinstance(pool, dict) or not valid_segment(pool.get("storage")):
                by_node[node].append({"error": "Invalid storage identifier."})
                continue
            entry = {
                "name": pool["storage"],
                "type": pool.get("type"),
                "content": pool.get("content"),
                "enabled": _flag(pool.get("enabled")),
                "active": _flag(pool.get("active")),
            }
            by_node[node].append(entry)
            if not _verified(pool, node):
                entry["error"] = "Invalid storage inventory entry."
                _storage_metrics(entry, {})
            elif entry["enabled"] is False or entry["active"] is False:
                _storage_metrics(entry, {})
            elif pool.get("used") is not None and pool.get("total") is not None:
                _storage_metrics(entry, pool)
            else:
                pending.append((node, entry))

    def status(pair: tuple[str, dict[str, Any]]) -> Any:
        n, entry = pair
        return client.get(n, f"nodes/{n}/storage/{entry['name']}/status")

    # keep the optional pool requests in one bounded batch across all nodes
    for (node, entry), reply in zip(pending, parallel_map(status, pending)):
        if not _verified(reply, node) or reply.get("storage", entry["name"]) != entry["name"]:
            error = reply.get("error") if isinstance(reply, dict) else None
            entry["error"] = error or "Invalid storage status."
            reply = {}
        _storage_metrics(entry, reply)
    return by_node


def _storage_metrics(entry: dict[str, Any], data: dict[str, Any]) -> None:
    used, total = data.get("used"), data.get("total")
    entry["used_gb"] = metric(used, _GB)
    entry["total_gb"] = metric(total, _GB)
    entry["usage_pct"] = None
    if entry["used_gb"] is not None and entry["total_gb"] is not None and total > 0:
        entry["usage_pct"] = metric(used / total, 0.01)


def register_monitoring_tools(mcp: MCPServer, client: ProxmoxClient) -> None:
    """Register all Proxmox monitoring and diagnostic tools."""

    @mcp.tool()
    def proxmox_list_nodes(fields: list[str] | None = None) -> dict[str, Any]:
        """List all Proxmox cluster nodes with their status (online/offline).

        Use this as the first step when diagnosing cluster health or checking which nodes are available.
        Pass ``fields=[...]`` to trim each entry to only the keys you need
        (e.g. ``["name", "status"]``).
        Returns: {"nodes": [{name, status, cpu, mem_used_gb, mem_total_gb, uptime_h}]}.
        If a node appears offline, use bmc_health_status to check if it's a hardware issue,
        or ssh_run to try reaching it directly.
        """
        return {"nodes": _rows(node_summaries(client, include_peers=True), fields)}

    @mcp.tool()
    def proxmox_node_status(node: str, fields: list[str] | None = None) -> dict[str, Any]:
        """Get detailed status of a specific Proxmox node: CPU, RAM, disk, uptime, kernel, PVE version.

        Use after proxmox_list_nodes to drill into a specific node.
        Provide the node name (e.g., 'pve1').
        Returns: {node, cpu_cores, cpu_model, cpu_pct, mem_used_gb, mem_total_gb,
        swap_used_gb, swap_total_gb, rootfs_used_gb, rootfs_total_gb, uptime_h,
        kernel_version, pve_version}.
        """
        result = node_status(client, node)
        return result if "error" in result else filter_fields(result, fields)

    @mcp.tool()
    def proxmox_list_vms(node: str = "", fields: list[str] | None = None) -> dict[str, Any]:
        """List all VMs and containers with their status and resource usage.

        Use to get an overview of what's running on the cluster.
        Omit 'node' to list VMs across all configured nodes.
        Provide a node name (e.g., 'pve1') to list only that node's VMs.
        Returns: {"vms": {"<node>": [{vmid, name, status, type, cpu_pct,
        mem_used_mb, mem_max_mb, disk_used_gb, uptime_h}]}, "total": N}.
        Per-node errors appear as {"error": "..."} entries in that node's list.
        """
        by_node = guest_inventory(client, [node] if node else client.configured_nodes)
        total = sum("vmid" in row for entries in by_node.values() for row in entries)
        return {"vms": {n: _rows(rows, fields) for n, rows in by_node.items()}, "total": total}

    @mcp.tool()
    def proxmox_vm_status(node: str, vmid: int, fields: list[str] | None = None) -> dict[str, Any]:
        """Get detailed status of a specific VM or container: CPU, RAM, disk I/O, network I/O, uptime.

        Use after proxmox_list_vms to drill into a specific VM.
        Provide both the node name and VMID.
        Auto-detects whether the target is a QEMU VM or LXC container.
        Pass ``fields=[...]`` to trim the response to only the keys you need
        (e.g. ``["name", "status", "cpu_pct"]``).
        Returns: {node, vmid, type, name, status, cpu_pct, cpus, mem_used_mb,
        mem_max_mb, disk_read_mb, disk_write_mb, net_in_mb, net_out_mb, uptime_h,
        pid, config_summary: {cores, mem_mb, description}}.
        """
        data = guest_status(client, node, vmid)
        if "error" in data:
            return data
        result = {
            "node": node,
            "vmid": vmid,
            **_guest_metrics(data, data["type"]),
            "cpus": data.get("cpus"),
            "disk_read_mb": metric(data.get("diskread"), _MB),
            "disk_write_mb": metric(data.get("diskwrite"), _MB),
            "net_in_mb": metric(data.get("netin"), _MB),
            "net_out_mb": metric(data.get("netout"), _MB),
            "pid": data.get("pid"),
        }
        if not fields or {"config_summary", "config_error"}.intersection(fields):
            config = guest_config(client, node, data["type"], vmid)
            if "error" in config:
                result["config_error"] = config["error"]
            else:
                result["config_summary"] = {
                    "cores": config.get("cores"),
                    "mem_mb": config.get("memory"),
                    "description": config.get("description", ""),
                }
        if fields and "config_summary" in fields:
            fields = [*fields, "config_error"]
        return filter_fields(result, fields)

    @mcp.tool()
    def proxmox_get_logs(node: str, source: str = "syslog", limit: int = 50) -> dict[str, Any]:
        """Retrieve system logs from a Proxmox node.

        Use to diagnose system-level issues, crashes, or service failures.
        Set 'source' to 'syslog' for system logs or 'tasks' for Proxmox task logs.
        Adjust 'limit' to control how many log lines to return (default 50, max 500).
        """
        limit = min(500, max(1, limit))
        if source == "tasks":
            entries = task_entries(client, node, limit)
            if len(entries) == 1 and "error" in entries[0]:
                return entries[0]
            return {"node": node, "source": "tasks", "entries": entries}
        if source != "syslog":
            return {"error": "Use 'syslog' or 'tasks' for source."}

        data = client.get(node, f"nodes/{node}/syslog", limit=limit)
        if isinstance(data, dict) and "error" in data:
            return data
        if not isinstance(data, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("t"), str) for row in data[:limit]
        ):
            return {"error": "Invalid syslog response."}
        return {"node": node, "source": "syslog", "lines": [row["t"] for row in data[:limit]]}

    @mcp.tool()
    def proxmox_get_tasks(node: str = "", limit: int = 20, fields: list[str] | None = None) -> dict[str, Any]:
        """List active and archived tasks, up to 1–500 per node.

        Omit node for all configured nodes. Returns tasks grouped by node
        and a total of valid entries. Each entry includes upid, node, type,
        id, status, exitstatus, state, user, starttime and endtime. Use fields
        to project these keys. Errors remain visible even with a projection.
        """
        return list_tasks(client, node, limit, fields)

    @mcp.tool()
    def proxmox_task_status(node: str, upid: str) -> dict[str, Any]:
        """Check one Proxmox task using its original node and full UPID.

        Read once after submitting a lifecycle action. State is running,
        succeeded, warning, failed, cancelled or unknown. Only a stopped
        worker with exitstatus OK confirms success. On lookup failure,
        check proxmox_get_tasks before repeating the original action.
        """
        return task_status(client, node, upid)
