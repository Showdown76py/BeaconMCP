"""High-level aggregator tools that collapse multi-call workflows into one.

Rationale
---------
A typical diagnostic session in an MCP client looks like:
``list_nodes`` -> ``list_vms`` -> ``storage_status`` -> ``node_status`` -> ``get_logs``.
That's five tool calls, five round-trips, and a lot of repeated JSON.

The helpers in this module return the same information in one call each, at
the cost of slightly larger payloads. Clients keep full access to the
fine-grained tools; these aggregators exist so the LLM can pick a shorter
path when it doesn't yet know what it's looking for.

All aggregators are careful to:
* gracefully downgrade if a capability is missing (no SSH -> no SSH facts;
  no BMC registry -> no hardware facts).
* report errors inline per node/VM rather than failing the whole call, so the
  caller can still work with the partial view.
"""

from __future__ import annotations

import asyncio
import fnmatch
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..config import Config
from ..utils import filter_fields
from .client import ProxmoxClient


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# Cap on concurrent Proxmox/BMC fan-outs. Small homelab clusters (3-10 nodes)
# fit comfortably; bigger clusters still benefit from parallelism without
# hammering the API with hundreds of simultaneous TLS handshakes.
_MAX_PARALLEL = 8


def _parallel_map(fn: Any, items: list[Any]) -> list[Any]:
    """Run ``fn(item)`` for each item in parallel threads, preserving order.

    Keeps aggregator fan-out roughly linear in the slowest node rather than
    serial sum-of-all-nodes. Errors bubble back as the function's normal
    return shape (each helper already returns error dicts inline), so we
    don't catch here.
    """
    if not items:
        return []
    if len(items) == 1:
        return [fn(items[0])]
    with ThreadPoolExecutor(max_workers=min(_MAX_PARALLEL, len(items))) as ex:
        return list(ex.map(fn, items))


def _collect_node_summaries(client: ProxmoxClient) -> list[dict[str, Any]]:
    """One row per configured node with key health metrics.

    Mirrors ``proxmox_list_nodes`` but keeps only the fields cluster_overview
    actually needs to stay token-efficient.
    """
    def _one(node_name: str) -> dict[str, Any]:
        data = client.get(node_name, "nodes")
        if isinstance(data, dict) and "error" in data:
            return {"name": node_name, "status": "unreachable", "error": data["error"]}
        if not isinstance(data, list):
            return {"name": node_name, "status": "unknown"}
        for node in data:
            if node.get("node") != node_name:
                continue
            return {
                "name": node_name,
                "status": node.get("status", "unknown"),
                "cpu": round(node.get("cpu", 0) * 100, 1),
                "mem_used_gb": round(node.get("mem", 0) / 1073741824, 1),
                "mem_total_gb": round(node.get("maxmem", 0) / 1073741824, 1),
                "uptime_h": round(node.get("uptime", 0) / 3600, 1),
            }
        return {"name": node_name, "status": "unknown"}

    return _parallel_map(_one, list(client.configured_nodes))


def _collect_vm_summaries(
    client: ProxmoxClient, target_nodes: list[str] | None = None
) -> tuple[list[dict[str, Any]], int]:
    """Flat list of VMs across one or more nodes + total count.

    Returns a flat list (not nested by node) because callers that use this
    helper want to filter/count across the whole set; the per-node nesting
    shape is already available via ``proxmox_list_vms``.
    """
    nodes = list(target_nodes or client.configured_nodes)

    # Each node needs a qemu + lxc fetch. Flatten to (node, vm_type) tuples
    # so the whole fan-out runs in parallel instead of 2 * N serial calls.
    tasks = [(n, t) for n in nodes for t in ("qemu", "lxc")]

    def _one(task: tuple[str, str]) -> list[dict[str, Any]]:
        n, vm_type = task
        data = client.get(n, f"nodes/{n}/{vm_type}")
        if not isinstance(data, list):
            return []
        return [{
            "node": n,
            "vmid": vm.get("vmid"),
            "name": vm.get("name", ""),
            "status": vm.get("status"),
            "type": vm_type,
            "cpu_pct": round(vm.get("cpu", 0) * 100, 1),
            "mem_used_mb": round(vm.get("mem", 0) / 1048576, 0),
        } for vm in data]

    rows: list[dict[str, Any]] = []
    for chunk in _parallel_map(_one, tasks):
        rows.extend(chunk)
    rows.sort(key=lambda v: (v.get("node", ""), v.get("vmid", 0)))
    return rows, len(rows)


def _collect_storage_summaries(client: ProxmoxClient) -> list[dict[str, Any]]:
    def _per_node(n: str) -> list[dict[str, Any]]:
        data = client.get(n, f"nodes/{n}/storage")
        if isinstance(data, dict) and "error" in data:
            return [{"node": n, "error": data["error"]}]
        if not isinstance(data, list):
            return []
        # Fan out the per-pool status queries within a node too -- 4+ pools
        # per node is common (local, zfs, nfs, cephfs).
        pools = [s for s in data if s.get("storage")]

        def _pool(s: dict[str, Any]) -> dict[str, Any]:
            name = s["storage"]
            status = client.get(n, f"nodes/{n}/storage/{name}/status")
            used = total = 0
            if isinstance(status, dict) and "error" not in status:
                used = status.get("used", 0)
                total = status.get("total", 0)
            return {
                "node": n,
                "name": name,
                "type": s.get("type"),
                "used_gb": round(used / 1073741824, 1),
                "total_gb": round(total / 1073741824, 1),
                "usage_pct": round(used / total * 100, 1) if total > 0 else 0,
            }

        return _parallel_map(_pool, pools)

    rows: list[dict[str, Any]] = []
    for chunk in _parallel_map(_per_node, list(client.configured_nodes)):
        rows.extend(chunk)
    return rows


def _guest_locations(client: ProxmoxClient) -> dict[int, list[tuple[str, str]]]:
    """Collect complete inventory once before resolving any bulk target."""
    locations: dict[int, list[tuple[str, str]]] = {}
    for n in client.configured_nodes:
        for vm_type in ("qemu", "lxc"):
            data = client.get(n, f"nodes/{n}/{vm_type}")
            if not isinstance(data, list):
                raise ValueError(
                    f"Cannot establish unique guest location: inventory unavailable for {n}/{vm_type}. "
                    "Verify the target and use an explicit node with a single-guest tool."
                )
            for vm in data:
                if not isinstance(vm, dict) or not str(vm.get("vmid", "")).isdigit():
                    raise ValueError(
                        f"Cannot establish unique guest location: incomplete inventory for {n}/{vm_type}. "
                        "Verify the target and use an explicit node with a single-guest tool."
                    )
                locations.setdefault(int(vm["vmid"]), []).append((n, vm_type))
    return locations


async def _bmc_summary(bmc_registry: dict, config: Config, node: str) -> dict[str, Any] | None:
    """Return a short BMC status blurb for the given node, if one is mapped.

    Heuristic: a BMC device is "attached" to a node when its ``jump_host``
    matches the node name. That's how HP iLO setups tend to be declared and
    is the only mapping the config currently exposes.
    """
    if not bmc_registry:
        return None
    matches = [d for d in config.bmc_devices if d.jump_host == node]
    if not matches:
        return None
    device = matches[0]
    client = bmc_registry.get(device.id)
    if not client:
        return {"device_id": device.id, "error": "BMC device in config but not in registry"}
    try:
        power = await client.power_status()
        health = await client.health()
    except Exception as exc:  # noqa: BLE001  -- surface anything as a soft error
        return {"device_id": device.id, "error": str(exc)}
    return {
        "device_id": device.id,
        "type": device.type,
        "power": power.get("power_status") if isinstance(power, dict) else None,
        "health_summary": {
            k: v
            for k, v in (health.items() if isinstance(health, dict) else [])
            if k in ("overall", "fans", "temperatures", "power_supplies")
        },
    }


def _recent_errors(client: ProxmoxClient, node: str, limit: int = 20) -> list[dict[str, Any]]:
    """Pull the last ``limit`` failed tasks on ``node``.

    Proxmox exposes task exit status as a string: "OK" for success, anything
    else (including "unknown", actual error strings) means not-ok.
    """
    data = client.get(node, f"nodes/{node}/tasks", limit=limit)
    if not isinstance(data, list):
        return []
    errors = []
    for t in data:
        status = t.get("status", "")
        if status and status != "OK":
            errors.append({
                "upid": t.get("upid"),
                "type": t.get("type"),
                "status": status,
                "user": t.get("user"),
                "starttime": t.get("starttime"),
                "endtime": t.get("endtime"),
            })
    return errors


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aggregator_tools(
    mcp: MCPServer,
    proxmox_client: ProxmoxClient,
    config: Config,
    bmc_registry: dict | None = None,
) -> None:
    """Register the four aggregator tools.

    ``bmc_registry`` is accepted as a plain dict (device_id -> BMCClient)
    rather than importing the type, so this module can be registered even
    when BMC support is disabled.
    """

    bmc_registry = bmc_registry or {}

    @mcp.tool()
    def cluster_overview(
        include_storage: bool = True,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Return cluster state (nodes + VMs + optional storage) in one call.

        Use this as the first diagnostic step -- it replaces
        ``proxmox_list_nodes`` + ``proxmox_list_vms`` + ``proxmox_storage_status``.
        Set ``include_storage=False`` to skip storage (saves the per-pool status
        roundtrip on large clusters). Pass ``fields=[...]`` to trim each entry
        to only the keys you need (applied uniformly to nodes/vms/storage).
        """
        nodes = _collect_node_summaries(proxmox_client)
        vms, total_vms = _collect_vm_summaries(proxmox_client)
        out: dict[str, Any] = {
            "nodes": filter_fields(nodes, fields),
            "vms": filter_fields(vms, fields),
            "total_vms": total_vms,
        }
        if include_storage:
            out["storage"] = filter_fields(_collect_storage_summaries(proxmox_client), fields)
        return out

    @mcp.tool()
    async def cluster_health(node: str = "") -> dict[str, Any]:
        """Aggregate health signals for one node (or all nodes): metrics + BMC + recent errors.

        Collapses ``proxmox_node_status`` + ``bmc_health_status`` +
        ``proxmox_get_tasks`` into one call. When ``node`` is empty every
        configured node is scanned. BMC data is only attached for nodes that
        have a BMC device declared with ``jump_host: <node>``.
        """
        target_nodes = [node] if node else list(proxmox_client.configured_nodes)

        async def _one(n: str) -> dict[str, Any]:
            # Offload the blocking Proxmox calls to a thread so we can run the
            # BMC await + Proxmox fetch in parallel per node, and every node in
            # parallel overall via gather.
            loop = asyncio.get_running_loop()
            status_task = loop.run_in_executor(
                None, lambda: proxmox_client.get(n, f"nodes/{n}/status"),
            )
            errors_task = loop.run_in_executor(
                None, lambda: _recent_errors(proxmox_client, n, limit=20),
            )
            bmc_task = _bmc_summary(bmc_registry, config, n)
            status, errors, bmc = await asyncio.gather(status_task, errors_task, bmc_task)
            if isinstance(status, dict) and "error" in status:
                return {"node": n, "error": status["error"]}
            entry: dict[str, Any] = {
                "node": n,
                "cpu_pct": round(status.get("cpu", 0) * 100, 1),
                "mem_used_gb": round(status.get("memory", {}).get("used", 0) / 1073741824, 1),
                "mem_total_gb": round(status.get("memory", {}).get("total", 0) / 1073741824, 1),
                "uptime_h": round(status.get("uptime", 0) / 3600, 1),
                "kernel": status.get("kversion"),
                "pve_version": status.get("pveversion"),
            }
            if bmc is not None:
                entry["bmc"] = bmc
            entry["recent_errors"] = errors
            return entry

        results = list(await asyncio.gather(*[_one(n) for n in target_nodes]))
        if node:
            return results[0] if results else {"error": f"Node {node!r} not configured."}
        return {"nodes": results}

    @mcp.tool()
    def vm_find(pattern: str, node: str = "") -> dict[str, Any]:
        """Find VMs/CTs by name using glob (``web-*``) or substring (``db``).

        Returns a compact hit list so the caller can follow up with
        ``proxmox_vm_status`` or ``vm_bulk_action``. Omit ``node`` to search
        across every configured node.
        """
        target_nodes = [node] if node else None
        vms, _ = _collect_vm_summaries(proxmox_client, target_nodes)
        pat = pattern.strip()
        is_glob = any(ch in pat for ch in "*?[")
        hits: list[dict[str, Any]] = []
        for vm in vms:
            name = vm.get("name", "")
            if is_glob:
                if fnmatch.fnmatchcase(name, pat):
                    hits.append(vm)
            elif pat.lower() in name.lower():
                hits.append(vm)
        return {"pattern": pat, "total": len(hits), "vms": hits}

    @mcp.tool()
    def vm_bulk_action(
        vmids: list[int],
        action: str,
        force: bool = False,
    ) -> dict[str, Any]:
        """Run ``start``/``stop``/``restart`` on many VMs/CTs in parallel.

        Locates each VMID across all configured nodes, fires the action, and
        collects per-VM UPIDs (or errors). Without a complete inventory it cannot
        distinguish a unique guest from another guest with the same ID on an
        independent Proxmox installation. If a node is unreachable, verify the
        intended target and use an explicit node with a single-guest tool.
        ``force`` applies only to stop.
        Restart is always a graceful reboot; forced restart is not supported.
        Capped at 50 VMs per call to prevent runaway fan-out; split larger lists client-side.
        """
        valid_actions = {"start", "stop", "restart"}
        if action not in valid_actions:
            return {"error": f"Unsupported action {action!r}. Use one of {sorted(valid_actions)}."}

        if force and action != "stop":
            return {"error": "force is supported only with stop; restart is graceful."}

        # Hard cap. A typo like `vm_bulk_action(range(1, 10000), "stop")` should
        # fail loud, not take down a cluster. 50 covers legit bulk ops on any
        # homelab-scale setup.
        _MAX_BULK = 50
        if len(vmids) > _MAX_BULK:
            return {
                "error": f"Too many VMIDs ({len(vmids)}); cap is {_MAX_BULK} per call. "
                "Split into multiple calls.",
            }
        # Dedupe while preserving order -- repeated VMIDs are almost always a
        # caller bug and doing the same stop/start twice is never what they want.
        seen: set[int] = set()
        unique_vmids = [v for v in vmids if not (v in seen or seen.add(v))]

        try:
            locations = _guest_locations(proxmox_client)
        except ValueError as exc:
            return {"action": action, "total": len(unique_vmids), "ok": 0,
                    "results": [{"vmid": v, "error": str(exc)} for v in unique_vmids]}

        def _one(vmid: int) -> dict[str, Any]:
            matches = locations.get(vmid, [])
            if len(matches) > 1:
                return {"vmid": vmid, "error": "Guest ID is ambiguous across configured nodes; use an explicit node with a single-guest tool."}
            if not matches:
                return {"vmid": vmid, "error": "not found"}
            n, vm_type = matches[0]
            verb = {"start": "start", "stop": "stop" if force else "shutdown", "restart": "reboot"}[action]
            endpoint = f"nodes/{n}/{vm_type}/{vmid}/status/{verb}"
            resp = proxmox_client.post(n, endpoint)
            if isinstance(resp, dict) and "error" in resp:
                return {"vmid": vmid, "node": n, "error": resp["error"]}
            upid = resp if isinstance(resp, str) else (
                resp.get("upid") if isinstance(resp, dict) else None
            )
            if not upid:
                return {"vmid": vmid, "node": n, "error": "Operation submission not confirmed."}
            return {"vmid": vmid, "node": n, "type": vm_type, "upid": upid}

        results = _parallel_map(_one, unique_vmids)
        ok = sum(1 for r in results if "upid" in r)
        return {"action": action, "total": len(results), "ok": ok, "results": results}
