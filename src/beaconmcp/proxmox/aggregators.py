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
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..bmc.diagnostics import power_snapshot
from ..config import Config
from ..utils import filter_fields
from .client import MAX_PARALLEL, ProxmoxClient, parallel_map
from .monitoring import guest_id, guest_inventory, node_status, node_summaries, storage_inventory
from .tasks import submission, task_entries

_BMC_READ_TIMEOUT = 8.0


def _collect_node_summaries(client: ProxmoxClient) -> list[dict[str, Any]]:
    return node_summaries(client)


def _collect_vm_summaries(
    client: ProxmoxClient,
    target_nodes: list[str] | None = None,
    *,
    errors: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    inventory = guest_inventory(client, target_nodes or client.configured_nodes)
    rows = []
    for node, entries in inventory.items():
        for entry in entries:
            if "error" in entry:
                if errors is not None:
                    errors.append({"node": node, **entry})
            else:
                rows.append({"node": node, **entry})
    rows.sort(key=lambda row: (row["node"], row["vmid"]))
    return rows, len(rows)


def _collect_storage_summaries(client: ProxmoxClient) -> list[dict[str, Any]]:
    by_node = storage_inventory(client, client.configured_nodes)
    return [{"node": node, **entry} for node, entries in by_node.items() for entry in entries]


def overview(
    client: ProxmoxClient,
    include_storage: bool = True,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    nodes = _collect_node_summaries(client)
    errors = [
        {"node": row["name"], "type": "node", "error": row["error"]}
        for row in nodes if "error" in row
    ]
    vms, total = _collect_vm_summaries(client, errors=errors)
    result = {
        "nodes": filter_fields(nodes, fields),
        "vms": filter_fields(vms, fields),
        "total_vms": total,
    }
    if include_storage:
        storage = _collect_storage_summaries(client)
        result["storage"] = filter_fields(storage, fields)
        errors.extend({
            "node": row["node"], "type": "storage", "name": row.get("name"), "error": row["error"],
        } for row in storage if "error" in row)
    if errors:
        result.update(partial=True, errors=errors)
    return result


def _guest_locations(client: ProxmoxClient) -> dict[int, list[tuple[str, str]]]:
    locations: dict[int, list[tuple[str, str]]] = {}
    for node, entries in guest_inventory(client, client.configured_nodes).items():
        for vm in entries:
            kind = vm["type"]
            if "error" in vm:
                raise ValueError(
                    f"Cannot establish unique guest location: incomplete inventory for {node}/{kind}. "
                    "Verify the target and use an explicit node with a single-guest tool."
                )
            locations.setdefault(vm["vmid"], []).append((node, kind))
    return locations


async def _bmc_read(read: Callable[[], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
    try:
        async with asyncio.timeout(_BMC_READ_TIMEOUT):
            data = await read()
    except TimeoutError:
        return {"error": "BMC read timed out."}
    except Exception:
        return {"error": "BMC read failed."}
    if not isinstance(data, dict) or not data:
        return {"error": "Invalid BMC response."}
    return data


async def _bmc_summary(bmc_registry: dict, config: Config, node: str) -> dict[str, Any] | None:
    if not bmc_registry:
        return None
    matches = [d for d in config.bmc_devices if d.jump_host == node]
    if not matches:
        return None
    if len(matches) > 1:
        return {"error": "Several BMC devices use this jump host. Query each by device ID."}
    device = matches[0]
    client = bmc_registry.get(device.id)
    if not client:
        return {"device_id": device.id, "error": "BMC device in config but not in registry"}
    summary: dict[str, Any] = {"device_id": device.id, "type": device.type, "jump_host": node}
    power = await _bmc_read(client.power_status)
    health = await _bmc_read(client.health)
    snapshot = power_snapshot(device.id, device.type, power)
    if not snapshot or snapshot.get("power") in (None, "unknown"):
        power = {"error": power.get("error") or "No valid BMC power state was reported."}
    summary["power"] = power.get("power_status", power.get("power_state"))
    summary["health_summary"] = {
        k: v for k, v in health.items()
        if k in ("overall", "overall_health", "health_at_a_glance", "fans",
                 "temperatures", "power_supplies", "partial", "errors")
    }
    failures = []
    for source, data in (("power", power), ("health", health)):
        if data.get("error"):
            failures.append({"source": source, "error": data["error"]})
        elif data.get("partial") or data.get("errors"):
            errors = data.get("errors")
            message = errors[0] if isinstance(errors, list) and errors else "Incomplete BMC response."
            failures.append({"source": source, "error": message})
    if failures:
        summary.update(partial=True, errors=failures)
        summary["error"] = " ".join(str(item["error"]) for item in failures)
    return summary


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
        Set ``include_storage=False`` to skip storage. Pass ``fields=[...]`` to
        project nodes, guests and storage. Incomplete inventories include
        partial=true and errors. Missing measurements are null.
        """
        return overview(proxmox_client, include_storage, fields)

    @mcp.tool()
    async def cluster_health(node: str = "") -> dict[str, Any]:
        """Aggregate health signals for one node (or all nodes): metrics + BMC + recent errors.

        Collapses ``proxmox_node_status`` + ``bmc_health_status`` +
        ``proxmox_get_tasks`` into one call. When ``node`` is empty every
        configured node is checked. A single BMC using this node as its
        jump host is reported separately. It may manage different hardware.
        Partial results include errors by node and source. An unavailable
        history has recent_errors=null, distinct from an empty history.
        """
        target_nodes = [node] if node else proxmox_client.configured_nodes
        if node and node not in proxmox_client.configured_nodes:
            return {"error": f"Node {node!r} is not configured."}
        slots = asyncio.Semaphore(MAX_PARALLEL)

        async def _one(n: str) -> dict[str, Any]:
            async with slots:
                status, tasks, bmc = await asyncio.gather(
                    asyncio.to_thread(node_status, proxmox_client, n),
                    asyncio.to_thread(task_entries, proxmox_client, n, 20),
                    _bmc_summary(bmc_registry, config, n),
                    return_exceptions=True,
                )
            for result in (status, tasks, bmc):
                if isinstance(result, asyncio.CancelledError):
                    raise result
            if isinstance(status, Exception):
                status = {"error": "Unable to read node metrics."}
            if isinstance(tasks, Exception):
                tasks = [{"error": "Unable to read task history."}]
            if isinstance(bmc, Exception):
                bmc = {"error": "Unable to read BMC data."}
            entry = {"node": n, **status}
            if "kernel_version" in entry:
                entry["kernel"] = entry.pop("kernel_version")
            failures = []
            if status.get("error"):
                failures.append({"node": n, "source": "status", "error": status["error"]})
            elif any(status.get(k) is None for k in ("cpu_pct", "mem_used_gb", "mem_total_gb", "uptime_h")):
                failures.append({"node": n, "source": "status", "error": "Incomplete node metrics."})
            errors = [task["error"] for task in tasks if "error" in task]
            entry["recent_errors"] = [task for task in tasks if task.get("state") == "failed"]
            if errors:
                entry["tasks_error"] = errors[0]
                failures.append({"node": n, "source": "tasks", "error": errors[0]})
                if len(errors) == len(tasks):
                    entry["recent_errors"] = None
            if bmc is not None:
                entry["bmc"] = bmc
                if bmc.get("errors"):
                    failures.extend(
                        {"node": n, "source": f"bmc.{item['source']}", "error": item["error"]}
                        for item in bmc["errors"]
                    )
                elif bmc.get("error"):
                    failures.append({"node": n, "source": "bmc", "error": bmc["error"]})
            if failures:
                entry.update(partial=True, errors=failures)
            return entry

        results = list(await asyncio.gather(*[_one(n) for n in target_nodes]))
        if node:
            return results[0] if results else {"error": f"Node {node!r} not configured."}
        failures = [item for entry in results for item in entry.get("errors", [])]
        if failures:
            return {"nodes": results, "partial": True, "errors": failures}
        return {"nodes": results}

    @mcp.tool()
    def vm_find(pattern: str, node: str = "") -> dict[str, Any]:
        """Find VMs/CTs by name using glob (``web-*``) or substring (``db``).

        Returns a compact hit list so the caller can follow up with
        ``proxmox_vm_status`` or ``vm_bulk_action``. Omit ``node`` to search
        across every configured node.
        """
        target_nodes = [node] if node else None
        errors = []
        vms, _ = _collect_vm_summaries(proxmox_client, target_nodes, errors=errors)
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
        result = {"pattern": pat, "total": len(hits), "vms": hits}
        if errors:
            result.update(partial=True, errors=errors)
        return result

    @mcp.tool()
    def vm_bulk_action(
        vmids: list[int],
        action: str,
        force: bool = False,
    ) -> dict[str, Any]:
        """Run ``start``/``stop``/``restart`` on many VMs/CTs in parallel.

        Locates each VMID across all configured nodes, fires the action, and
        collects per-VM UPIDs (or errors). The ok count measures submissions.
        Check each UPID with proxmox_task_status for the final outcome.
        Without a complete inventory it cannot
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

        if len(vmids) > 50:
            return {"error": f"Too many VMIDs ({len(vmids)}). Submit at most 50 per call."}
        if not vmids or any(guest_id(value) is None for value in vmids):
            return {"error": "Provide one or more VMIDs between 100 and 999999999."}
        unique_vmids = list(dict.fromkeys(vmids))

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
            return submission(
                n, resp, guest_kind=vm_type, vmid=vmid, type=vm_type,
                action="restart" if verb == "reboot" else verb,
            )

        results = parallel_map(_one, unique_vmids)
        ok = sum(1 for r in results if "upid" in r)
        return {"action": action, "total": len(results), "ok": ok, "results": results}
