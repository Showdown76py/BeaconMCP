"""Read Proxmox task history and verify individual worker outcomes."""

from __future__ import annotations

import re
from typing import Any

from ..utils import filter_fields
from .client import ProxmoxClient, parallel_map, valid_upid


def task_state(status: Any, exitstatus: Any = None) -> str:
    # history puts the exit message in status, single-task reads use exitstatus
    if status in ("running", "RUNNING"):
        return "running" if exitstatus is None else "unknown"
    if status == "stopped":
        status = exitstatus
    elif exitstatus is not None and exitstatus != status:
        return "unknown"
    if not isinstance(status, str) or not status.strip():
        return "unknown"
    if status == "OK":
        return "succeeded"
    if re.fullmatch(r"WARNINGS: \d+", status):
        return "warning"
    if status.lower() in ("received interrupt", "cancelled", "canceled"):
        return "cancelled"
    if status.lower() in ("unknown", "unexpected status", "running", "stopped"):
        return "unknown"
    return "failed"


def _entry(node: str, data: dict[str, Any]) -> dict[str, Any]:
    row = {
        key: data.get(key)
        for key in (
            "upid",
            "type",
            "id",
            "status",
            "exitstatus",
            "user",
            "starttime",
            "endtime",
        )
    }
    row["node"] = node
    row["state"] = task_state(row["status"], row["exitstatus"])
    if row["state"] == "running" and row["endtime"] is not None:
        row["state"] = "unknown"
    return row


def task_status(client: ProxmoxClient, node: str, upid: str) -> dict[str, Any]:
    unknown = {"node": node, "upid": upid, "state": "unknown"}
    if node not in client.configured_nodes or not valid_upid(node, upid):
        return {
            **unknown,
            "error": "Use a configured node and its full Proxmox task UPID.",
        }
    data = client.get(node, f"nodes/{node}/tasks/{upid}/status")
    if isinstance(data, dict) and "error" in data:
        return {**unknown, "error": data["error"]}
    if (
        not isinstance(data, dict)
        or data.get("errors")
        or data.get("upid") != upid
        or data.get("node") != node
    ):
        return {**unknown, "error": "The response did not identify the requested task."}
    if data.get("status") not in ("running", "stopped"):
        return {**unknown, "error": "Proxmox did not report a valid worker status."}
    return _entry(node, data)


def task_entries(client: ProxmoxClient, node: str, limit: int) -> list[dict[str, Any]]:
    if node not in client.configured_nodes:
        return [{"error": "Node is not configured."}]
    limit = min(500, max(1, limit))
    data = client.get(node, f"nodes/{node}/tasks", source="all", limit=limit)
    if isinstance(data, dict) and "error" in data:
        return [{"error": data["error"]}]
    if not isinstance(data, list):
        return [{"error": "Expected a list of Proxmox tasks."}]
    entries = []
    for item in data[:limit]:
        if (
            not isinstance(item, dict)
            or "error" in item
            or item.get("errors")
            or item.get("node", node) != node
            or not valid_upid(node, item.get("upid"))
        ):
            entries.append({"error": "Invalid task in Proxmox history."})
        else:
            entries.append(_entry(node, item))
    return entries


def list_tasks(
    client: ProxmoxClient,
    node: str = "",
    limit: int = 20,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    def collect(n: str) -> tuple[str, list[dict[str, Any]]]:
        entries = task_entries(client, n, limit)
        return n, [
            row if "error" in row else filter_fields(row, fields) for row in entries
        ]

    nodes = [node] if node else client.configured_nodes
    by_node = dict(parallel_map(collect, nodes))
    total = sum("error" not in row for rows in by_node.values() for row in rows)
    return {"tasks": by_node, "total": total}


def submission(node: str, response: Any, **details: Any) -> dict[str, Any]:
    result = {"node": node, **details}
    if isinstance(response, dict) and "error" in response:
        return {
            **result,
            "status": "error",
            "state": "unknown",
            "error": response["error"],
        }
    if isinstance(response, dict):
        upid = response.get("upid")
        if response.get("errors") or response.get("status") not in (
            None,
            "pending",
            "success",
        ):
            upid = None
    else:
        upid = response
    if not valid_upid(node, upid):
        return {
            **result,
            "status": "error",
            "state": "unknown",
            "error": "No matching task UPID. Check proxmox_get_tasks before repeating this operation.",
        }
    if result.get("status") == "success":
        # backup tools historically report submission success in status
        result["message"] = "Task submitted. Check proxmox_task_status for the outcome."
    return {**result, "state": "pending", "upid": upid}
