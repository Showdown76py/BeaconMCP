"""MCP Apps panels.

The MCP Apps extension (`io.modelcontextprotocol/ui`) lets a tool carry a
reference to an interactive UI: `_meta.ui.resourceUri` points at a `ui://`
resource served as `text/html;profile=mcp-app`, which the host renders in a
sandboxed iframe and talks to over JSON-RPC on `postMessage`.

The wire format is all this module needs, so it does not go through the SDK's
`Apps` extension class: the two knobs that class would set -- `meta=` on the
tool and `mime_type=` on the resource -- are plain `MCPServer` arguments, and
the `ui/initialize` handshake is handled by the panels' own bridge.

Hosts that did not negotiate Apps ignore `_meta.ui` and just show the tool's
return value, which is why every panel tool returns its full snapshot as data
rather than a "see the panel" placeholder.

Each panel is one HTML file under ``apps/``. They share ``bridge.js`` (the
JSON-RPC client) and ``panel.css`` (the look), spliced in at the
``<!--mcp-runtime-->`` marker so what ships to the host stays a single
self-contained document.
"""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from .aggregators import overview
from .client import ProxmoxClient, valid_segment
from .monitoring import _guest_metrics, guest_config, guest_status, metric
from .tasks import task_entries

APP_MIME_TYPE = "text/html;profile=mcp-app"

VM_PANEL_URI = "ui://beaconmcp/vm-panel.html"
LOGS_PANEL_URI = "ui://beaconmcp/logs-panel.html"
CLUSTER_PANEL_URI = "ui://beaconmcp/cluster-panel.html"

_APPS_DIR = Path(__file__).parent / "apps"
_MARK = _APPS_DIR.parents[1] / "assets" / "mark.svg"


def _read_app(name: str) -> str:
    """Load a panel document with the shared CSS and bridge spliced in."""
    html = (_APPS_DIR / name).read_text(encoding="utf-8")
    css = (_APPS_DIR / "panel.css").read_text(encoding="utf-8")
    bridge = (_APPS_DIR / "bridge.js").read_text(encoding="utf-8")
    if name in {"vm_panel.html", "cluster_panel.html"}:
        bridge += "\n" + (_APPS_DIR / "guest.js").read_text(encoding="utf-8")
    scripts = [bridge, *re.findall(r"<script>(.*?)</script>", html, re.DOTALL)]
    hashes = " ".join(
        "'sha256-"
        + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        + "'"
        for body in scripts
    )
    runtime = (
        '<meta http-equiv="Content-Security-Policy" content="'
        f"default-src 'none'; script-src {hashes}; style-src 'unsafe-inline'; "
        "connect-src 'none'; base-uri 'none'; form-action 'none'\">"
        f"<style>{css}</style><script>{bridge}</script>"
    )
    return html.replace("<!--mcp-runtime-->", runtime).replace(
        "<!--mcp-mark-->",
        _MARK.read_text(encoding="utf-8"),
    )


def _count(value: Any) -> int | None:
    if (
        isinstance(value, str)
        and value.isascii()
        and value.isdigit()
        and len(value) <= 9
    ):
        value = int(value)
    return value if type(value) is int and 0 < value < 10**9 else None


def _vm_snapshot(client: ProxmoxClient, node: str, vmid: int) -> dict[str, Any]:
    if not valid_segment(node) or node not in client.configured_nodes:
        return {"error": "Node is not configured."}
    data = guest_status(client, node, vmid)
    if "error" in data:
        return data
    kind = data["type"]
    conf = guest_config(client, node, kind, vmid)
    error = None
    if "error" in conf:
        error = conf["error"] or "Guest configuration unavailable."
        conf = {}
    disk = data.get("disk")
    result = {
        "node": node,
        "vmid": vmid,
        **_guest_metrics(data, kind),
        "cpus": _count(data.get("cpus")),
        "disk_used_gb": None if kind == "qemu" and disk == 0 else metric(disk, 1024**3),
        "disk_max_gb": metric(data.get("maxdisk"), 1024**3),
        "cores": _count(conf.get("cores")),
        "memory_mb": _count(conf.get("memory")),
    }
    if error:
        result["config_error"] = error
    return result


def _logs_snapshot(
    client: ProxmoxClient, node: str, source: str, limit: int
) -> dict[str, Any]:
    if not valid_segment(node) or node not in client.configured_nodes:
        return {"error": "Node is not configured."}
    limit = min(500, max(1, limit))
    entries = []
    if source == "tasks":
        rows = task_entries(client, node, limit)
        for row in rows:
            if "error" not in row:
                level = {"failed": "error", "warning": "warn"}.get(row["state"], "info")
                entries.append({**row, "level": level})
    elif source == "syslog":
        data = client.get(node, f"nodes/{node}/syslog", limit=limit)
        if isinstance(data, dict) and "error" in data:
            return data
        if not isinstance(data, list):
            return {"error": "Invalid syslog response."}
        rows = data[:limit]
        for row in rows:
            if (
                isinstance(row, dict)
                and isinstance(row.get("t"), str)
                and "error" not in row
                and not row.get("errors")
                and row.get("node", node) == node
            ):
                entries.append({"text": row["t"], "level": _syslog_level(row["t"])})
    else:
        return {"error": "Use 'syslog' or 'tasks' for source."}

    if rows and not entries:
        if source == "tasks":
            return {"error": rows[0]["error"]}
        return {"error": "No valid syslog entries returned."}
    result = {"node": node, "source": source, "limit": limit, "entries": entries}
    if len(rows) != len(entries):
        result.update(partial=True, invalid_count=len(rows) - len(entries))
    return result


def register_panel_tools(mcp: MCPServer, client: ProxmoxClient) -> None:
    @mcp.tool(
        meta={"ui": {"resourceUri": VM_PANEL_URI, "visibility": ["model", "app"]}},
    )
    def proxmox_vm_panel(node: str, vmid: int) -> dict[str, Any]:
        """Open an interactive control panel for one VM or container.

        Renders live CPU / RAM / disk state with buttons for start, stop and
        restart, and fields to change the CPU core count and memory. Use this
        instead of proxmox_vm_status when the user wants to *act* on a guest
        rather than just read its numbers, or when they ask to "manage",
        "control" or "open" a VM.

        The panel drives the ordinary tools (proxmox_vm_start / _stop /
        _restart / _config), so every action it takes goes through the same
        approval the client applies to any other tool call.

        Returns: {node, vmid, type, name, status, cpu_pct, cpus, mem_used_mb,
        mem_max_mb, disk_used_gb, disk_max_gb, uptime_h, cores, memory_mb}.
        ``disk_used_gb`` is null when the guest does not report it.
        """
        return _vm_snapshot(client, node, vmid)

    @mcp.tool(
        meta={"ui": {"resourceUri": LOGS_PANEL_URI, "visibility": ["model", "app"]}},
    )
    def proxmox_logs_panel(
        node: str, source: str = "syslog", limit: int = 200
    ) -> dict[str, Any]:
        """Open a scrollable, filterable log and task viewer for one node.

        Prefer this over proxmox_get_logs whenever the user wants to *read*
        logs rather than have them summarised: the panel keeps every line,
        highlights errors and warnings, filters as you type, and can switch
        between the syslog and the Proxmox task list without another turn.

        Args:
            source: 'syslog' for system logs, 'tasks' for the task history.
            limit: Lines to fetch, capped at 500 by the Proxmox API.

        Returns: {node, source, limit, entries: [...]}. For syslog each entry is
        {text, level} where level is error/warn/info, guessed from the line.
        For tasks each entry is {upid, type, status, user, starttime, endtime,
        state, level}. Partial results also report invalid_count.
        """
        return _logs_snapshot(client, node, source, limit)

    @mcp.tool(
        meta={"ui": {"resourceUri": CLUSTER_PANEL_URI, "visibility": ["model", "app"]}},
    )
    def cluster_overview_interactive(include_storage: bool = True) -> dict[str, Any]:
        """Open an interactive cluster dashboard: nodes, guests and storage.

        The same data as cluster_overview, but rendered as a browsable panel:
        nodes with CPU and memory pressure, a searchable guest table with
        per-row start/stop, and storage pools with usage bars. Use it when the
        user wants to look around the cluster rather than ask one question
        about it.

        Returns: {nodes: [...], vms: [...], total_vms, storage: [...]}.
        On partial responses, errors identify missing inventory and total_vms
        counts only reported guests.
        """
        return overview(client, include_storage=include_storage)

    _register_app_resource(
        mcp, VM_PANEL_URI, "vm-panel", "VM control panel", "vm_panel.html"
    )
    _register_app_resource(
        mcp, LOGS_PANEL_URI, "logs-panel", "Log viewer", "logs_panel.html"
    )
    _register_app_resource(
        mcp,
        CLUSTER_PANEL_URI,
        "cluster-panel",
        "Cluster dashboard",
        "cluster_panel.html",
    )


# syslog text has no reliable severity field
_ERROR_WORDS = (
    "error",
    "fail",
    "fatal",
    "critical",
    "panic",
    "segfault",
    "refused",
    "timeout",
)
_WARN_WORDS = ("warn", "deprecat", "retry", "degraded", "unable")


def _syslog_level(line: str) -> str:
    lowered = line.lower()
    if any(word in lowered for word in _ERROR_WORDS):
        return "error"
    if any(word in lowered for word in _WARN_WORDS):
        return "warn"
    return "info"


def _register_app_resource(
    mcp: MCPServer,
    uri: str,
    name: str,
    title: str,
    filename: str,
) -> None:
    @mcp.resource(
        uri,
        name=name,
        title=title,
        mime_type=APP_MIME_TYPE,
        meta={"ui": {"availableDisplayModes": ["inline", "fullscreen"]}},
    )
    def _app() -> str:
        return _read_app(filename)
