"""Embedded panels use the same inventory and task contracts as the other tools."""

from __future__ import annotations

import base64
import hashlib
import re

import pytest

from beaconmcp.proxmox.panel import _vm_snapshot
from test_mcp_apps_panel import _Client, _PANELS, _QEMU_STATUS, _server


def test_missing_values_stay_unknown_and_zero_lxc_disk_is_real():
    client = _Client(
        {
            "lxc/101/status/current": {
                "status": "stopped",
                "disk": 0,
                "mem": 0,
                "cpu": 0,
            },
            "lxc/101/config": {},
        }
    )
    snap = _vm_snapshot(client, "pve1", 101)
    assert snap["disk_used_gb"] == snap["cpu_pct"] == snap["mem_used_mb"] == 0
    assert snap["uptime_h"] is snap["disk_max_gb"] is snap["mem_max_mb"] is None


@pytest.mark.parametrize("value", [None, "0.5", False, -1, float("nan"), 10**400])
def test_bad_metrics_never_crash_or_fabricate_zero(value):
    client = _Client(
        {
            "qemu/101/status/current": {
                "status": "running",
                "cpu": value,
                "maxdisk": value,
            },
            "qemu/101/config": {"cores": value, "memory": value},
        }
    )
    snap = _vm_snapshot(client, "pve1", 101)
    assert snap["disk_max_gb"] is snap["cpu_pct"] is None
    assert snap["cores"] is snap["memory_mb"] is None


@pytest.mark.parametrize(
    "mismatch",
    [
        {"vmid": 103},
        {"type": "lxc"},
        {"node": "pve2"},
        {"status": 1},
    ],
)
def test_guest_snapshot_refuses_an_unverified_target_before_reading_config(mismatch):
    client = _Client({"qemu/101/status/current": {**_QEMU_STATUS, **mismatch}})
    assert "error" in _vm_snapshot(client, "pve1", 101)
    assert len(client.calls) == 1


def test_config_failure_is_distinct_from_an_idle_guest():
    client = _Client(
        {
            "qemu/101/status/current": _QEMU_STATUS,
            "qemu/101/config": {"error": "Permission denied."},
        }
    )
    snap = _vm_snapshot(client, "pve1", 101)
    assert snap["status"] == "running"
    assert snap["cores"] is snap["memory_mb"] is None
    assert snap["config_error"] == "Permission denied."


@pytest.mark.parametrize("node, vmid", [("missing", 101), ("pve1", 0), ("pve1", 10**9)])
def test_invalid_target_causes_no_proxmox_read(node, vmid):
    client = _Client()
    assert "error" in _vm_snapshot(client, node, vmid)
    assert not client.calls


@pytest.mark.parametrize(
    "payload",
    [
        {"node": "missing"},
        {"node": "pve1", "source": "other"},
    ],
)
async def test_invalid_log_selector_causes_no_proxmox_read(payload):
    client = _Client()
    out = await _server(client).call_tool("proxmox_logs_panel", payload)
    assert "error" in out.structured_content and not client.calls


async def test_bad_syslog_rows_do_not_hide_readable_lines():
    client = _Client({"syslog": [None, {"t": "fixture"}, {"t": 1}]})
    out = await _server(client).call_tool("proxmox_logs_panel", {"node": "pve1"})
    data = out.structured_content
    assert data["entries"] == [{"text": "fixture", "level": "info"}]
    assert data["partial"] and data["invalid_count"] == 2


@pytest.mark.parametrize("source", ["tasks", "syslog"])
async def test_malformed_logs_are_not_an_empty_history(source):
    client = _Client({source: {}})
    out = await _server(client).call_tool(
        "proxmox_logs_panel",
        {"node": "pve1", "source": source, "limit": 0},
    )
    assert "error" in out.structured_content
    assert client.kwargs[0]["limit"] == 1


async def test_invalid_task_ids_are_hidden_and_contradictions_are_unknown():
    upid = "UPID:pve1:12345678:12345678:12345678:qmstart:101:demo@pve:"
    client = _Client(
        {
            "tasks": [
                {"upid": "UPID:1", "type": "qmstart", "status": "OK"},
                {
                    "upid": upid,
                    "type": "qmstart",
                    "status": "running",
                    "exitstatus": "OK",
                },
            ]
        }
    )
    out = await _server(client).call_tool(
        "proxmox_logs_panel",
        {"node": "pve1", "source": "tasks"},
    )
    data = out.structured_content
    assert data["partial"] and data["invalid_count"] == 1
    (row,) = data["entries"]
    assert row["upid"] == upid and row["state"] == "unknown"
    assert client.kwargs == [{"source": "all", "limit": 200}]


async def test_partial_cluster_results_and_storage_choice_survive():
    client = _Client(
        {
            "nodes": [{"node": "pve1", "status": "online"}],
            "qemu": [{"vmid": 101, "status": "stopped", "name": "mail"}],
            "lxc": {"error": "Unavailable."},
        }
    )
    out = await _server(client).call_tool(
        "cluster_overview_interactive", {"include_storage": False}
    )
    data = out.structured_content
    assert data["partial"] and data["total_vms"] == 1
    assert data["errors"] == [{"node": "pve1", "type": "lxc", "error": "Unavailable."}]
    assert "storage" not in data and not any("storage" in path for path in client.calls)


@pytest.mark.parametrize("name,uri", _PANELS)
async def test_app_documents_are_self_contained_and_declare_display_modes(name, uri):
    mcp = _server(_Client())
    detail = next(row for row in await mcp.list_resources() if str(row.uri) == uri)
    assert detail.meta["ui"]["availableDisplayModes"] == ["inline", "fullscreen"]
    html = list(await mcp.read_resource(uri))[0].content
    assert '<html lang="en">' in html and 'aria-label="BeaconMCP"' in html
    assert "connect-src 'none'" in html and "https://" not in html
    assert "src=" not in html and "<!--mcp-" not in html
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    hashes = [
        base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        for script in scripts
    ]
    assert len(scripts) == 2
    assert (
        "script-src " + " ".join(f"'sha256-{digest}'" for digest in hashes) + ";"
        in html
    )


@pytest.mark.parametrize(
    "mismatch",
    [
        {"vmid": 103},
        {"type": "lxc"},
        {"node": "pve2"},
        {"errors": ["Bad response."]},
    ],
)
def test_unverified_configuration_never_supplies_defaults_for_editing(mismatch):
    client = _Client(
        {
            "qemu/101/status/current": _QEMU_STATUS,
            "qemu/101/config": {"cores": 2, "memory": 1024, **mismatch},
        }
    )
    snap = _vm_snapshot(client, "pve1", 101)
    assert snap["status"] == "running"
    assert snap["cores"] is snap["memory_mb"] is None
    assert snap["config_error"]


async def test_mixed_syslog_errors_cannot_appear_as_valid_messages():
    client = _Client(
        {
            "syslog": [
                {"t": "fixture"},
                {"t": "ignored", "error": "failed"},
                {"t": "ignored", "errors": ["failed"]},
                {"t": "other", "node": "pve2"},
            ]
        }
    )
    out = await _server(client).call_tool("proxmox_logs_panel", {"node": "pve1"})
    data = out.structured_content
    assert data["entries"] == [{"text": "fixture", "level": "info"}]
    assert data["partial"] and data["invalid_count"] == 3
