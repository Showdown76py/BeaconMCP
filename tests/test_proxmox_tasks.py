"""Task state contracts against synthetic Proxmox responses."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import requests
from mcp.server.mcpserver import MCPServer

from beaconmcp.proxmox.client import ProxmoxClient
from beaconmcp.proxmox.monitoring import register_monitoring_tools

UPID = "UPID:node-a:00001234:120000001:640B77FA:qmstart:100:ops@pve!api:"


@pytest.fixture
def client():
    return MagicMock(configured_nodes=["node-a"])


@pytest.fixture
def tools(client):
    registered = {}
    mcp = SimpleNamespace(
        tool=lambda: lambda fn: registered.setdefault(fn.__name__, fn)
    )
    register_monitoring_tools(mcp, client)
    return registered


@pytest.mark.parametrize(
    ("status", "exitstatus", "expected"),
    [
        ("running", None, "running"),
        ("running", "OK", "unknown"),
        ("stopped", "OK", "succeeded"),
        ("stopped", "WARNINGS: 1", "warning"),
        ("stopped", "received interrupt", "cancelled"),
        ("stopped", "cancelled", "cancelled"),
        ("stopped", "backup failed", "failed"),
        ("stopped", "unexpected status", "unknown"),
        ("stopped", "", "unknown"),
        ("stopped", None, "unknown"),
        ("stopped", 0, "unknown"),
        ("stopped", "RUNNING", "unknown"),
        (None, "OK", "unknown"),
        ("OK", None, "unknown"),
    ],
)
def test_one_lookup_never_infers_completion_from_stopped(
    tools, client, status, exitstatus, expected
):
    client.get.return_value = {
        "node": "node-a",
        "upid": UPID,
        "status": status,
        "exitstatus": exitstatus,
    }
    result = tools["proxmox_task_status"]("node-a", UPID)
    assert result["state"] == expected
    assert (result["node"], result["upid"]) == ("node-a", UPID)
    client.get.assert_called_once_with("node-a", f"nodes/node-a/tasks/{UPID}/status")


@pytest.mark.parametrize(
    ("node", "upid"),
    [
        ("node-b", UPID),
        ("node-b", UPID.replace("node-a", "node-b")),
        ("node-a", UPID.replace("node-a", "node-b")),
        ("node-a", "UPID:invalid"),
        ("node-a", UPID + "\n"),
        ("node-a", UPID.replace("100", "100/")),
        ("node-a", UPID.replace("100", "100%2f")),
        ("node-a", UPID.replace("100", "100?")),
        ("node-a", UPID.replace("100", "100#")),
        ("node-a", UPID.replace("100", "x" * 2048)),
    ],
)
def test_lookup_requires_configured_node_and_one_matching_upid_segment(
    tools, client, node, upid
):
    result = tools["proxmox_task_status"](node, upid)
    assert result["state"] == "unknown" and result["error"]
    client.get.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        {"error": "access denied"},
        None,
        [],
        {},
        {"status": "stopped", "exitstatus": "OK"},
        {"node": "node-b", "upid": UPID, "status": "stopped", "exitstatus": "OK"},
        {
            "node": "node-a",
            "upid": UPID.replace("100", "101"),
            "status": "stopped",
            "exitstatus": "OK",
        },
    ],
)
def test_unverifiable_task_never_reports_success(tools, client, reply):
    client.get.return_value = reply
    result = tools["proxmox_task_status"]("node-a", UPID)
    assert result["state"] == "unknown" and result["error"]


def test_task_history_preserves_partial_failure_when_filtering(tools, client):
    client.configured_nodes = ["node-a", "node-b", "node-c"]

    def get(node, path, **params):
        assert path == f"nodes/{node}/tasks"
        assert params == {"limit": 500, "source": "all"}
        return {
            "node-a": [
                {"upid": UPID, "status": "RUNNING"},
                {"upid": UPID.replace("100", "101"), "status": "OK"},
                {"upid": UPID.replace("100", "102"), "status": "received interrupt"},
                {
                    "upid": UPID.replace("100", "103"),
                    "status": "cannot allocate memory",
                },
                {"upid": UPID.replace("100", "104")},
                None,
            ],
            "node-b": {"error": "access denied"},
            "node-c": None,
        }[node]

    client.get.side_effect = get
    result = tools["proxmox_get_tasks"](limit=9999, fields=["state"])
    assert result["total"] == 5
    assert result["tasks"]["node-a"][:5] == [
        {"state": state}
        for state in ("running", "succeeded", "cancelled", "failed", "unknown")
    ]
    assert result["tasks"]["node-a"][5]["error"]
    assert result["tasks"]["node-b"][0]["error"] == "access denied"
    assert result["tasks"]["node-c"][0]["error"]


def test_task_log_requests_include_active_jobs(tools, client):
    client.get.return_value = [{"upid": UPID, "status": "RUNNING", "type": "qmstart"}]
    result = tools["proxmox_get_logs"]("node-a", source="tasks", limit=-5)
    assert result["entries"][0]["state"] == "running"
    client.get.assert_called_once_with(
        "node-a", "nodes/node-a/tasks", limit=1, source="all"
    )


async def test_real_mcp_tool_requests_exact_status_path(monkeypatch):
    node = SimpleNamespace(
        name="node-a",
        host="node-a.example.invalid",
        token_id="ops@pve!api",
        token_secret="synthetic",
    )
    client = ProxmoxClient(
        SimpleNamespace(pve_nodes=[node], get_node=lambda _: node, verify_ssl=True)
    )
    mcp = MCPServer("test")
    register_monitoring_tools(mcp, client)
    requested = []

    def send(self, request, **kwargs):
        requested.append((request.method, request.url))
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(
            {
                "data": {
                    "node": node.name,
                    "upid": UPID,
                    "status": "stopped",
                    "exitstatus": "OK",
                }
            }
        ).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    result = await mcp.call_tool(
        "proxmox_task_status", {"node": node.name, "upid": UPID}
    )
    assert result.structured_content["state"] == "succeeded"
    assert requested == [
        (
            "GET",
            f"https://{node.host}:8006/api2/json/nodes/{node.name}/tasks/{UPID}/status",
        )
    ]


@pytest.mark.parametrize(
    ("method", "node", "path"),
    [
        ("post", "node-a", f"nodes/node-a/tasks/{UPID}/status"),
        ("get", "node-b", f"nodes/node-a/tasks/{UPID}/status"),
        ("get", "node-a", f"nodes/node-a/tasks/{UPID}/log"),
        ("get", "node-a", f"nodes/node-a/storage/{UPID}/status"),
    ],
)
def test_upid_exception_is_limited_to_reading_one_status(method, node, path):
    client = ProxmoxClient(MagicMock())
    client._get_connection = MagicMock()
    assert "error" in client.api_call(node, method, path)
    client._get_connection.assert_not_called()


def test_task_history_rejects_contradictory_outcomes(tools, client):
    client.get.return_value = [
        {"upid": UPID, "status": "OK", "exitstatus": "failed"},
        {"upid": UPID.replace("100", "101"), "status": "OK", "error": "cannot verify"},
        {"upid": UPID.replace("100", "102"), "status": "RUNNING", "endtime": 123},
    ]
    result = tools["proxmox_get_tasks"]()
    assert result["total"] == 2
    contradictory, invalid, stale = result["tasks"]["node-a"]
    assert contradictory["state"] == stale["state"] == "unknown"
    assert invalid["error"] and "state" not in invalid


def test_task_history_rejects_unknown_nodes_without_requesting_them(tools, client):
    result = tools["proxmox_get_tasks"]("node-b")
    assert result["total"] == 0 and result["tasks"]["node-b"][0]["error"]
    client.get.assert_not_called()


def test_stopped_status_with_missing_exit_message_remains_unknown(tools, client):
    client.get.return_value = {"node": "node-a", "upid": UPID, "status": "stopped"}
    assert tools["proxmox_task_status"]("node-a", UPID)["state"] == "unknown"


@pytest.mark.parametrize("metadata", [
    {"type": "qmstop"}, {"id": "999"}, {"id": 100.0}, {"partial": True},
])
def test_mismatched_metadata_never_confirms_the_requested_task(tools, client, metadata):
    data = {"node": "node-a", "upid": UPID, "status": "stopped", "exitstatus": "OK", **metadata}
    client.get.return_value = data
    result = tools["proxmox_task_status"]("node-a", UPID)
    assert result["state"] == "unknown" and result["error"]
    client.get.return_value = [data]
    history = tools["proxmox_get_tasks"]()
    assert history["total"] == 0 and history["tasks"]["node-a"][0]["error"]


def test_duplicate_task_history_cannot_report_conflicting_results(tools, client):
    another = UPID.replace(":100:", ":101:")
    client.get.return_value = [
        {"upid": UPID, "status": "OK"},
        {"upid": another, "status": "OK", "type": "qmstart", "id": 101},
        {"upid": UPID, "status": "RUNNING"},
    ]
    history = tools["proxmox_get_tasks"](fields=["state"])
    assert history["total"] == 1
    assert [row for row in history["tasks"]["node-a"] if "error" not in row] == [{"state": "succeeded"}]
    assert any("error" in row for row in history["tasks"]["node-a"])
