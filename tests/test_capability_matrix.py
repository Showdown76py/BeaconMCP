import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from test_mcp_http_stack import stack as stack

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "tool_reference.py"
BULK_TRANSFERS = {
    "proxmox_upload_file", "proxmox_download_file", "proxmox_upload_link",
    "proxmox_download_link", "proxmox_fetch_url",
}


@pytest.mark.parametrize("shape,pve,ssh,bmc,updates", [
    ("pve", True, False, False, 0), ("ssh", False, True, False, 0),
    ("bmc", False, False, True, 0), ("pve-ssh", True, True, False, 0),
    ("pve-bmc", True, False, True, 0), ("ssh-bmc", False, True, True, 0),
    ("mixed", True, True, True, 0), ("disabled", True, False, True, 0),
    ("checks", True, True, True, 1), ("full", True, True, True, 2),
])
def test_registry_matches_configured_capabilities(shape, pve, ssh, bmc, updates, tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--shape", shape, "--json"],
        check=True, capture_output=True, text=True, timeout=30, cwd=tmp_path,
    )
    data = json.loads(result.stdout)
    tools = {t["name"] for t in data["tools"]}
    assert len(tools) == len(data["tools"])
    assert "security_end_session" in tools
    assert ("cluster_overview" in tools) is pve
    assert ("proxmox_vm_status" in tools) is pve
    assert ("ssh_run" in tools) is ssh
    assert ("bmc_list_devices" in tools) is bmc
    assert ("beaconmcp_check_update" in tools) is (updates >= 1)
    assert ("beaconmcp_self_update" in tools) is (updates == 2)
    assert ("ui://beaconmcp/vm-panel.html" in data["resources"]) is pve
    assert data["prompts"] == ["beaconmcp_context"]
    references = set(re.findall(r"\b(?:cluster|proxmox|vm|bmc|ssh)_[a-z_]+\b", data["context"]))
    assert references <= tools
    assert tools & BULK_TRANSFERS == (BULK_TRANSFERS if pve and ssh else set())
    observer = set(data["roles"]["observer"])
    operator = set(data["roles"]["operator"])
    assert observer <= operator <= tools
    assert operator - observer == ({"proxmox_vm_start", "proxmox_vm_stop", "proxmox_vm_restart"} if pve else set())
    assert "security_end_session" in observer
    assert not operator & {"ssh_run", "bmc_power_off", "beaconmcp_self_update", "proxmox_vm_config"}
    assert tools == set(data["roles"]["admin"])


@pytest.mark.parametrize("metadata", [
    {"conventions": ["Use local names"], "notes": "Check the storage pool."},
    {"conventions": "Names", "notes": True},
    {"conventions": {"rack": "A"}, "notes": ["Check the storage pool."]},
])
def test_context_accepts_free_form_infrastructure_metadata(monkeypatch, metadata, stack):
    from beaconmcp import server
    monkeypatch.setattr(server.config, "infrastructure", metadata)
    context = server.beaconmcp_context()
    if type(metadata["notes"]) is not bool:
        assert "Check the storage pool." in context
    assert "proxmox_task_status" in context


@pytest.mark.parametrize("name", sorted(BULK_TRANSFERS | {"ssh_run", "ssh_list_sessions"}))
async def test_unavailable_tools_stop_before_sdk_dispatch(stack, name, monkeypatch):
    from beaconmcp import server

    dispatched = []

    async def record(*args):
        dispatched.append(args)

    monkeypatch.setattr(server.config.features, "ssh_enabled", False)
    monkeypatch.setattr(server.MCPServer, "call_tool", record)
    assert name not in {item.name for item in await server.mcp.list_tools()}
    with pytest.raises(server.ToolError, match="unavailable"):
        await server.mcp.call_tool(name, {})
    assert not dispatched


def test_file_copies_with_a_mutable_source_do_not_advertise_safe_retries():
    from beaconmcp.tool_annotations import TOOL_ANNOTATIONS

    for name in ("proxmox_upload_file", "proxmox_download_file", "proxmox_fetch_url"):
        assert TOOL_ANNOTATIONS[name].idempotent_hint is False, name


def test_public_reference_matches_sdk_registry(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--check"],
        text=True, capture_output=True, timeout=30, cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr


def test_confirmation_profile_preserves_tool_schemas(tmp_path):
    def schemas(profile):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--profile", profile, "--json"],
            check=True, capture_output=True, text=True, timeout=30, cwd=tmp_path,
        )
        return {
            tool["name"]: (tool["inputSchema"], tool.get("outputSchema"))
            for tool in json.loads(result.stdout)["tools"]
        }

    default = schemas("default")
    assert default == schemas("extended")
    for name, (_, output) in default.items():
        assert output and output.get("type") == "object", name
        assert "result" not in output.get("required", []), name


async def test_guarded_tool_returns_the_same_error_in_both_channels(stack):
    from test_mcp_http_stack import _body, _client, _handshake, _rpc
    from beaconmcp.outcomes import tool_outcome

    app = stack["app"]
    async with app.router.lifespan_context(app), _client(app) as client:
        headers = await _handshake(client, stack["token"])
        response = await client.post("/mcp", headers=headers, json=_rpc("tools/call", 2, {
            "name": "proxmox_vm_create",
            "arguments": {"node": "lab", "vmid": 0, "vm_type": "invalid"},
        }))
    wire = _body(response)["result"]
    structured = wire["structuredContent"]
    assert "Invalid vm_type" in structured["error"]
    assert structured == json.loads(wire["content"][0]["text"])
    assert tool_outcome(structured) == "error"
