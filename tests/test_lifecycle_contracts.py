"""Contracts for lifecycle operations using only synthetic API responses."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from beaconmcp.bmc.hp_ilo import HPILOBackend
from beaconmcp.bmc.redfish import RedfishBackend
from beaconmcp.config import BMCDevice
from beaconmcp.proxmox.aggregators import register_aggregator_tools
from beaconmcp.proxmox.vms import register_vm_tools


def tools_for(register, client, *args):
    tools = {}
    mcp = MagicMock()

    def tool(*args, **kwargs):
        def decorator(func):
            tools[func.__name__] = func
            return func
        return decorator

    mcp.tool = tool
    register(mcp, client, *args)
    return tools


@pytest.mark.parametrize(("action", "force", "verb"), [
    ("start", False, "start"),
    ("stop", False, "shutdown"),
    ("stop", True, "stop"),
    ("restart", False, "reboot"),
])
def test_bulk_lifecycle_contract(action, force, verb):
    client = MagicMock()
    client.configured_nodes = ["node-a"]
    client.get.side_effect = lambda node, path: [{"vmid": 100}] if path.endswith("/qemu") else []
    client.post.return_value = "UPID:synthetic"
    bulk = tools_for(register_aggregator_tools, client, MagicMock())["vm_bulk_action"]
    result = bulk([100], action, force)
    assert result["ok"] == 1
    client.post.assert_called_once_with("node-a", f"nodes/node-a/qemu/100/status/{verb}")


@pytest.mark.parametrize("inventory", [
    {"node-a": [{"vmid": 100}], "node-b": [{"vmid": 100}]},
    {"node-a": [{"vmid": 100}], "node-b": {"error": "inventory unavailable"}},
])
def test_bulk_requires_unique_complete_inventory(inventory):
    client = MagicMock()
    client.configured_nodes = ["node-a", "node-b"]
    client.get.side_effect = lambda node, path: inventory[node] if path.endswith("/qemu") else []
    bulk = tools_for(register_aggregator_tools, client, MagicMock())["vm_bulk_action"]
    assert bulk([100], "stop")["ok"] == 0
    client.post.assert_not_called()


@pytest.mark.parametrize("kind", ["qemu", "lxc"])
def test_restore_contract(kind):
    client = MagicMock()
    client.post.return_value = "UPID:synthetic"
    restore = tools_for(register_vm_tools, client)["proxmox_backup_restore"]
    archive = f"storage:backup/vzdump-{kind}-100-test"
    assert restore("node-a", 100, archive)["status"] == "success"
    kwargs = {"vmid": 100, "force": 0, "storage": "local-lvm"}
    kwargs.update({"archive": archive} if kind == "qemu" else {"ostemplate": archive, "restore": 1})
    client.post.assert_called_once_with("node-a", f"nodes/node-a/{kind}", **kwargs)


def device(**kwargs):
    return BMCDevice(id="synthetic", type="hp_ilo", host="ilo.example.invalid", user="test", password="dummy", **kwargs)


@pytest.mark.parametrize("state", ["OFF", "UNKNOWN"])
async def test_ilo_no_press_when_not_known_on(state):
    backend = HPILOBackend(device(), MagicMock())
    backend._call = AsyncMock(return_value=state)
    result = await backend.power_off()
    backend._call.assert_awaited_once_with("get_host_power_status")
    if state == "OFF":
        assert result["result"] == "already_off"
    else:
        assert "error" in result


async def test_ilo_graceful_off_reports_request():
    backend = HPILOBackend(device(), MagicMock())
    backend._call = AsyncMock(side_effect=["ON", None])
    assert (await backend.power_off())["result"] == "requested"
    assert backend._call.await_count == 2


async def test_ilo_verified_tunnel_uses_configured_name(monkeypatch):
    context = MagicMock()
    monkeypatch.setattr("beaconmcp.bmc.hp_ilo.ssl.create_default_context", lambda: context)
    created = MagicMock(return_value=SimpleNamespace(get_host_power_status=lambda: "ON"))
    monkeypatch.setattr("beaconmcp.bmc.hp_ilo.hpilo.Ilo", created)
    backend = HPILOBackend(device(jump_host="ssh-a", verify_tls=True), MagicMock())
    backend._resolve_endpoint = AsyncMock(return_value=("127.0.0.1", 12345))
    assert await backend._call("get_host_power_status") == "ON"
    wrapper = created.call_args.kwargs["ssl_context"]
    fake_socket = MagicMock()
    wrapper.wrap_socket(fake_socket, server_hostname="127.0.0.1")
    context.wrap_socket.assert_called_once_with(fake_socket, server_hostname="ilo.example.invalid")


async def test_redfish_requires_single_system():
    backend = RedfishBackend(device(), MagicMock())
    backend._request = AsyncMock(return_value={"Members": [
        {"@odata.id": "/redfish/v1/Systems/one"}, {"@odata.id": "/redfish/v1/Systems/two"}
    ]})
    assert "error" in await backend.power_off()
    backend._request.assert_awaited_once_with("GET", "/redfish/v1/Systems")
