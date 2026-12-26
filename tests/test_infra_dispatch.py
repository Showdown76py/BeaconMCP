"""Transport authorization checks with synthetic preflight and write replies."""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from requests.exceptions import ConnectTimeout

from beaconmcp import transfers
from beaconmcp.access import Grant, current_grant
from beaconmcp.bmc.hp_ilo import HPILOBackend
from beaconmcp.bmc.ipmi import GenericIPMIBackend
from beaconmcp.bmc.redfish import RedfishBackend
from beaconmcp.config import BMCDevice
from beaconmcp.proxmox.aggregators import register_aggregator_tools
from beaconmcp.proxmox.client import ProxmoxClient
from beaconmcp.proxmox.system import register_system_tools
from beaconmcp.proxmox.vms import register_vm_tools
from beaconmcp.ssh.client import SSHClient


@pytest.fixture
def authorization():
    state = SimpleNamespace(active=True)
    token = current_grant.set(Grant("connector", "owner", lambda: state.active))
    try:
        yield state
    finally:
        current_grant.reset(token)


@pytest.fixture
def proxmox(monkeypatch, tmp_path):
    config = SimpleNamespace(
        pve_nodes=[SimpleNamespace(name="node")],
        server=SimpleNamespace(transfers_dir=tmp_path),
    )
    client = ProxmoxClient(config)
    remote = MagicMock()
    client._get_connection = lambda node: lambda path: remote
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    monkeypatch.setattr(transfers, "register_pusher", lambda fn: None)
    register_vm_tools(mcp, client)
    register_system_tools(mcp, client)
    register_aggregator_tools(mcp, client, config)
    return SimpleNamespace(client=client, tools=tools, remote=remote)


@pytest.mark.parametrize("operation", ["post", "put", "delete"])
def test_guest_authorization_expires_during_preflight(proxmox, authorization, operation):
    def read():
        authorization.active = False
        return {"vmid": 101, "status": "running"}

    proxmox.remote.get.side_effect = read
    action, arguments = {
        "post": ("proxmox_vm_stop", {}),
        "put": ("proxmox_vm_config", {"updates": {"cores": 2}}),
        "delete": ("proxmox_snapshot_delete", {"snapname": "old"}),
    }[operation]
    result = proxmox.tools[action]("node", 101, **arguments)
    getattr(proxmox.remote, operation).assert_not_called()
    assert "authorization" in result["error"].lower()


def test_bulk_workers_keep_the_request_grant(proxmox, authorization):
    def inventory(node, path):
        authorization.active = False
        return [{"vmid": 101}, {"vmid": 102}] if path.endswith("/qemu") else []

    proxmox.client.get = inventory
    result = proxmox.tools["vm_bulk_action"]([101, 102], "start")
    proxmox.remote.post.assert_not_called()
    assert result["ok"] == 0 and result["total"] == 2
    assert all("authorization" in item["error"].lower() for item in result["results"])


async def test_guest_file_worker_keeps_the_request_grant(proxmox, authorization):
    def read():
        authorization.active = False
        return {"vmid": 101, "status": "running"}

    proxmox.remote.get.side_effect = read
    proxmox.remote.post.return_value = None
    result = await proxmox.tools["proxmox_write_file"]("node", 101, "/file", "fixture")
    proxmox.remote.post.assert_not_called()
    assert result["status"] == "error" and "authorization" in result["error"].lower()


def test_write_retry_rechecks_authorization(proxmox, authorization, monkeypatch):
    def unavailable():
        authorization.active = False
        raise ConnectTimeout

    monkeypatch.setattr("beaconmcp.proxmox.client._RETRY_BACKOFF_SECONDS", 0)
    proxmox.remote.post.side_effect = unavailable
    result = proxmox.client.post("node", "nodes/node/qemu/101/status/start")
    proxmox.remote.post.assert_called_once()
    assert "authorization" in result["error"].lower()


def test_response_after_expiry_keeps_its_pve_receipt(proxmox, authorization):
    def submit():
        authorization.active = False
        return "UPID:node:00001234:00000001:640B77FA:qmstart:101:ops@pve:"

    proxmox.remote.get.return_value = {"vmid": 101, "status": "stopped"}
    proxmox.remote.post.side_effect = submit
    result = proxmox.tools["proxmox_vm_start"]("node", 101)
    assert result["state"] == "pending" and result["upid"]
    proxmox.remote.post.assert_called_once()


def _device(kind):
    return BMCDevice("lab", kind, "fixture.invalid", "operator", "dummy", verify_tls=True)


@pytest.mark.parametrize("when", ["before", "after"])
async def test_redfish_authorization_between_selection_and_power(authorization, when):
    backend = RedfishBackend(_device("redfish"), None)
    path = "/redfish/v1/Systems/node"
    target = path + "/Actions/ComputerSystem.Reset"

    async def select(*, write):
        assert write
        authorization.active = when == "after"
        return {"@odata.id": path, "Actions": {"#ComputerSystem.Reset": {"target": target}}}

    async def send(method, url, json):
        authorization.active = False
        return {"accepted": True}

    backend._system = select
    backend._request = AsyncMock(side_effect=send)
    result = await backend.power_reset()
    if when == "after":
        backend._request.assert_awaited_once_with("POST", target, json={"ResetType": "ForceRestart"})
        assert result["state"] == "pending"
    else:
        backend._request.assert_not_awaited()
        assert result["code"] == "authorization_expired" and result["error"]


@pytest.mark.parametrize("force", [True, False])
async def test_ilo_power_is_not_dispatched_after_a_stale_check(monkeypatch, authorization, force):
    ilo = MagicMock()

    def inspect():
        authorization.active = False
        return "ON"

    ilo.get_host_power_status.side_effect = inspect
    monkeypatch.setattr("beaconmcp.bmc.hp_ilo.hpilo.Ilo", lambda *args, **kwargs: ilo)
    backend = HPILOBackend(_device("hp_ilo"), None)
    result = await backend.power_off(force=force)
    ilo.get_host_power_status.assert_called_once()
    ilo.set_host_power.assert_not_called()
    ilo.press_pwr_btn.assert_not_called()
    assert result["code"] == "authorization_expired" and result["error"]


@pytest.mark.parametrize("event", ["revoke", "cancel", "continue"])
async def test_ipmi_power_waits_for_a_slot_before_rechecking_authority(authorization, event):
    backend = GenericIPMIBackend(_device("ipmi"), None)
    backend._slots = asyncio.Semaphore(0)
    backend._execute = AsyncMock(return_value={"stdout": "Chassis Power Control: Reset"})
    queued = asyncio.create_task(backend.power_reset())
    await asyncio.sleep(0)
    assert backend._power_lock.locked()
    if event == "cancel":
        queued.cancel()
        with pytest.raises(asyncio.CancelledError):
            await queued
        backend._execute.assert_not_awaited()
    else:
        authorization.active = event == "continue"
        backend._slots.release()
        result = await queued
        if event == "continue":
            backend._execute.assert_awaited_once_with("chassis", "power", "reset")
            assert result["state"] == "requested"
        else:
            backend._execute.assert_not_awaited()
            assert result["code"] == "authorization_expired" and result["error"]
    assert not backend._power_lock.locked()


@pytest.mark.parametrize("action", ["download", "staging"])
async def test_sftp_rechecks_authorization_after_channel_setup(tmp_path, authorization, action):
    client = SSHClient.__new__(SSHClient)
    sftp = AsyncMock()

    @asynccontextmanager
    async def channel():
        authorization.active = False
        yield sftp

    @asynccontextmanager
    async def use_connection(host):
        yield SimpleNamespace(start_sftp_client=channel)

    client._use_connection = use_connection
    with pytest.raises(PermissionError):
        if action == "staging":
            async with client.staging_file("node"):
                pass
        else:
            await client.sftp_get("node", "/remote", str(tmp_path / "copy"))
    sftp.mkdir.assert_not_awaited()
    sftp.get.assert_not_awaited()
