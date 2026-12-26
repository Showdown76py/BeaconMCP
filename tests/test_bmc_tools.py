"""Public BMC schemas and responses through the MCP SDK."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer

from beaconmcp import bmc
from beaconmcp.config import Config
from beaconmcp.dashboard.console import ConsoleConfig


def device(name="rack", kind="redfish", verify_tls=True):
    return SimpleNamespace(
        id=name,
        type=kind,
        verify_tls=verify_tls,
        power_status=AsyncMock(return_value={"power_status": "on"}),
        health=AsyncMock(return_value={"fans": [1], "summary": "ok"}),
        server_info=AsyncMock(return_value={"serial": "sample", "model": "test"}),
        event_log=AsyncMock(return_value={"events": [1], "total": 1}),
        power_on=AsyncMock(return_value={"state": "requested"}),
        power_off=AsyncMock(return_value={"state": "requested"}),
        power_reset=AsyncMock(return_value={"state": "requested"}),
    )


def server(*devices):
    srv = MCPServer("synthetic BMC")
    bmc.register_bmc_tools(srv, {d.id: d for d in devices})
    return srv


async def call(client, name, **kwargs):
    result = await client.call_tool("bmc_" + name, kwargs)
    assert not result.is_error
    return result.structured_content


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_sdk_bmc_only_workflow(mode):
    one = device()
    async with Client(server(one), mode=mode) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert tools == {
            "bmc_" + name
            for name in (
                "list_devices",
                "server_info",
                "health_status",
                "power_status",
                "power_on",
                "power_off",
                "power_reset",
                "get_event_log",
            )
        }
        assert await call(client, "list_devices") == {
            "devices": [{"type": "redfish", "id": "rack"}]
        }
        assert await call(client, "server_info", fields=["model"]) == {"model": "test"}
        assert await call(client, "health_status", fields=["fans"]) == {"fans": [1]}
        status = await call(client, "power_status")
        assert status["power_status"] == status["power_state"] == "on"
        assert status["status"] == "ok" and status["verify_tls"] is True
        assert status["type"] == "redfish" and status["device_id"] == "rack"
        assert await call(client, "get_event_log", limit=500, fields=["events"]) == {
            "events": [1]
        }
        assert await call(client, "get_event_log", limit=0, fields=["total"]) == {
            "total": 1
        }
        for action in ("power_on", "power_off", "power_reset"):
            assert (await call(client, action))["state"] == "requested"
    assert [a.args for a in one.event_log.await_args_list] == [(200,), (1,)]
    one.power_off.assert_awaited_once_with(False)
    one.power_on.assert_awaited_once_with()
    one.power_reset.assert_awaited_once_with()


async def test_no_devices_means_no_registered_tools():
    async with Client(server()) as client:
        assert (await client.list_tools()).tools == []


async def test_multiple_controllers_require_an_explicit_device():
    first = device("one")
    second = device("two", "ipmi", None)
    async with Client(server(first, second)) as client:
        for name in ("power_on", "power_off", "power_reset", "power_status"):
            assert "error" in await call(client, name)
            result = await call(client, name, device_id="unknown-private")
            assert "error" in result and "unknown-private" not in str(result)
        assert (await call(client, "power_off", device_id="two", force=True))[
            "state"
        ] == "requested"
    for attr in ("power_on", "power_off", "power_reset", "power_status"):
        getattr(first, attr).assert_not_awaited()
    second.power_off.assert_awaited_once_with(True)


@pytest.mark.parametrize(
    ("tool", "backend"),
    [
        ("server_info", "server_info"),
        ("health_status", "health"),
        ("get_event_log", "event_log"),
    ],
)
async def test_projection_preserves_failure_and_partial_flags(tool, backend):
    one = device()
    getattr(one, backend).side_effect = [
        {"error": "Unavailable.", "code": "unreachable"},
        {
            "partial": True,
            "errors": ["One source failed."],
            "fans": [],
            "other": "not requested",
        },
    ]
    async with Client(server(one)) as client:
        result = await call(client, tool, fields=["fans"])
        assert result == {"error": "Unavailable.", "code": "unreachable"}
        data = await call(client, tool, fields=["fans"])
        assert data == {"partial": True, "errors": ["One source failed."], "fans": []}


@pytest.mark.parametrize(
    ("kind", "verify", "reply", "expected"),
    [
        (
            "hp_ilo",
            True,
            {"power_status": "ON"},
            {"power_status": "ON", "status": "ok"},
        ),
        (
            "ipmi",
            None,
            {"power_status": "off", "raw": "Chassis Power is off"},
            {"power_status": "off", "status": "ok", "raw": "Chassis Power is off"},
        ),
        (
            "redfish",
            False,
            {"power_status": "off", "power_state": "off"},
            {
                "power_status": "off",
                "power_state": "off",
                "status": "warning",
                "code": "tls_unverified",
            },
        ),
        (
            "redfish",
            True,
            {"power_status": "poweringon"},
            {"power_status": "poweringon", "status": "warning", "code": "transition"},
        ),
    ],
)
async def test_power_diagnostic_retains_backend_fields(kind, verify, reply, expected):
    one = device(kind=kind, verify_tls=verify)
    one.power_status.return_value = {
        **reply,
        "host": "private-address",
        "token": "private-value",
    }
    async with Client(server(one)) as client:
        result = await call(client, "power_status")
    assert result.items() >= expected.items()
    assert result["verify_tls"] is verify
    assert "private" not in str(result)
    one.power_status.assert_awaited_once()
    one.health.assert_not_awaited()


async def test_unexpected_and_tunnel_exceptions_are_sanitized():
    one = device()
    one.power_reset.side_effect = RuntimeError("private output")
    one.health.side_effect = bmc.BMCTunnelError("private address")
    async with Client(server(one)) as client:
        for action in ("power_reset", "health_status"):
            result = await call(client, action)
            assert result["error"] and "private" not in str(result)


@pytest.mark.parametrize(
    "code",
    [
        "tls",
        "authentication",
        "permission",
        "timeout",
        "selection",
        "missing_binary",
        "ipmi_failed",
        "unsupported",
        "redirect",
        "invalid_response",
        "unreachable",
        "too_large",
        "busy",
    ],
)
async def test_diagnostics_use_stable_actions_instead_of_backend_errors(code):
    one = device()
    one.power_status.return_value = {
        "error": "private detail",
        "raw": "private token",
        "code": code,
    }
    result = await bmc.diagnose_device({"rack": one}, "rack")
    assert result["code"] == code and result["status"] == "error"
    assert result["error"] and result["message"] and result["suggestion"]
    assert result["power_status"] == "unknown"
    assert "private" not in str(result)
    one.power_status.assert_awaited_once()
    one.power_on.assert_not_awaited()


@pytest.mark.parametrize(
    "reply",
    [
        None,
        [],
        {"power_status": "?"},
        {"code": [], "error": "private"},
        RuntimeError("private"),
        bmc.BMCTunnelError("private"),
    ],
)
async def test_unusable_status_is_an_error(reply):
    one = device()
    one.power_status.side_effect = [reply]
    result = await bmc.diagnose_device({"rack": one}, "rack")
    assert result["status"] == "error" and "private" not in str(result)
    expected = "invalid_response"
    if isinstance(reply, bmc.BMCTunnelError):
        expected = "tunnel"
    elif isinstance(reply, RuntimeError) or (
        isinstance(reply, dict) and "error" in reply
    ):
        expected = "failed"
    assert result["code"] == expected


@pytest.mark.parametrize("kind", ["idrac", "supermicro", "redfish"])
@pytest.mark.parametrize("verify", [True, False])
async def test_redfish_alias_survives_registry_sdk_and_console(kind, verify):
    config = Config._build({"bmc": {"devices": [{
        "id": "rack", "type": kind, "host": "controller.invalid", "user": "reader",
        "password": "dummy", "verify_tls": verify,
    }]}})
    registry = bmc.build_registry(config)
    ping = AsyncMock(side_effect=[
        {"Members": [{"@odata.id": "/redfish/v1/Systems/one"}]},
        {"PowerState": "On", "Id": "one"},
    ])
    registry["rack"]._request = ping
    async with Client(server(registry["rack"])) as client:
        devices = await call(client, "list_devices")
        status = await call(client, "power_status", device_id="rack")
    console = ConsoleConfig.from_config(config)
    view = console.snapshot("bmc_power_status", status, device="rack")
    assert view and view["power"] == "on"
    assert devices["devices"] == [{"id": "rack", "type": kind}]
    assert status["type"] == kind and status["power_state"] == "on"
    if not verify:
        assert view["status"] == "warning" and view["code"] == "tls_unverified"
    assert ping.await_count == 2


@pytest.mark.parametrize("conflict", [
    {"power_state": "off"}, {"status": "error"}, {"code": "permission"},
    {"type": "ipmi"}, {"device_id": "other"}, {"partial": True}, {"errors": ["stale"]},
    {"verify_tls": False},
])
async def test_contradictory_power_reading_does_not_gain_an_ok_label(conflict):
    one = device()
    one.power_status.return_value = {"power_status": "on", **conflict}
    result = await bmc.diagnose_device({"rack": one}, "rack")
    assert result["status"] == "error" and result["code"] == "invalid_response"
    assert result["power_status"] == "unknown"


async def test_unknown_diagnostic_does_not_invoke_another_device():
    one = device()
    result = await bmc.diagnose_device({"rack": one}, "unknown-private")
    assert result["status"] == "error" and "unknown-private" not in str(result)
    one.power_status.assert_not_awaited()


async def test_diagnostic_deadline_cancels_the_call():
    one = device()
    stopped = asyncio.Event()

    async def hang():
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    one.power_status.side_effect = hang
    result = await asyncio.wait_for(
        bmc.diagnose_device({"rack": one}, "rack", timeout=0.01), 0.5
    )
    assert result["code"] == "timeout" and stopped.is_set()


async def test_selection_advice_contains_only_valid_local_system_paths():
    first = device()
    first.power_status.return_value = {
        "error": "private detail",
        "code": "selection",
        "system_paths": [
            "/redfish/v1/Systems/one",
            "/redfish/v1/Systems/two",
            "/redfish/v1/Systems/three?private",
            "//private",
            {},
        ],
    }
    result = await bmc.diagnose_device({"rack": first}, "rack")
    assert result["system_paths"] == [
        "/redfish/v1/Systems/one",
        "/redfish/v1/Systems/two",
    ]
    assert "private" not in str(result)


async def test_status_timeout_does_not_consume_caller_cancellation():
    one = device()
    started = asyncio.Event()

    async def hold():
        started.set()
        await asyncio.Event().wait()

    one.power_status.side_effect = hold
    action = asyncio.create_task(bmc.diagnose_device({"rack": one}, "rack"))
    await started.wait()
    action.cancel()
    with pytest.raises(asyncio.CancelledError):
        await action
