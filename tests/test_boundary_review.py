"""Cross-module contracts exercised without any infrastructure or real identity."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from mcp import Client, types
from mcp.server.mcpserver.exceptions import ToolError

from beaconmcp import confirm
from test_mcp_http_stack import _build_stack
from test_update_confirmation_transport import REVIEWED_SHA, UPDATE, _server
from test_update_confirmation_transport import fixtures as fixtures


@pytest.fixture
def rack(tmp_path, monkeypatch):
    _build_stack(tmp_path, monkeypatch)
    from beaconmcp import server

    device = SimpleNamespace(
        id="rack-one",
        type="hp_ilo",
        power_off=AsyncMock(return_value={"state": "requested"}),
        power_reset=AsyncMock(return_value={"state": "requested"}),
    )
    for key in list(server.bmc_registry):
        monkeypatch.delitem(server.bmc_registry, key)
    monkeypatch.setitem(server.bmc_registry, device.id, device)
    return server, device


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_singleton_power_confirmation_names_and_binds_controller(rack, mode):
    server, device = rack
    prompts = []

    async def approve(ctx, params):
        prompts.append(params.message)
        return types.ElicitResult(action="accept", content={"confirm": True})

    async with Client(server.mcp, mode=mode, elicitation_callback=approve) as client:
        reply = await client.call_tool("bmc_power_off", {"force": True})
    assert prompts == [f"Power off {device.id} via its BMC (hard power cut)?"]
    assert not reply.is_error
    device.power_off.assert_awaited_once_with(True)


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_invalid_or_ambiguous_controller_never_starts_approval(
    rack, monkeypatch, mode
):
    server, device = rack
    monkeypatch.setitem(server.bmc_registry, "rack-two", SimpleNamespace(id="rack-two"))
    prompts = []

    async def decline(ctx, params):
        prompts.append(params.message)
        return types.ElicitResult(action="decline")

    async with Client(server.mcp, mode=mode, elicitation_callback=decline) as client:
        for arguments in ({}, {"device_id": "other"}):
            result = await client.call_tool("bmc_power_reset", arguments)
            assert result.is_error and "device_id" in result.content[0].text
    assert prompts == []
    device.power_reset.assert_not_awaited()


def test_dashboard_and_server_use_the_same_unambiguous_power_target(rack):
    server, device = rack
    args = {"force": False}
    selected = confirm.bind_bmc_target("bmc_power_off", args)
    assert selected == {"force": False, "device_id": device.id}
    assert args == {"force": False}
    assert confirm.bind_bmc_target("proxmox_vm_stop", args) is args
    assert confirm.bind_bmc_target("bmc_power_status", {}) == {}
    with pytest.raises(ToolError, match="device_id"):
        confirm.bind_bmc_target("bmc_power_on", {}, devices=[])
    with pytest.raises(ToolError, match="device_id"):
        confirm.bind_bmc_target("bmc_power_on", {}, devices=["a", "b"])
    assert confirm.bind_bmc_target("bmc_power_on", {"device_id": "fixture"}) == {
        "device_id": "fixture"
    }


async def test_legacy_dialog_deadline_cannot_turn_into_approval(monkeypatch):
    async def delayed(message, schema):
        try:
            await asyncio.sleep(0.2)
        except asyncio.CancelledError:
            pass
        return SimpleNamespace(action="accept", data=schema(confirm=True))

    caps = SimpleNamespace(elicitation=SimpleNamespace(form={}, url=None))
    ctx = SimpleNamespace(
        request_context=SimpleNamespace(
            session=SimpleNamespace(client_capabilities=caps)
        ),
        elicit=delayed,
    )
    monkeypatch.setattr(confirm, "_DIALOG_TIMEOUT", 0.01, raising=False)
    with pytest.raises(confirm.ConfirmationUnavailable):
        await confirm.confirm_destructive(ctx, "bmc_power_reset", {"device_id": "rack"})


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("confirm_value", ["true", 1])
async def test_explicit_self_update_without_form_requires_boolean(
    mode, confirm_value, fixtures
):
    async with Client(_server(), mode=mode) as client:
        result = await client.call_tool(
            UPDATE, {"confirm": confirm_value, "expected_sha": REVIEWED_SHA}
        )
    assert fixtures["applied"] == []
    assert result.is_error


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("literal", [True, False])
async def test_boolean_update_without_form_preserves_preview_and_consent(
    mode, literal, fixtures
):
    async with Client(_server(), mode=mode) as client:
        result = await client.call_tool(
            UPDATE, {"confirm": literal, "expected_sha": REVIEWED_SHA}
        )
    assert not result.is_error
    assert bool(fixtures["applied"]) is literal
    assert bool(fixtures["checked"]) is (not literal)


async def test_refusal_still_wins_if_policy_no_longer_requires_approval():
    response = SimpleNamespace(action="decline", data=None)
    with pytest.raises(confirm.ConfirmationDeclined):
        await confirm.confirm_destructive(
            None, "bmc_power_reset", {"device_id": "rack"}, tools=[], answer=response
        )
