"""Self-update tool confirmation and fresh preview through the pinned MCP SDK.

All operations use in-process SDK contexts and synthetic update results.
No process, checkout, remote service or actual update is touched.
"""
from __future__ import annotations

import json
from functools import wraps
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import Client, types
from mcp.server.connection import Connection
from mcp.server.context import ServerRequestContext
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.session import ServerSession
from mcp.shared.exceptions import NoBackChannelError
from mcp.shared.jsonrpc_dispatcher import _JSONRPCDispatchContext
from mcp.shared.transport_context import TransportContext

from beaconmcp import audit, confirm, updates
from beaconmcp.config import UpdatesConfig
from beaconmcp.maintenance import register_maintenance_tools

UPDATE = "beaconmcp_self_update"
CHECK = "beaconmcp_check_update"
LEGACY = "2025-11-25"
MODERN = "2026-07-28"
REVIEWED_SHA = "a" * 40


class Outbound:
    """In-process request channel with the same contract as the SDK transport."""

    def __init__(self, *, available=False, structural_available=None, error=None, action="accept", yes=True):
        self.can_send_request = available
        self.transport = TransportContext(
            kind="streamable-http",
            can_send_request=available if structural_available is None else structural_available,
        )
        self.error = error
        self.action = action
        self.yes = yes
        self.requests = []

    async def send_raw_request(self, method, params, opts=None):
        self.requests.append(method)
        if self.error is not None:
            raise self.error
        if not self.can_send_request:
            raise NoBackChannelError(method)
        return {
            "action": self.action,
            **({"content": {"confirm": self.yes}} if self.action == "accept" else {}),
        }


@pytest.fixture
def fixtures(monkeypatch):
    seen = {"applied": [], "checked": [], "audit": []}

    def fake_apply(**kwargs):
        seen["applied"].append(kwargs)
        return updates.UpdateResult(ok=True)

    def fake_check(**kwargs):
        seen["checked"].append(kwargs)
        return updates.UpdateInfo(
            checked_at=0, available=True, latest_ref="newref" if kwargs.get("force") else "cached",
        )

    monkeypatch.setattr(updates, "apply_update", fake_apply)
    monkeypatch.setattr(updates, "check_for_update", fake_check)
    monkeypatch.setattr(updates, "invalidate_cache", lambda: None)
    monkeypatch.setattr(audit, "emit", lambda event, **fields: seen["audit"].append(event))
    return seen


def _server(*, strict=False, enabled=True, allow=True):
    # Mirror server._metric_tool's confirmation wiring around the real
    # maintenance tool, excluding metrics and the thread offload (all mocks).
    mcp = MCPServer("update-test")
    original_tool = mcp.tool

    def register(*args, **kwargs):
        def decorate(func):
            name = func.__name__

            @wraps(func)
            async def wrapped(**kw):
                ctx = kw.pop("_beacon_ctx", None)
                answer = kw.pop(confirm.RESOLVE_KW, None)
                kw = await confirm.confirm_destructive(ctx, name, kw, strict=strict, answer=answer)
                return func(**kw)

            wrapped.__annotations__ = {**func.__annotations__, "_beacon_ctx": Context}
            if name in confirm.DEFAULT_CONFIRM_TOOLS:
                confirm.add_confirm_param(wrapped, func, name, confirm.DEFAULT_CONFIRM_TOOLS)
            return original_tool(*args, **kwargs)(wrapped)
        return decorate

    mcp.tool = register
    register_maintenance_tools(
        mcp, UpdatesConfig(enabled=enabled, allow_self_update=allow),
        config_path=Path("fixture.yaml"),
    )
    return mcp


def _context(mcp, channel, arguments, *, name=UPDATE, version=LEGACY, raw=None):
    # Use the real SDK's session/capabilities and request context, with a
    # channel double that refuses to send when no backchannel exists.
    conn = Connection.from_envelope(version, None, {"elicitation": {"form": {}}})
    session = ServerSession(channel, conn)
    request = ServerRequestContext(
        session=session, lifespan_context={}, protocol_version=version,
        method="tools/call", request_id=1,
        params={"name": name, "arguments": arguments if raw is None else raw},
    )
    return Context(request_context=request, mcp_server=mcp)


async def _call(mcp, channel, arguments, **options):
    ctx = _context(mcp, channel, arguments, **options)
    result = await mcp.call_tool(UPDATE, arguments, ctx)
    assert isinstance(result, types.CallToolResult)
    return _payload(result)


def _payload(result):
    if result.structured_content is not None:
        data = result.structured_content
    else:
        data = json.loads(result.content[0].text)
    return data.get("result", data)


@pytest.mark.parametrize("arguments,applies", [
    ({}, False), ({"confirm": False}, False),
    ({"confirm": True, "expected_sha": REVIEWED_SHA}, True),
])
async def test_no_backchannel_self_update_contract(fixtures, arguments, applies):
    mcp, channel = _server(), Outbound()
    result = await _call(mcp, channel, arguments)
    assert result["applied"] is applies
    assert bool(fixtures["applied"]) is applies
    assert channel.requests == [], "the impossible dialog must not be attempted"
    assert ("tool.confirm.declared" in fixtures["audit"]) is applies
    assert "tool.confirm.ok" not in fixtures["audit"]
    if not applies:
        assert result["reason"] == "confirmation_required"


@pytest.mark.parametrize("arguments", [{"confirm": True}, {"confirm": False}, {}])
async def test_no_backchannel_strict_still_refuses(fixtures, arguments):
    channel = Outbound()
    with pytest.raises(ToolError, match="confirm_strict"):
        await _call(_server(strict=True), channel, arguments)
    assert channel.requests == [] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.unavailable"]


@pytest.mark.parametrize("not_a_boolean", ["true", 1])
async def test_coerced_truthy_values_are_not_declared_confirmation(fixtures, not_a_boolean):
    channel = Outbound()
    with pytest.raises(ToolError, match="explicit boolean"):
        await _call(_server(), channel, {"confirm": not_a_boolean})
    assert channel.requests == [] and fixtures["applied"] == []


@pytest.mark.parametrize("action,yes", [("decline", True), ("cancel", True), ("accept", False)])
async def test_deliverable_dialog_takes_precedence_over_declared_yes(fixtures, action, yes):
    channel = Outbound(available=True, action=action, yes=yes)
    with pytest.raises(ToolError, match="Cancelled"):
        await _call(_server(), channel, {"confirm": True})
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.declined"]


async def test_deliverable_dialog_approval_still_works(fixtures):
    channel = Outbound(available=True)
    result = await _call(_server(), channel, {"expected_sha": REVIEWED_SHA})
    assert result["applied"] and len(fixtures["applied"]) == 1
    assert fixtures["applied"][0]["expected_sha"] == REVIEWED_SHA
    assert channel.requests == ["elicitation/create"]
    assert fixtures["audit"][0] == "tool.confirm.ok"


@pytest.mark.parametrize("error", [NoBackChannelError("elicitation/create"), TimeoutError("timeout"), RuntimeError("error")])
async def test_dialog_errors_are_never_fallback(fixtures, error):
    channel = Outbound(available=True, error=error)
    with pytest.raises(ToolError, match="could not show it"):
        await _call(_server(), channel, {"confirm": True})
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.unavailable"]


async def test_received_decline_cannot_be_ignored_when_capability_changes(fixtures):
    # A received outcome is authoritative, even if a subsequent capability
    # declaration no longer advertises form elicitation.
    ctx = SimpleNamespace(request_context=SimpleNamespace(session=SimpleNamespace()))
    with pytest.raises(confirm.ConfirmationDeclined):
        await confirm.confirm_destructive(
            ctx, UPDATE, {"confirm": True}, answer=SimpleNamespace(action="decline", data=None),
        )
    assert fixtures["applied"] == [] and fixtures["audit"] == ["tool.confirm.declined"]


async def test_closed_capable_channel_is_not_structural_fallback(fixtures):
    channel = Outbound(available=False, structural_available=True)
    with pytest.raises(ToolError, match="could not show it"):
        await _call(_server(), channel, {"confirm": True})
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.unavailable"]


async def test_unknown_transport_is_not_structural_fallback(fixtures):
    channel = Outbound()
    del channel.transport
    with pytest.raises(ToolError, match="could not show it"):
        await _call(_server(), channel, {"confirm": True})
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.unavailable"]


@pytest.mark.parametrize("structural_available,closed,applies", [
    (False, False, True), (True, True, False),
])
async def test_actual_sdk_dispatch_context_distinguishes_closed_transport(
    fixtures, structural_available, closed, applies,
):
    # The pinned SDK's real dispatch context exposes both flags. The only
    # possible send would raise before touching its dispatcher, so no peer
    # or transport I/O is needed in this regression.
    channel = _JSONRPCDispatchContext(
        transport=TransportContext(kind="streamable-http", can_send_request=structural_available),
        _dispatcher=None, _request_id=1, _closed=closed,
    )
    assert channel.can_send_request is False
    mcp = _server()
    if applies:
        result = await _call(mcp, channel, {"confirm": True, "expected_sha": REVIEWED_SHA})
        assert result["applied"] and len(fixtures["applied"]) == 1
        assert fixtures["applied"][0]["expected_sha"] == REVIEWED_SHA
    else:
        with pytest.raises(ToolError, match="could not show it"):
            await _call(mcp, channel, {"confirm": True})
        assert fixtures["applied"] == []


async def test_decline_remains_authoritative_after_channel_closes(fixtures):
    channel = Outbound(available=False, structural_available=True)
    ctx = _context(_server(), channel, {"confirm": True})
    with pytest.raises(confirm.ConfirmationDeclined):
        await confirm.confirm_destructive(
            ctx, UPDATE, {"confirm": True}, answer=SimpleNamespace(action="decline", data=None),
        )
    assert channel.requests == [] and fixtures["applied"] == []
    assert fixtures["audit"] == ["tool.confirm.declined"]


async def test_context_for_other_tool_is_not_fallback(fixtures):
    channel = Outbound()
    with pytest.raises(ToolError, match="could not show it"):
        await _call(_server(), channel, {"confirm": True}, name="other")
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []


async def test_unrelated_tool_never_uses_fallback(fixtures):
    channel = Outbound()
    ctx = _context(_server(), channel, {"confirm": True}, name="bmc_power_off")
    with pytest.raises(confirm.ConfirmationUnavailable):
        await confirm.confirm_destructive(ctx, "bmc_power_off", {"confirm": True})
    assert channel.requests == ["elicitation/create"] and fixtures["applied"] == []


@pytest.mark.parametrize("action,value", [("decline", True), ("cancel", True), ("accept", False), ("accept", True)])
async def test_modern_input_required_remains_authoritative(fixtures, action, value):
    asked = []

    async def cb(context, params):
        asked.append(params.message)
        return types.ElicitResult(action=action, content={"confirm": value} if action == "accept" else None)

    async with Client(_server(), mode=MODERN, elicitation_callback=cb) as client:
        result = await client.call_tool(UPDATE, {"confirm": True, "expected_sha": REVIEWED_SHA})
    allowed = action == "accept" and value is True
    assert not result.is_error if allowed else result.is_error
    assert len(asked) == 1 and bool(fixtures["applied"]) is allowed
    if allowed:
        assert fixtures["applied"][0]["expected_sha"] == REVIEWED_SHA
    assert "tool.confirm.declared" not in fixtures["audit"]


async def test_modern_request_without_approved_input_is_not_fallback(fixtures):
    # Test the confirmation gate directly to ensure the modern path cannot
    # fall through merely because its transport has no request backchannel.
    channel = Outbound()
    ctx = _context(_server(), channel, {"confirm": True}, version=MODERN)
    with pytest.raises(confirm.ConfirmationUnavailable):
        await confirm.confirm_destructive(ctx, UPDATE, {"confirm": True})
    assert fixtures["applied"] == [] and fixtures["audit"] == ["tool.confirm.unavailable"]


async def test_force_check_refreshes_read_only_result(fixtures):
    async with Client(_server(), mode="legacy") as client:
        first = await client.call_tool(CHECK, {})
        fresh = await client.call_tool(CHECK, {"force": True})
    assert _payload(first)["latest_ref"] == "cached"
    assert _payload(fresh)["latest_ref"] == "newref"
    assert [kw["force"] for kw in fixtures["checked"]] == [False, True]
    assert fixtures["applied"] == []


@pytest.mark.parametrize("enabled,allow", [(False, True), (True, False)])
async def test_update_disabled_still_not_registered(fixtures, enabled, allow):
    mcp = _server(enabled=enabled, allow=allow)
    async with Client(mcp, mode="legacy") as client:
        listed = await client.list_tools()
    assert UPDATE not in {tool.name for tool in listed.tools}
    assert fixtures["applied"] == []


@pytest.mark.parametrize("expected", [None, "", "a" * 12, "invalid", "a" * 41])
@pytest.mark.parametrize("interactive", [False, True])
async def test_confirmed_update_requires_the_full_reviewed_revision(fixtures, expected, interactive):
    arguments = {"confirm": True}
    if expected is not None:
        arguments["expected_sha"] = expected
    channel = Outbound(available=interactive)
    result = await _call(_server(), channel, arguments)
    assert result["reason"] == "expected_sha_required"
    assert not result["applied"] and not fixtures["applied"]
    assert "maintenance.self_update.start" not in fixtures["audit"]
    assert channel.requests == (["elicitation/create"] if interactive else [])


@pytest.mark.parametrize("length", [40, 64])
async def test_declared_confirmation_applies_the_approved_revision(fixtures, length):
    sha = "1" * length
    result = await _call(_server(), Outbound(), {"confirm": True, "expected_sha": sha})
    assert result["applied"] and fixtures["applied"][0]["expected_sha"] == sha
