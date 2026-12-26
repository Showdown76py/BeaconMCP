"""Offline authorization checks across HTTP, MCP and the transport dispatch boundary."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from mcp import types

from beaconmcp.access import AccessPolicy, Consent, current_grant
from test_mcp_http_stack import _body, _build_stack, _client, _handshake, _headers, _rpc
from test_update_confirmation_transport import REVIEWED_SHA, UPDATE, fixtures as fixtures


async def _call(client, token, mode, tool, args, *, forms=False, **retry):
    params = {"name": tool, "arguments": args, **retry}
    if mode == "legacy":
        headers = await _handshake(client, token)
    else:
        params["_meta"] = {
            types.PROTOCOL_VERSION_META_KEY: mode,
            types.CLIENT_CAPABILITIES_META_KEY: {"elicitation": {"form": {}}} if forms else {},
        }
        headers = _headers(token, **{
            "MCP-Protocol-Version": mode, "MCP-Method": "tools/call", "MCP-Name": tool,
        })
    return await client.post("/mcp", headers=headers, json=_rpc("tools/call", 5 if retry else 4, params))


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("credential", ["local", "connector"])
@pytest.mark.parametrize("change", ["same", "logout", "downgrade"])
async def test_role_change_during_preflight_cancels_dispatch(
    tmp_path, monkeypatch, mode, credential, change,
):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, server

    app, owner, token = stack["app"], stack["client_id"], stack["token"]
    store = auth._active_token_store
    if credential == "connector":
        connector, _ = auth.ClientStore(tmp_path / "clients.json").create_dynamic(
            owner_client_id=owner, registration_source="fixture", name="fixture",
        )
        token = store.issue_oauth(connector, refresh=True, consent=Consent(owner, "operator")).access_token

    def policy(role):
        return AccessPolicy("observer", {owner: role})

    monkeypatch.setattr(server.config.server, "access", policy("operator"))

    def read():
        if change == "logout":
            store.revoke(token)
        else:
            server.config.server.access = policy("observer" if change == "downgrade" else "operator")
        return {"vmid": 101, "status": "running"}

    remote = Mock()
    remote.get.side_effect = read
    remote.post.return_value = "UPID:lab:00001234:00000001:640B77FA:qmshutdown:101:ops@pve:"
    monkeypatch.setattr(server.proxmox_client, "_get_connection", lambda node: lambda path: remote)
    async with app.router.lifespan_context(app), _client(app) as client:
        reply = await _call(client, token, mode, "proxmox_vm_stop", {"node": "lab", "vmid": 101})
    assert reply.status_code == 200
    reply = _body(reply)["result"]
    remote.get.assert_called_once()
    if change == "same":
        remote.post.assert_called_once()
        assert reply["structuredContent"]["state"] == "pending"
    else:
        remote.post.assert_not_called()
        assert "authorization" in reply["structuredContent"]["error"].lower()


@pytest.mark.parametrize("principal", ["rotated", "sibling", "reassigned"])
async def test_http_input_required_tracks_the_authenticated_principal(tmp_path, monkeypatch, principal):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, server

    app, owner = stack["app"], stack["client_id"]
    store = auth._active_token_store
    registry = tmp_path / "clients.json"
    clients = auth.ClientStore(registry)
    other, _, _ = clients.create("other")

    def connect():
        connector, _ = clients.create_dynamic(
            owner_client_id=owner, registration_source="fixture", name="fixture",
        )
        return connector

    connector = connect()
    consent = Consent(owner, "admin")
    original = store.issue_oauth(connector, refresh=True, consent=consent)
    target = SimpleNamespace(
        id="rack-one", type="hp_ilo", power_reset=AsyncMock(return_value={"state": "requested"}),
    )
    monkeypatch.setitem(server.bmc_registry, target.id, target)
    args = ("2026-07-28", "bmc_power_reset", {"device_id": target.id})
    async with app.router.lifespan_context(app), _client(app) as client:
        first = await _call(client, original.access_token, *args, forms=True)
        request = _body(first)["result"]
        question, = request["inputRequests"]
        target.power_reset.assert_not_awaited()
        if principal == "rotated":
            replacement = store.refresh(original.refresh_token, connector, current=consent)
        elif principal == "sibling":
            replacement = store.issue_oauth(connect(), consent=consent)
        else:
            data = json.loads(registry.read_text())
            row = next(item for item in data["clients"] if item["client_id"] == connector)
            row["owner_client_id"] = other
            registry.write_text(json.dumps(data))
            replacement = store.issue_oauth(connector, consent=Consent(other, "admin"))
        response = await _call(
            client, replacement.access_token, *args, forms=True,
            requestState=request["requestState"],
            inputResponses={question: {"action": "accept", "content": {"confirm": True}}},
        )
    if principal == "rotated":
        assert response.status_code == 200
        assert not _body(response)["result"]["isError"]
        target.power_reset.assert_awaited_once()
    else:
        target.power_reset.assert_not_awaited()
        assert response.status_code == 400
        assert "requestState" in _body(response)["error"]["message"]


@pytest.mark.parametrize("credential", ["internal", "named", "script"])
async def test_direct_credentials_stay_with_their_issuing_owner(tmp_path, monkeypatch, credential):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, server

    app, owner, token = stack["app"], stack["client_id"], stack["token"]
    registry = tmp_path / "clients.json"
    other, _, _ = auth.ClientStore(registry).create("other")
    store = auth._active_token_store
    if credential == "named":
        token, _ = store.issue(owner, name="fixture")
    elif credential == "script":
        token = store.issue_oauth(owner).access_token

    monkeypatch.setattr(server.config.server, "access", AccessPolicy("observer", {other: "admin"}))
    async with app.router.lifespan_context(app), _client(app) as client:
        before = await _call(client, token, "2026-07-28", "ssh_list_sessions", {})
        assert before.status_code == 200 and _body(before)["result"]["isError"]
        data = json.loads(registry.read_text())
        row = next(item for item in data["clients"] if item["client_id"] == owner)
        row.update(owner_client_id=other, registration_source="fixture", totp_secret="")
        registry.write_text(json.dumps(data))
        after = await _call(client, token, "2026-07-28", "ssh_list_sessions", {})
    assert after.status_code == 401


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("revoke", [False, True])
async def test_worker_rechecks_session_when_queued_tool_starts(
    tmp_path, monkeypatch, fixtures, mode, revoke,
):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, server

    app, token = stack["app"], stack["token"]
    run_sync = server.anyio.to_thread.run_sync
    queued = []

    async def delayed(function, *args, **kwargs):
        grant = current_grant.get()
        if grant and function is not grant.active and not queued:
            queued.append(grant.client_id)
            if revoke:
                auth._active_token_store.revoke(token)
        return await run_sync(function, *args, **kwargs)

    monkeypatch.setattr(server.anyio.to_thread, "run_sync", delayed)
    async with app.router.lifespan_context(app), _client(app) as client:
        response = await _call(client, token, mode, UPDATE, {"expected_sha": REVIEWED_SHA, "confirm": True})
    assert queued == [stack["client_id"]]
    assert len(fixtures["applied"]) == (0 if revoke else 1)
    assert _body(response)["result"]["isError"] is revoke
