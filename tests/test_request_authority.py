"""Offline authorization checks across HTTP, MCP and the transport dispatch boundary."""

from unittest.mock import Mock

import pytest
from mcp import types

from beaconmcp.access import AccessPolicy, Consent
from test_mcp_http_stack import _body, _build_stack, _client, _handshake, _headers, _rpc


async def _call(client, token, mode, tool, args):
    params = {"name": tool, "arguments": args}
    if mode == "legacy":
        headers = await _handshake(client, token)
    else:
        params["_meta"] = {
            types.PROTOCOL_VERSION_META_KEY: mode, types.CLIENT_CAPABILITIES_META_KEY: {},
        }
        headers = _headers(token, **{
            "MCP-Protocol-Version": mode, "MCP-Method": "tools/call", "MCP-Name": tool,
        })
    reply = await client.post("/mcp", headers=headers, json=_rpc("tools/call", 4, params))
    assert reply.status_code == 200
    return _body(reply)["result"]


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
    remote.get.assert_called_once()
    if change == "same":
        remote.post.assert_called_once()
        assert reply["structuredContent"]["state"] == "pending"
    else:
        remote.post.assert_not_called()
        assert "authorization" in reply["structuredContent"]["error"].lower()
