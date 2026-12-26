from __future__ import annotations

import json

import pytest
import yaml

from beaconmcp.config import Config, ConfigError

from test_mcp_http_stack import _body, _build_stack, _client, _handshake, _rpc


def load_config(tmp_path, server):
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({
        "version": 1, "server": server,
        "ssh": {"hosts": [{"name": "edge", "host": "192.0.2.13", "user": "ops", "password": "fixture"}]},
    }))
    return Config.load(config_path=path)


@pytest.mark.parametrize("value", [
    None, [], {}, {"default_role": "typo"}, {"default_role": []},
    {"default_role": "observer", "clients": ["id"]},
    {"default_role": "observer", "clients": {"demo": "Administrator"}},
    {"default_role": "operator", "clients": {"": "admin"}},
    {"default_role": "operator", "clients": {"one two": "admin"}},
    {"default_role": "operator", "clients": {"a": False}},
    {"default_role": "observer", "client": {"a": "admin"}},
])
def test_malformed_policy_is_not_an_admin_fallback(tmp_path, value):
    with pytest.raises(ConfigError, match="server.access"):
        load_config(tmp_path, {"access": value})


def test_legacy_config_and_explicit_owner_mappings(tmp_path):
    assert load_config(tmp_path, {}).server.access is None
    cfg = load_config(tmp_path, {"access": {"default_role": "observer", "clients": {
        "demo": "admin", "ops": "operator",
    }}})
    assert cfg.server.access.role("demo") == "admin"
    assert cfg.server.access.role("ops") == "operator"
    assert cfg.server.access.role("other") == "observer"
    assert "demo" not in repr(cfg.redacted()["server"]["access"])


@pytest.mark.parametrize("role, allow_start, allow_admin", [
    ("observer", False, False), ("operator", True, False), ("admin", True, True),
])
@pytest.mark.parametrize("derived", [False, True])
async def test_real_transport_discovery_and_dispatch_follow_owner(
    tmp_path, monkeypatch, role, allow_start, allow_admin, derived,
):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, server
    from beaconmcp.access import AccessPolicy, Consent

    auth_id = stack["client_id"]
    token = stack["token"]
    roles = {auth_id: role}
    if derived:
        connector, _ = auth.ClientStore(tmp_path / "clients.json").create_dynamic(
            owner_client_id=auth_id, registration_source="fixture", name="fixture",
        )
        token = auth._active_token_store.issue_oauth(
            connector, refresh=True, consent=Consent(auth_id, role),
        ).access_token
        roles[connector] = "observer" if allow_admin else "admin"
    monkeypatch.setattr(server.config.server, "access", AccessPolicy("observer", roles))
    monkeypatch.setattr(server.config, "infrastructure", {"notes": ["private annotation"]})
    app = stack["app"]
    async with app.router.lifespan_context(app), _client(app) as client:
        headers = await _handshake(client, token)
        listing = await client.post("/mcp", headers=headers, json=_rpc("tools/list", 2))
        tools = {t["name"] for t in _body(listing)["result"]["tools"]}
        assert {"cluster_overview", "proxmox_task_status", "security_end_session"} <= tools
        assert ("proxmox_vm_start" in tools) is allow_start
        for name in ("ssh_run", "proxmox_run", "proxmox_vm_config", "proxmox_upload_link",
                     "proxmox_vm_create", "proxmox_read_file", "proxmox_logs_panel", "bmc_power_off"):
            assert (name in tools) is allow_admin
        resource = await client.post("/mcp", headers=headers, json=_rpc(
            "resources/read", 4, {"uri": "beaconmcp://infrastructure"},
        ))
        assert ("private annotation" in resource.text) is allow_admin
        prompt = await client.post("/mcp", headers=headers, json=_rpc(
            "prompts/get", 5, {"name": "beaconmcp_context"},
        ))
        assert ("private annotation" in prompt.text) is allow_admin
        if not allow_admin:
            for index, (name, args) in enumerate([
                ("ssh_run", {"exec_id": "missing"}),
                ("proxmox_vm_stop", {"node": "lab", "vmid": 101, "force": True}),
                ("proxmox_vm_stop", {"node": "lab", "vmid": 101, "force": 1}),
                ("proxmox_vm_config", {"node": "lab", "vmid": 101}),
                ("beaconmcp_self_update", {}),
            ], start=10):
                reply = await client.post("/mcp", headers=headers, json=_rpc(
                    "tools/call", index, {"name": name, "arguments": args},
                ))
                result = _body(reply)["result"]
                assert result["isError"] is True
                assert "role" in result["content"][0]["text"].lower()
        ended = await client.post("/mcp", headers=headers, json=_rpc(
            "tools/call", 21, {"name": "security_end_session", "arguments": {}},
        ))
        assert json.loads(_body(ended)["result"]["content"][0]["text"])["revoked"] is True


def test_new_tools_require_explicit_review_for_restricted_roles():
    from beaconmcp.access import allows

    for role in ("observer", "operator", "missing", None):
        assert not allows(role, "future_tool")
    assert allows("operator", "proxmox_vm_stop", {"force": False})
    assert not allows("operator", "proxmox_vm_stop", {"force": "false"})
    assert not allows("operator", "vm_bulk_action")
    assert not allows("observer", "proxmox_vm_start")
    assert not allows("observer", "ssh_list_sessions")


@pytest.mark.parametrize("change", ["none", "logout", "owner", "role", "unreadable"])
async def test_operator_dispatch_rechecks_live_grant_after_wait(tmp_path, monkeypatch, change):
    stack = _build_stack(tmp_path, monkeypatch)
    from beaconmcp import auth, confirm, server
    from beaconmcp.access import AccessPolicy

    app, owner, token = stack["app"], stack["client_id"], stack["token"]
    monkeypatch.setattr(server.config.server, "access", AccessPolicy("operator", {}))
    sent = []

    async def approval(ctx, name, args, *rest, **kwargs):
        assert name == "proxmox_vm_stop"
        if change == "logout":
            auth._active_token_store.revoke(token)
        elif change == "owner":
            auth.ClientStore(tmp_path / "clients.json").revoke(owner)
        elif change == "role":
            monkeypatch.setattr(server.config.server, "access", AccessPolicy("observer", {}))
        elif change == "unreadable":
            (tmp_path / "clients.json").write_text("invalid")
        return args

    def send(node, path):
        sent.append(path)
        return "UPID:lab:00001234:00000001:640B77FA:qmshutdown:101:ops@pve:"

    monkeypatch.setattr(confirm, "confirm_destructive", approval)
    monkeypatch.setattr(server.proxmox_client, "get", lambda *args: {"vmid": 101, "status": "running"})
    monkeypatch.setattr(server.proxmox_client, "post", send)
    async with app.router.lifespan_context(app), _client(app) as client:
        headers = await _handshake(client, token)
        reply = await client.post("/mcp", headers=headers, json=_rpc(
            "tools/call", 4, {"name": "proxmox_vm_stop", "arguments": {"node": "lab", "vmid": 101}},
        ))
        result = _body(reply)["result"]
        assert result["isError"] is (change != "none")
        assert sent == (["nodes/lab/qemu/101/status/shutdown"] if change == "none" else [])


def test_editing_a_port_preserves_the_access_policy(tmp_path):
    from beaconmcp.wizard import load_yaml_into_draft, render_yaml

    access = {"default_role": "observer", "clients": {"demo": "admin"}}
    load_config(tmp_path, {"access": access})
    draft = load_yaml_into_draft(tmp_path / "policy.yaml")
    draft.server.port = 8535
    output = yaml.safe_load(render_yaml(draft))
    assert output["server"]["access"] == access
    assert output["server"]["port"] == 8535
