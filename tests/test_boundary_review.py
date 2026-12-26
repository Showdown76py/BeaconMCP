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


def test_strict_identity_check_does_not_ignore_permission_change(tmp_path, monkeypatch):
    from pathlib import Path

    from beaconmcp.auth import ClientRegistryUnavailable, ClientStore

    path = tmp_path / "clients.json"
    store = ClientStore(path)
    owner, _, _ = store.create("owner")
    assert store.identity_for(owner, require_current=True) == owner
    original = Path.read_text

    def read(target, *args, **kwargs):
        if target == path and not target.stat().st_mode & 0o400:
            raise PermissionError
        return original(target, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    path.chmod(0)
    try:
        assert store.exists(owner)
        with pytest.raises(ClientRegistryUnavailable):
            store.identity_for(owner, require_current=True)
    finally:
        path.chmod(0o600)
    assert store.identity_for(owner, require_current=True) == owner


def test_strict_identity_waits_for_registry_commit_or_rollback(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from beaconmcp.auth import ClientStore

    store = ClientStore(tmp_path / "clients.json")
    owner = store.ensure_sso_user("issuer#alice", "Alice")
    connector, _ = store.create_open_dcr(name="client")
    entered, finish, looking = Event(), Event(), Event()

    def save():
        entered.set()
        assert finish.wait(3)
        raise OSError("fixture disk unavailable")

    def read():
        looking.set()
        return store.identity_for(connector, require_current=True)

    monkeypatch.setattr(store, "_save", save)
    with ThreadPoolExecutor(max_workers=2) as pool:
        binding = pool.submit(store.bind_owner, connector, owner)
        assert entered.wait(3)
        try:
            reading = pool.submit(read)
            assert looking.wait(3)
            with pytest.raises(TimeoutError):
                reading.result(timeout=0.05)
        finally:
            finish.set()
        with pytest.raises(OSError):
            binding.result(timeout=3)
        assert reading.result(timeout=3) is None


def test_registry_lock_does_not_relabel_an_unrelated_file(tmp_path):
    import stat

    from beaconmcp.auth import ClientStore

    target = tmp_path / "separate"
    target.touch()
    target.chmod(0o640)
    path = tmp_path / "clients.json"
    path.with_name("clients.json.lock").hardlink_to(target)
    with pytest.raises(OSError):
        ClientStore(path).create("temporary")
    assert not path.exists()
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


@pytest.mark.parametrize("mixed", [False, True])
def test_registry_cannot_select_an_ambiguous_sso_owner(tmp_path, mixed):
    import json

    from beaconmcp.auth import ClientRegistryUnavailable, ClientStore

    path = tmp_path / "clients.json"
    store = ClientStore(path)
    owner = store.ensure_sso_user("issuer#alice", "Alice")
    if mixed:
        store.create_dynamic(
            owner_client_id=owner, name="connector", registration_source="fixture"
        )
    else:
        store.ensure_sso_user("issuer#bob", "Bob")
    rows = json.loads(path.read_text())
    rows["clients"][1]["sso_subject"] = "issuer#alice" if not mixed else "issuer#bob"
    path.write_text(json.dumps(rows))
    snapshot = path.read_bytes()
    with pytest.raises(ClientRegistryUnavailable):
        store.read_current()
    with pytest.raises(ClientRegistryUnavailable):
        store.ensure_sso_user("issuer#bob", "Bob")
    assert path.read_bytes() == snapshot


@pytest.mark.parametrize("seconds", [0, 1])
def test_awaiting_registration_cannot_be_bound_after_its_deadline(
    tmp_path, monkeypatch, seconds
):
    from beaconmcp import auth

    store = auth.ClientStore(tmp_path / "clients.json")
    owner = store.ensure_sso_user("issuer#alice", "Alice")
    owned, _ = store.create_open_dcr(name="owned")
    assert store.bind_owner(owned, owner)
    client, _ = store.create_open_dcr(name="waiting")
    expiry = store.get(client).created_at + auth.OPEN_DCR_UNBOUND_TTL
    monkeypatch.setattr(auth.time, "time", lambda: expiry + seconds)
    assert not store.bind_owner(client, owner)
    assert store.identity_for(client) is None
    assert store.bind_owner(owned, owner)
    store.create_open_dcr(name="next")
    assert store.get(client) is None
    assert store.identity_for(owned) == owner


@pytest.fixture
def delegation(tmp_path, monkeypatch):
    import json

    from beaconmcp.access import AccessPolicy
    from beaconmcp.auth import ClientStore
    from test_oauth_targets import _challenge
    from test_oidc import _authorize_params

    registry = tmp_path / "clients.json"
    store = ClientStore(registry)
    owner, _, seed = store.create("owner")
    other, _, _ = store.create("other")
    client, secret = store.create_dynamic(
        owner_client_id=owner,
        name="connector",
        registration_source="fixture",
    )
    app = _build_stack(tmp_path, monkeypatch)["app"]
    from beaconmcp import server

    def assign(role):
        monkeypatch.setattr(
            server.config.server, "access", AccessPolicy("observer", {owner: role})
        )

    def restore_owner():
        content = json.loads(registry.read_text())
        connector = next(
            row for row in content["clients"] if row["client_id"] == client
        )
        connector["owner_client_id"] = other
        registry.write_text(json.dumps(content))

    assign("observer")
    verifier = "x" * 43
    return SimpleNamespace(
        app=app,
        owner=owner,
        client=client,
        seed=seed,
        assign=assign,
        restore_owner=restore_owner,
        verifier=verifier,
        path=tmp_path / "tokens.db",
        credentials={"client_id": client, "client_secret": secret},
        params={**_authorize_params(client), "code_challenge": _challenge(verifier)},
    )


async def _permit(browser, delegation):
    from test_consent import FINALIZE, _verify

    ticket = await _verify(browser, delegation.params, delegation.seed)
    response = await browser.post(
        FINALIZE, data={"ticket": ticket, "decision": "allow"}
    )
    assert response.status_code == 302
    from urllib.parse import parse_qs, urlsplit

    return parse_qs(urlsplit(response.headers["location"]).query)["code"][0]


async def _exchange(browser, delegation, code):
    return await browser.post(
        "/oauth/token",
        data={
            **delegation.credentials,
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": delegation.verifier,
            "redirect_uri": delegation.params["redirect_uri"],
        },
    )


@pytest.mark.parametrize("change", ["owner", "role"])
async def test_review_cannot_accept_a_different_owner_or_role(delegation, change):
    from test_consent import FINALIZE, _verify
    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        ticket = await _verify(browser, delegation.params, delegation.seed)
        if change == "owner":
            delegation.restore_owner()
        else:
            delegation.assign("admin")
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": "allow"}
        )
        assert result.status_code == 403
        assert "location" not in result.headers
        assert result.headers["cache-control"] == "no-store"
        assert (
            await browser.post(FINALIZE, data={"ticket": ticket})
        ).status_code == 400


@pytest.mark.parametrize("change", ["owner", "role"])
async def test_exchange_cannot_inherit_a_different_owner_or_role(delegation, change):
    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        code = await _permit(browser, delegation)
        if change == "owner":
            delegation.restore_owner()
        else:
            delegation.assign("admin")
        refused = await _exchange(browser, delegation, code)
        assert refused.status_code == 400
        assert refused.json() == {"error": "invalid_grant"}
        delegation.assign("observer")
        assert (await _exchange(browser, delegation, code)).status_code == 400


async def test_enrollment_cannot_follow_a_reassigned_connector(delegation):
    from test_consent import _verify
    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        browser.headers["X-Forwarded-Proto"] = "https"
        ticket = await _verify(browser, delegation.params, delegation.seed)
        delegation.restore_owner()
        refused = await browser.post(
            "/oauth/passkey/register/options", json={"ticket": ticket}
        )
        assert refused.status_code == 403
        assert "options" not in refused.json()


async def test_review_expiry_is_rechecked_after_waiting_for_storage(
    delegation, monkeypatch
):
    import time

    from beaconmcp.auth import ClientStore
    from test_consent import FINALIZE, _verify
    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        ticket = await _verify(browser, delegation.params, delegation.seed)
        read = ClientStore.read_current
        later = time.time() + 601

        def delayed(store):
            read(store)
            monkeypatch.setattr(time, "time", lambda: later)

        monkeypatch.setattr(ClientStore, "read_current", delayed)
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": "allow"}
        )
        assert result.status_code == 400
        assert "location" not in result.headers
