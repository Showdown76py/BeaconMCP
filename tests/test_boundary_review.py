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
    other, _, other_seed = store.create("other")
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
        other_seed=other_seed,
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


async def _rotate(browser, credentials, grant):
    return await browser.post(
        "/oauth/token",
        data={
            **credentials,
            "grant_type": "refresh_token",
            "refresh_token": grant["refresh_token"],
        },
    )


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("change", ["owner", "promotion", "same", "demotion"])
async def test_rotation_and_access_retain_the_approved_owner_and_role(
    delegation,
    tmp_path,
    monkeypatch,
    restart,
    change,
):
    from test_mcp_http_stack import _INIT, _body, _handshake, _headers, _rpc
    from test_oidc import _browser

    if change == "demotion":
        delegation.assign("admin")
    async with _browser(delegation.app) as browser:
        original = (
            await _exchange(browser, delegation, await _permit(browser, delegation))
        ).json()
        rotated = (await _rotate(browser, delegation.credentials, original)).json()
        assert rotated["refresh_token"] != original["refresh_token"]

    if change == "owner":
        delegation.restore_owner()
    elif change == "promotion":
        delegation.assign("admin")
    elif change == "demotion":
        delegation.assign("observer")
    app = _build_stack(tmp_path, monkeypatch)["app"] if restart else delegation.app
    async with app.router.lifespan_context(app), _browser(app) as browser:
        if change in {"owner", "promotion"}:
            responses = []
            for grant in (original, rotated):
                response = await browser.post(
                    "/mcp",
                    headers=_headers(grant["access_token"]),
                    json=_INIT,
                )
                responses.append(response.status_code)
            refreshed = await _rotate(browser, delegation.credentials, rotated)
            assert (*responses, refreshed.status_code) == (401, 401, 400)
            assert refreshed.json() == {"error": "invalid_grant"}
            assert (
                await _rotate(browser, delegation.credentials, original)
            ).status_code == 400
        else:
            headers = await _handshake(browser, rotated["access_token"])
            response = await browser.post(
                "/mcp", headers=headers, json=_rpc("tools/list", 2)
            )
            names = {tool["name"] for tool in _body(response)["result"]["tools"]}
            assert "cluster_overview" in names
            assert not {"ssh_run", "proxmox_vm_stop"} & names
            assert (
                await _rotate(browser, delegation.credentials, rotated)
            ).status_code == 200


def _legacy_grants(path, *clients):
    import secrets
    import sqlite3
    import time

    from beaconmcp.auth import _hash_secret

    now = time.time()
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE oauth_tokens (token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
            " family_id TEXT, expires_at REAL NOT NULL, created_at REAL NOT NULL)"
        )
        db.execute(
            "CREATE TABLE refresh_tokens (token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
            " family_id TEXT NOT NULL, expires_at REAL NOT NULL, created_at REAL NOT NULL,"
            " used INTEGER NOT NULL DEFAULT 0, family_expires_at REAL)"
        )
        grants = []
        for client in clients:
            access, refresh, family = (secrets.token_hex(32) for _ in range(3))
            db.execute(
                "INSERT INTO oauth_tokens VALUES (?, ?, ?, ?, ?)",
                (_hash_secret(access), client, family, now + 600, now),
            )
            db.execute(
                "INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, ?, 0, ?)",
                (_hash_secret(refresh), client, family, now + 600, now, now + 600),
            )
            grants.append({"access_token": access, "refresh_token": refresh})
        return grants


async def test_legacy_direct_grants_survive_but_connectors_need_new_consent(
    tmp_path, monkeypatch
):
    from beaconmcp.auth import ClientStore
    from test_mcp_http_stack import _INIT, _headers
    from test_oidc import _browser

    clients = ClientStore(tmp_path / "clients.json")
    owner, secret, _ = clients.create("owner")
    child, child_secret = clients.create_dynamic(
        owner_client_id=owner,
        name="connector",
        registration_source="fixture",
    )
    direct, delegated = _legacy_grants(tmp_path / "tokens.db", owner, child)
    app = _build_stack(tmp_path, monkeypatch)["app"]
    async with app.router.lifespan_context(app), _browser(app) as browser:
        for grant, client, key, statuses in (
            (direct, owner, secret, (200, 200)),
            (delegated, child, child_secret, (401, 400)),
        ):
            accepted = await browser.post(
                "/mcp", headers=_headers(grant["access_token"]), json=_INIT
            )
            refreshed = await _rotate(
                browser, {"client_id": client, "client_secret": key}, grant
            )
            assert (accepted.status_code, refreshed.status_code) == statuses


def test_partial_consent_schema_does_not_commit_an_unusable_migration(tmp_path):
    import sqlite3

    from beaconmcp.auth import TokenStore, TokenStoreUnavailable

    path = tmp_path / "tokens.db"
    _legacy_grants(path, "fixture")
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE refresh_tokens ADD COLUMN owner_id TEXT")
    with pytest.raises(TokenStoreUnavailable):
        TokenStore(path, require_persistence=True)
    with sqlite3.connect(path) as db:
        assert len(db.execute("PRAGMA table_info(oauth_tokens)").fetchall()) == 5
        assert len(db.execute("PRAGMA table_info(refresh_tokens)").fetchall()) == 8
        for table in ("oauth_tokens", "refresh_tokens"):
            assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (1,)


@pytest.mark.parametrize("table", ["oauth_tokens", "refresh_tokens"])
async def test_invalid_persisted_consent_cannot_be_read_as_a_direct_grant(
    delegation, table
):
    import sqlite3

    from beaconmcp.auth import TokenStore, TokenStoreUnavailable
    from test_mcp_http_stack import _INIT, _headers
    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        grant = (
            await _exchange(browser, delegation, await _permit(browser, delegation))
        ).json()
        with sqlite3.connect(delegation.path) as db:
            db.execute(f"UPDATE {table} SET consent_role = 'unknown'")
        response = await browser.post(
            "/mcp", headers=_headers(grant["access_token"]), json=_INIT
        )
        assert response.status_code == 503
        assert response.json() == {"error": "temporarily_unavailable"}
        assert response.headers["cache-control"] == "no-store"
    with pytest.raises(TokenStoreUnavailable):
        TokenStore(delegation.path, require_persistence=True)


async def test_transport_session_cannot_follow_a_connector_to_the_next_account(
    delegation,
):
    from test_mcp_http_stack import _handshake, _rpc
    from test_oidc import _browser

    app = delegation.app
    async with app.router.lifespan_context(app), _browser(app) as browser:
        original = (
            await _exchange(browser, delegation, await _permit(browser, delegation))
        ).json()
        headers = await _handshake(browser, original["access_token"])
        rotated = (await _rotate(browser, delegation.credentials, original)).json()
        headers["Authorization"] = f"Bearer {rotated['access_token']}"
        assert (
            await browser.post("/mcp", headers=headers, json=_rpc("tools/list", 2))
        ).status_code == 200
        delegation.restore_owner()
        delegation.seed = delegation.other_seed
        new = (
            await _exchange(browser, delegation, await _permit(browser, delegation))
        ).json()
        headers["Authorization"] = f"Bearer {new['access_token']}"
        assert (
            await browser.post("/mcp", headers=headers, json=_rpc("tools/list", 3))
        ).status_code == 404
        fresh = await _handshake(browser, new["access_token"])
        assert fresh["Mcp-Session-Id"] != headers["Mcp-Session-Id"]


def test_audit_grace_does_not_keep_session_access_alive(monkeypatch):
    from beaconmcp import access, auth
    from beaconmcp.utils import session_owner

    store = auth.TokenStore()
    monkeypatch.setattr(auth, "_active_token_store", store)
    issued, _ = store.issue("operator")
    token = auth.current_bearer_token.set(issued)
    grant = access.current_grant.set(
        access.Grant(
            "operator",
            "operator",
            lambda: store.validate_for_request(issued) == "operator",
        )
    )
    try:
        assert session_owner() == "operator"
        assert store.revoke(issued)
        assert auth.current_client_id() == "operator"
        with pytest.raises(PermissionError):
            session_owner()
    finally:
        access.current_grant.reset(grant)
        auth.current_bearer_token.reset(token)


def test_internal_ownership_keys_are_stable_bounded_and_distinct(monkeypatch):
    from beaconmcp import access, auth
    from beaconmcp.utils import session_owner

    def key(client, owner):
        monkeypatch.setattr(auth, "current_client_id", lambda: client)
        token = access.current_grant.set(access.Grant(client, owner, lambda: True))
        try:
            return session_owner()
        finally:
            access.current_grant.reset(token)

    assert key("account", "account") == "account"
    cases = [("a:b", "c"), ("a", "b:c"), ("a", "b"), ("a", "c"), ("x" * 256, "é")]
    keys = [key(*pair) for pair in cases]
    assert keys == [key(*pair) for pair in cases]
    assert len(set(keys)) == len(cases)
    assert all(value.isascii() and len(value) <= 64 for value in keys)
    for value in keys:
        assert key(value, value) != value


def test_reassigned_connector_cannot_poll_existing_jobs_and_links(
    tmp_path, monkeypatch
):
    from beaconmcp import access, auth, transfers
    from beaconmcp.proxmox.system import _staging_dir
    from beaconmcp.ssh import client as ssh
    from beaconmcp.utils import session_owner

    now = [1000.0]
    monkeypatch.setattr(auth, "current_client_id", lambda: "connector")
    monkeypatch.setattr(transfers, "time", SimpleNamespace(time=lambda: now[0]))
    client = SimpleNamespace(
        _config=SimpleNamespace(server=SimpleNamespace(transfers_dir=tmp_path))
    )
    uploads = transfers.UploadLinkStore()
    downloads = transfers.DownloadLinkStore(clock=lambda: now[0])
    token = access.current_grant.set(access.Grant("connector", "first", lambda: True))
    try:
        folder = _staging_dir(client)
        staged = folder / "download"
        staged.write_bytes(b"fixture")
        job = ssh.SSHExecSession("job", "host", "command", owner=session_owner())
        monkeypatch.setattr(ssh, "_ssh_sessions", {"job": job})
        sent = uploads.issue(
            node="lab", vmid=100, dest="/fixture", max_bytes=1024, staging_dir=folder
        )
        saved = downloads.issue(
            node="lab",
            vmid=100,
            source="/fixture",
            filename="download",
            staged_path=staged,
            size=7,
            sha256=None,
            max_total_bytes=1024,
        )
        assert ssh.SSHClient.get_session("job") is job
        assert uploads.get(sent.link_id) is sent
        assert downloads.get(saved.link_id) is saved
    finally:
        access.current_grant.reset(token)
    token = access.current_grant.set(access.Grant("connector", "second", lambda: True))
    try:
        assert _staging_dir(client) != folder
        assert ssh.SSHClient.get_session("job") is None
        assert uploads.get(sent.link_id) is None
        assert downloads.get(saved.link_id) is None
        assert downloads.peek(saved.token) is saved
    finally:
        now[0] = max(sent.expires_at, saved.expires_at)
        downloads.sweep()
        access.current_grant.reset(token)
    assert uploads.claim(sent.token) is None
    assert downloads.claim(saved.token) is None
    assert saved.status == sent.status == "expired"
    assert not staged.exists()


@pytest.fixture
def local_provider(monkeypatch):
    import httpx

    from beaconmcp import oidc
    from test_oidc import FakeIdP

    provider = FakeIdP()
    monkeypatch.setattr(
        oidc.OidcProvider, "transport", httpx.MockTransport(provider.handler)
    )
    return provider


async def test_oidc_requires_the_exact_configured_issuer(local_provider):
    from beaconmcp import oidc
    from test_oidc import _cfg

    local_provider.discovery_issuer = _cfg().issuer.rstrip("/")
    with pytest.raises(oidc.OidcError, match="issuer"):
        await oidc.OidcProvider(_cfg()).metadata()
    exact = _cfg(issuer=local_provider.discovery_issuer)
    assert (await oidc.OidcProvider(exact).metadata())["issuer"] == exact.issuer


@pytest.mark.parametrize("subject", ["é", "x" * 256])
async def test_oidc_subject_has_the_protocols_size_and_charset(local_provider, subject):
    from beaconmcp import oidc
    from test_oidc import _cfg

    provider = oidc.OidcProvider(_cfg())
    claims = await provider.validate_id_token(
        local_provider.id_token("n", sub="x" * 255), nonce="n"
    )
    assert len(claims["sub"]) == 255
    with pytest.raises(oidc.OidcError, match="sub"):
        await provider.validate_id_token(
            local_provider.id_token("n", sub=subject), nonce="n"
        )


@pytest.mark.parametrize("issue", ["expired", "delayed", "ambiguous"])
async def test_oidc_incomplete_or_expired_exchange_never_confirms(
    local_provider, issue
):
    import time
    from urllib.parse import parse_qs, urlsplit

    import httpx

    from beaconmcp import oidc
    from test_oidc import _cfg

    now = [time.time()]
    provider = oidc.OidcProvider(_cfg(), clock=lambda: now[0])

    def handler(request):
        result = local_provider.handler(request)
        if request.url.path == "/oauth2/token":
            if issue == "delayed":
                now[0] += oidc.PENDING_TTL
            if issue == "ambiguous":
                return httpx.Response(
                    200, json={**result.json(), "error": "private-fixture"}
                )
        return result

    provider.transport = httpx.MockTransport(handler)
    url, binding = await provider.start(
        redirect_uri="https://rp.invalid/callback", payload={}
    )
    state = parse_qs(urlsplit(url).query)["state"][0]
    pending = provider.take(state, binding)
    if issue == "expired":
        now[0] += oidc.PENDING_TTL
    with pytest.raises(oidc.OidcError) as failure:
        await provider.finish(pending, local_provider.authorize(url))
    assert "private-fixture" not in str(failure.value)
    if issue == "expired":
        assert not local_provider.token_requests


@pytest.mark.parametrize(
    "case",
    ["missing", "different", "duplicate_state", "duplicate_code", "mixed", "exact"],
)
async def test_oidc_callback_requires_one_decision_and_the_advertised_issuer(
    tmp_path,
    monkeypatch,
    local_provider,
    case,
):
    from urllib.parse import parse_qs, urlsplit

    import httpx

    from beaconmcp import oidc
    from test_oidc import ISSUER, _authorize_params, _browser, _build

    def handler(request):
        response = local_provider.handler(request)
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    **response.json(),
                    "authorization_response_iss_parameter_supported": True,
                },
            )
        return response

    monkeypatch.setattr(oidc.OidcProvider, "transport", httpx.MockTransport(handler))
    app, owner = _build(tmp_path, monkeypatch)
    async with _browser(app) as browser:
        start = await browser.post("/oauth/oidc/start", data=_authorize_params(owner))
        url = start.headers["location"]
        state = parse_qs(urlsplit(url).query)["state"][0]
        code = local_provider.authorize(url)
        params = {"state": state, "code": code, "iss": ISSUER}
        if case == "missing":
            del params["iss"]
        elif case == "different":
            params["iss"] = "https://other.invalid/"
        elif case == "duplicate_state":
            params["state"] = [state, state]
        elif case == "duplicate_code":
            params["code"] = [code, code]
        elif case == "mixed":
            params["error"] = "access_denied"
        result = await browser.get("/oauth/oidc/callback", params=params)
        if case == "exact":
            assert result.status_code == 200 and 'id="ticket"' in result.text
        else:
            assert result.status_code == 400
            assert not local_provider.token_requests
            assert result.headers["cache-control"] == "no-store"
            assert "location" not in result.headers


def test_forwarded_fields_preserve_proxy_order_across_header_lines():
    from starlette.requests import Request

    from beaconmcp.ratelimit import client_ip, forwarded_host

    trusted = ("10.0.0.1",)
    request = Request(
        {
            "type": "http",
            "client": ("10.0.0.1", 443),
            "headers": [
                (b"host", b"internal.example"),
                (b"x-forwarded-host", b"first.example"),
                (b"x-forwarded-host", b"public.example"),
                (b"x-forwarded-for", b"192.0.2.1"),
                (b"x-forwarded-for", b"198.51.100.1, 10.0.0.1"),
            ],
        }
    )
    assert (client_ip(request, trusted), forwarded_host(request, trusted)) == (
        "198.51.100.1",
        "public.example",
    )
    assert (client_ip(request), forwarded_host(request)) == (
        "10.0.0.1",
        "internal.example",
    )


@pytest.mark.parametrize(
    "unknown", ["unknown", "[2001:db8::1]extra", "192.0.2.20:99999"]
)
def test_forwarding_stops_at_an_unusable_hop(unknown):
    from starlette.requests import Request

    from beaconmcp.ratelimit import client_ip

    request = Request(
        {
            "type": "http",
            "client": ("10.0.0.1", 443),
            "headers": [(b"x-forwarded-for", f"192.0.2.1, {unknown}".encode())],
        }
    )
    assert client_ip(request, ("10.0.0.1",)) == "10.0.0.1"


@pytest.mark.parametrize("first", ["", "beacon.example"])
async def test_guard_checks_the_last_forwarded_host_across_fields(first):
    from test_hostguard import _app, _client

    async with _client(_app(trusted_proxies=("10.0.0.1",)), peer="10.0.0.1") as browser:
        result = await browser.get(
            "/",
            headers=[
                ("X-Forwarded-Host", first),
                ("X-Forwarded-Host", "other.invalid"),
            ],
        )
    assert result.status_code == 421


async def test_repeated_credentials_do_not_choose_a_bearer(tmp_path, monkeypatch):
    from test_mcp_http_stack import _INIT, _client, _headers

    stack = _build_stack(tmp_path, monkeypatch)
    headers = list(_headers(stack["token"]).items())
    headers.append(("Authorization", f"Bearer {stack['token']}"))
    app = stack["app"]
    async with app.router.lifespan_context(app), _client(app) as browser:
        result = await browser.post("/mcp", headers=headers, json=_INIT)
    assert result.status_code == 401
    assert "mcp-session-id" not in result.headers
    assert stack["token"] not in result.text


async def test_duplicate_json_resource_never_spends_an_authorization_code(delegation):
    import json

    from test_oidc import _browser

    async with _browser(delegation.app) as browser:
        code = await _permit(browser, delegation)
        data = {
            **delegation.credentials,
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": delegation.verifier,
            "redirect_uri": delegation.params["redirect_uri"],
            "resource": "http://mcp.example.com/mcp",
        }
        raw = '{"resource":"https://other.invalid/mcp",' + json.dumps(data)[1:]
        rejected = await browser.post(
            "/oauth/token", content=raw, headers={"content-type": "application/json"}
        )
        assert rejected.status_code == 400
        assert rejected.json() == {"error": "invalid_request"}
        assert (await _exchange(browser, delegation, code)).status_code == 200


def test_duplicate_registry_fields_never_replace_a_valid_client(tmp_path):
    from beaconmcp.auth import ClientRegistryUnavailable, ClientStore

    path = tmp_path / "clients.json"
    store = ClientStore(path)
    client, _, _ = store.create("owner")
    path.write_text('{"clients": [],' + path.read_text()[1:])
    with pytest.raises(ClientRegistryUnavailable):
        store.read_current()
    assert store.exists(client)


async def test_repeated_dcr_redirect_fields_do_not_register_a_client(
    tmp_path, monkeypatch
):
    import json

    from beaconmcp.auth import ClientStore
    from test_oidc import REDIRECT, _browser
    from test_sso_identity import _build

    app, _ = _build(tmp_path, monkeypatch)
    clients = ClientStore(tmp_path / "clients.json")
    before = clients.known_client_ids()
    raw = '{"redirect_uris": [],' + json.dumps({"redirect_uris": [REDIRECT]})[1:]
    async with _browser(app) as browser:
        result = await browser.post(
            "/oauth/register", content=raw, headers={"content-type": "application/json"}
        )
        assert result.status_code == 400
        assert clients.known_client_ids() == before


async def test_ambiguous_provider_metadata_is_invalid(monkeypatch, local_provider):
    import httpx

    from beaconmcp import oidc
    from test_oidc import _cfg

    def discovery(request):
        result = local_provider.handler(request)
        return httpx.Response(
            200, content=b'{"issuer":"https://other.invalid/",' + result.content[1:]
        )

    provider = oidc.OidcProvider(_cfg())
    monkeypatch.setattr(provider, "transport", httpx.MockTransport(discovery))
    with pytest.raises(oidc.OidcError):
        await provider.metadata()


@pytest.mark.parametrize(
    "tail", ["é", "fixture/sub", "fixture space", "fixture%3Fextra", "fixture%23extra"]
)
async def test_malformed_bootstrap_aliases_do_not_generate_a_challenge(
    tmp_path, monkeypatch, tail
):
    import httpx

    from test_oidc import HOST
    from test_sso_identity import _build

    app, _ = _build(tmp_path, monkeypatch)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(
        transport=transport, base_url=f"http://{HOST}"
    ) as browser:
        result = await browser.post("/mcp/c/" + tail)
    assert result.status_code == 404
    assert "www-authenticate" not in result.headers


async def test_bootstrap_discovery_does_not_cache_the_registration_capability(
    tmp_path, monkeypatch
):
    from test_oidc import _browser
    from test_sso_identity import _build

    app, _ = _build(tmp_path, monkeypatch)
    async with _browser(app) as browser:
        for path, expected in (
            ("/mcp/c/fixture-alias", 401),
            ("/.well-known/oauth-authorization-server/as/fixture-alias", 200),
            ("/.well-known/oauth-protected-resource/mcp/c/fixture-alias", 200),
        ):
            response = await browser.get(path)
            assert response.status_code == expected
            assert response.headers["cache-control"] == "no-store"


def test_pruning_observes_tokens_created_by_a_peer(tmp_path):
    from beaconmcp.auth import TokenStore

    path = tmp_path / "tokens.db"
    watching = TokenStore(path, require_persistence=True)
    peer = TokenStore(path, require_persistence=True)
    grant = peer.issue_oauth("gone", refresh=True)
    named, _ = peer.issue("gone", name="workstation")
    retained, _ = peer.issue("current", name="workstation")
    assert watching.prune_unknown_clients({"current"}) == 1
    assert peer.validate_for_request(grant.access_token) is None
    assert peer.family_of(grant.refresh_token) is None
    assert peer.validate_for_request(named) is None
    assert peer.validate_for_request(retained) == "current"


def test_repeated_pruning_retries_a_transient_storage_failure(tmp_path):
    import sqlite3

    from beaconmcp.auth import TokenStore

    path = tmp_path / "tokens.db"
    watching = TokenStore(path, require_persistence=True)
    named, _ = watching.issue("gone", name="external")
    watching._db.execute("PRAGMA busy_timeout=0")
    with sqlite3.connect(path) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        assert watching.prune_unknown_clients(set()) == 1
        assert watching.validate_for_request(named) is None
    assert watching.prune_unknown_clients(set()) == 1
    assert (
        TokenStore(path, require_persistence=True).validate_for_request(named) is None
    )
    assert watching.prune_unknown_clients(set()) == 0


@pytest.mark.parametrize(
    "table, field, invalid",
    [
        ("named_tokens", "expires_at", "unknown"),
        ("named_tokens", "created_at", "unknown"),
        ("oauth_tokens", "expires_at", "unknown"),
        ("oauth_tokens", "expires_at", float("inf")),
        ("refresh_tokens", "family_expires_at", "unknown"),
        ("refresh_tokens", "used", 2),
    ],
)
def test_bad_token_records_cannot_activate_a_cached_session(
    tmp_path, table, field, invalid
):
    import sqlite3

    from beaconmcp.auth import TokenStore, TokenStoreUnavailable

    path = tmp_path / "tokens.db"
    store = TokenStore(path, require_persistence=True)
    named, _ = store.issue("operator", name="named")
    store.issue_oauth("operator", refresh=table == "refresh_tokens")
    with sqlite3.connect(path) as db:
        db.execute(f"UPDATE {table} SET {field} = ?", (invalid,))
    with pytest.raises(TokenStoreUnavailable):
        store.validate_for_request(named)
    with pytest.raises(TokenStoreUnavailable):
        TokenStore(path, require_persistence=True)


@pytest.mark.parametrize(
    "field,invalid",
    [
        ("expires_at", "unknown"),
        ("expires_at", float("inf")),
        ("last_seen_at", "unknown"),
        ("mcp_bearer_expires_at", "unknown"),
        ("auth_time", "unknown"),
    ],
)
def test_unreadable_session_clocks_cannot_authenticate_or_renew(
    tmp_path, field, invalid
):
    from beaconmcp.dashboard.db import Database
    from beaconmcp.dashboard.session import SessionStore

    db = Database(tmp_path / "dashboard.db")
    store = SessionStore(db, key=b"x" * 32)
    session = store.create(
        client_id="operator",
        client_secret="fixture",
        mcp_bearer="sample",
        bearer_ttl_seconds=60,
        user_agent="fixture",
    )
    db.conn().execute(f"UPDATE sessions SET {field} = ?", (invalid,))
    assert store.load(session.session_id, include_expired=True) is None
    assert store.load(session.session_id) is None
    assert store.list_for_client("operator") == []
    if field == "expires_at":
        assert store.get_client_secret(session.session_id) is None
        assert not store.update_bearer(
            session.session_id,
            mcp_bearer="replacement",
            bearer_ttl_seconds=60,
        )
    assert store.retire(session.session_id) == ("operator", "sample")
