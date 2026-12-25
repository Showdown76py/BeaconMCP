"""Registry and grant boundaries, using temporary stores and the local ASGI stack."""
from __future__ import annotations

import json
from pathlib import Path

import pyotp
import pytest

from beaconmcp.auth import ClientRegistryUnavailable, ClientStore, TokenStore
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.session import SessionStore
from test_oidc import _authorize_params, _browser
from test_sso_identity import _build


def _connector(store: ClientStore, owner: str) -> tuple[str, str]:
    return store.create_dynamic(
        owner_client_id=owner, name="connector", registration_source="chatgpt:fixture",
    )


def test_identity_resolution_is_one_hop_and_survives_reload(tmp_path):
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    owner, _, _ = store.create("owner")
    child, _ = _connector(store, owner)
    user = store.ensure_sso_user("https://idp#user", "user")
    dcr, _ = store.create_open_dcr(name="open")
    assert store.identity_for("missing") is None
    assert store.identity_for(dcr) is None
    assert store.identity_for(owner) == store.identity_for(child) == owner
    assert store.bind_owner(dcr, user)
    assert ClientStore(path).identity_for(dcr) == store.identity_for(user) == user
    rows = json.loads(path.read_text())["clients"]
    path.write_text(json.dumps({"clients": [r for r in rows if r["client_id"] != owner]}))
    assert store.identity_for(child) is None


def test_only_humans_can_own_connectors(tmp_path):
    store = ClientStore(tmp_path / "clients.json")
    owner, _, _ = store.create("owner")
    child, _ = _connector(store, owner)
    dcr, _ = store.create_open_dcr(name="open")
    assert not store.bind_owner(dcr, owner)
    assert not store.bind_owner(dcr, child)
    assert not store.bind_owner(dcr, dcr)
    with pytest.raises(ValueError):
        _connector(store, child)
    with pytest.raises(ValueError):
        _connector(store, dcr)


@pytest.mark.parametrize("damage", [
    "missing-key", "bad-row", "duplicate", "bad-type", "broken", "bad-seed",
])
def test_corrupt_registry_cannot_overwrite_the_last_snapshot(tmp_path, damage):
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    owner, _, _ = store.create("owner")
    good = path.read_bytes()
    row = json.loads(good)["clients"][0]
    bad = {
        "missing-key": "{}",
        "bad-row": '{"clients":[null]}',
        "duplicate": json.dumps({"clients": [row, row]}),
        "bad-type": json.dumps({"clients": [{**row, "redirect_uris": "invalid"}]}),
        "bad-seed": json.dumps({"clients": [{**row, "totp_secret": "invalid!"}]}),
        "broken": "{",
    }[damage]
    path.write_text(bad)
    assert store.exists(owner)
    with pytest.raises(ClientRegistryUnavailable):
        store.create("another")
    assert path.read_text() == bad
    with pytest.raises(ClientRegistryUnavailable):
        store.read_current()
    path.write_bytes(good)
    store.read_current()
    assert store.exists(owner)


def test_transient_read_failure_does_not_hide_cli_revocation(tmp_path, monkeypatch):
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    owner, _, _ = server.create("owner")
    ClientStore(path).revoke(owner)
    original = Path.read_text

    def denied(self, *args, **kwargs):
        if self == path:
            raise PermissionError("fixture")
        return original(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_text", denied)
        assert server.exists(owner)
        with pytest.raises(ClientRegistryUnavailable):
            server.read_current()
    assert not server.exists(owner)


@pytest.mark.parametrize("endpoint", ["/app/login", "/oauth/token"])
async def test_connector_is_for_interactive_consent_only(tmp_path, monkeypatch, endpoint):
    store = ClientStore(tmp_path / "clients.json")
    owner, _, seed = store.create("owner")
    child, secret = _connector(store, owner)
    app, _ = _build(tmp_path, monkeypatch)
    code = pyotp.TOTP(seed).now()
    async with _browser(app) as browser:
        await browser.get("/app/login")
        response = await browser.post(endpoint, data={
            "client_id": child, "client_secret": secret,
            "grant_type": "client_credentials", "totp": code,
            "csrf_token": browser.cookies["beaconmcp_csrf_token"],
        })
        assert response.status_code in (400, 401)
        assert not browser.cookies.get("beaconmcp_session")
        consent = await browser.post("/oauth/authorize", data={
            **_authorize_params(child), "totp": code,
        })
        assert consent.status_code == 200 and 'id="ticket"' in consent.text


async def test_preexisting_connector_dashboard_session_is_dropped(tmp_path, monkeypatch):
    store = ClientStore(tmp_path / "clients.json")
    owner, _, _ = store.create("owner")
    child, secret = _connector(store, owner)
    app, _ = _build(tmp_path, monkeypatch)
    sessions = SessionStore(Database(tmp_path / "dashboard.db"))
    bearer, ttl = TokenStore(tmp_path / "tokens.db").issue(child)
    old = sessions.create(
        client_id=child, client_secret=secret, mcp_bearer=bearer,
        bearer_ttl_seconds=ttl, user_agent="fixture",
    )
    async with _browser(app) as browser:
        browser.cookies.set("beaconmcp_session", old.session_id)
        response = await browser.get("/app/tokens")
        assert response.status_code == 302 and response.headers["location"].startswith("/app/login")
    assert sessions.load(old.session_id) is None


async def test_registry_outage_refuses_refresh_without_spending_it(tmp_path, monkeypatch):
    path = tmp_path / "clients.json"
    owner, secret, _ = ClientStore(path).create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    grant = TokenStore(tmp_path / "tokens.db").issue_oauth(owner, refresh=True)
    data = {
        "client_id": owner, "client_secret": secret,
        "grant_type": "refresh_token", "refresh_token": grant.refresh_token,
    }
    snapshot = path.read_bytes()
    path.unlink()
    async with _browser(app) as browser:
        refused = await browser.post("/oauth/token", data=data)
        assert refused.status_code == 503
        assert refused.headers["cache-control"] == "no-store"
        path.write_bytes(snapshot)
        assert (await browser.post("/oauth/token", data=data)).status_code == 200


def test_missing_and_authoritative_empty_registry_have_distinct_startup_meanings(tmp_path):
    path = tmp_path / "clients.json"
    assert ClientStore(path).known_client_ids() is None
    path.write_text('{"clients":[]}')
    assert ClientStore(path).known_client_ids() == set()


def test_legacy_seedless_clients_remain_revoked(tmp_path):
    path = tmp_path / "clients.json"
    owner, _, _ = ClientStore(path).create("old")
    data = json.loads(path.read_text())
    del data["clients"][0]["totp_secret"]
    path.write_text(json.dumps(data))
    store = ClientStore(path)
    assert not store.exists(owner)
    assert store.known_client_ids() == set()


async def test_script_credentials_remain_available_in_sso_only_mode(tmp_path, monkeypatch):
    owner, secret, seed = ClientStore(tmp_path / "clients.json").create("script")
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    async with _browser(app) as browser:
        grant = await browser.post("/oauth/token", data={
            "grant_type": "client_credentials", "client_id": owner,
            "client_secret": secret, "totp": pyotp.TOTP(seed).now(),
        })
        assert grant.status_code == 200 and "refresh_token" not in grant.json()
