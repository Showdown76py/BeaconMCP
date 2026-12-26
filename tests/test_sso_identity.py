"""sso as an identity: server.auth_mode, hidden per-user clients, open DCR, dashboard sign-in."""

from __future__ import annotations

import json
import sys
import time
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent))

from test_oidc import (  # noqa: E402
    CLIENT_ID,
    ISSUER,
    REDIRECT,
    SECRET,
    FakeIdP,
    _assert_sso_review,
    _authorize_params,
    _browser,
    _cfg,
)

from beaconmcp import auth, oidc  # noqa: E402
from beaconmcp.auth import ClientStore, TotpResult  # noqa: E402
from beaconmcp.config import (  # noqa: E402
    ConfigError,
    OidcRule,
    _parse_auth_mode,
    _parse_oidc,
)

IDENTITY = [OidcRule(client=None, groups=["tsa-beaconmcp"])]


@pytest.fixture
def idp(monkeypatch: pytest.MonkeyPatch) -> FakeIdP:
    fake = FakeIdP()
    monkeypatch.setattr(oidc.OidcProvider, "transport", httpx.MockTransport(fake.handler))
    return fake


# --- config -----------------------------------------------------------------


def _oidc(allow: list[dict[str, Any]]):
    return _parse_oidc({
        "enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID,
        "client_secret": SECRET, "allow": allow,
    })


def test_identity_rule_has_no_client() -> None:
    cfg = _oidc([{"groups": ["tsa-beaconmcp"]}, {"client": "c1", "subjects": ["x"]}])
    assert [r.client for r in cfg.allow] == [None, "c1"]
    assert len(cfg.identity_rules) == 1


def test_auth_mode_defaults() -> None:
    assert _parse_auth_mode(None, _parse_oidc(None)) == "builtin"
    assert _parse_auth_mode(None, _oidc([{"groups": ["g"]}])) == "both"
    assert _parse_auth_mode("SSO", _oidc([{"groups": ["g"]}])) == "sso"


@pytest.mark.parametrize(("mode", "allow", "msg"), [
    ("builtin", [{"groups": ["g"]}], "ambiguous"),
    ("sso", [{"client": "c1", "groups": ["g"]}], "without `client`"),
    ("nope", [{"groups": ["g"]}], "expected one of"),
])
def test_auth_mode_refused(mode: str, allow: list[dict[str, Any]], msg: str) -> None:
    with pytest.raises(ConfigError, match=msg):
        _parse_auth_mode(mode, _oidc(allow))


def test_sso_mode_needs_oidc() -> None:
    with pytest.raises(ConfigError, match="needs server.oidc"):
        _parse_auth_mode("sso", _parse_oidc(None))


# --- client store -----------------------------------------------------------


def test_sso_user_is_stable_and_survives_reload(tmp_path: Path) -> None:
    store = ClientStore(tmp_path / "clients.json")
    a = store.ensure_sso_user("https://idp#u1", "alice@example.com")
    assert store.ensure_sso_user("https://idp#u1", "alice@example.com") == a
    assert store.ensure_sso_user("https://idp#u2", "bob") != a
    # no seed by design: not dropped as a pre-2FA client, and no TOTP way in
    reloaded = ClientStore(tmp_path / "clients.json")
    client = reloaded.get(a)
    assert client is not None and client.is_sso_user
    assert reloaded.check_totp(a, "123456") is TotpResult.INVALID


def test_open_dcr_bind_first_wins_and_prune(tmp_path: Path, monkeypatch) -> None:
    store = ClientStore(tmp_path / "clients.json")
    alice = store.ensure_sso_user("https://idp#u1", "alice")
    bob = store.ensure_sso_user("https://idp#u2", "bob")
    cid, _ = store.create_open_dcr(name="Claude")
    assert ClientStore(tmp_path / "clients.json").get(cid) is not None
    assert store.bind_owner(cid, alice) and store.bind_owner(cid, alice)
    assert not store.bind_owner(cid, bob)
    # a builtin client can't be grabbed
    builtin, _, _ = store.create("ops")
    assert not store.bind_owner(builtin, alice)

    with monkeypatch.context() as patch:
        old_time = time.time() - auth.OPEN_DCR_UNBOUND_TTL - 1
        patch.setattr(auth.time, "time", lambda: old_time)
        stale, _ = store.create_open_dcr(name="old")
    store.create_open_dcr(name="new")
    assert store.get(stale) is None
    assert store.get(cid) is not None  # bound ones are kept


# --- through the real stack -------------------------------------------------


def _build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, mode: str = "both",
    rules: list[OidcRule] | None = None, dcr: bool = True,
):
    from test_mcp_http_stack import _CI_ENV, ROOT

    for key, value in _CI_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("BEACONMCP_CONFIG", str(ROOT / "beaconmcp.yaml.example"))
    monkeypatch.setenv("BEACONMCP_DASHBOARD_DB", str(tmp_path / "dashboard.db"))
    monkeypatch.setenv("BEACONMCP_TOKENS_DB", str(tmp_path / "tokens.db"))
    monkeypatch.setenv("BEACONMCP_CLIENTS_FILE", str(tmp_path / "clients.json"))

    import uvicorn

    from beaconmcp import __main__ as entry
    from beaconmcp.server import config, mcp

    builtin_id, _secret, _totp = ClientStore(tmp_path / "clients.json").create("ops")
    monkeypatch.setattr(config.server, "oidc", _cfg(allow=IDENTITY if rules is None else rules))
    monkeypatch.setattr(config.server, "auth_mode", mode)
    monkeypatch.setattr(config.server, "allow_dynamic_registration", dcr)
    captured: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(app=app))
    entry._run_http(mcp, "127.0.0.1", 8420)
    return captured["app"], builtin_id


async def _register(b: httpx.AsyncClient) -> httpx.Response:
    return await b.post("/oauth/register", json={
        "client_name": "Claude", "redirect_uris": [REDIRECT],
    })


async def _idp_round_trip(
    b: httpx.AsyncClient, idp: FakeIdP, path: str, data: dict[str, str],
) -> httpx.Response:
    # the authorize page posts a form, the dashboard button is a GET link
    if path == "/app/sso":
        start = await b.get(path, params=data)
    else:
        start = await b.post(path, data=data)
    assert start.status_code == 303, start.text
    location = start.headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    return await b.get(
        "/oauth/oidc/callback", params={"code": idp.authorize(location), "state": state},
    )


def _ticket(page: httpx.Response) -> str:
    return page.text.split('id="ticket" value="', 1)[1].split('"', 1)[0]


def _audit(caplog: pytest.LogCaptureFixture, event: str) -> list[dict[str, Any]]:
    return [
        json.loads(r.getMessage()) for r in caplog.records
        if r.name == "beaconmcp.audit" and f'"{event}"' in r.getMessage()
    ]


async def test_open_dcr_connector_authorized_by_sso_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        meta = (await b.get("/.well-known/oauth-authorization-server")).json()
        assert meta["registration_endpoint"].endswith("/oauth/register")
        reg = await _register(b)
        assert reg.status_code == 201
        client_id = reg.json()["client_id"]
        params = _authorize_params(client_id)

        page = await b.get("/oauth/authorize", params=params)
        assert 'id="oidc-btn"' in page.text
        # no TOTP / passkey path for a client only sso can authorize
        assert 'id="authorize-form" hidden' in page.text
        refused = await b.post("/oauth/authorize", data={**params, "totp": "123456"})
        assert "Sign in with SSO" in refused.text

        with caplog.at_level("INFO", logger="beaconmcp.audit"):
            cb = await _idp_round_trip(b, idp, "/oauth/oidc/start", params)
        _assert_sso_review(cb)
        ticket = cb.text.split('id="ticket" value="', 1)[1].split('"', 1)[0]
        done = await b.post("/oauth/authorize/finalize", data={"ticket": ticket})
        assert done.status_code == 302 and done.headers["location"].startswith(REDIRECT)

    assert [e["rule"] for e in _audit(caplog, "auth.authorize.2fa")] == ["user"]
    store = ClientStore(tmp_path / "clients.json")
    owner = store.get(store.get(client_id).owner_client_id)
    assert owner is not None and owner.sso_subject == f"{ISSUER.rstrip('/')}#user-123"


async def test_open_dcr_connector_refused_for_another_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        client_id = (await _register(b)).json()["client_id"]
        params = _authorize_params(client_id)
        first = await _idp_round_trip(b, idp, "/oauth/oidc/start", params)
        await b.post("/oauth/authorize/finalize", data={"ticket": _ticket(first)})
        idp.claims["sub"] = "someone-else"
        cb = await _idp_round_trip(b, idp, "/oauth/oidc/start", params)
    assert "allowed to authorize this client" in cb.text


async def test_open_dcr_bind_waits_for_the_click(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    # a sign-in started from elsewhere and never finished must not claim the client
    app, _ = _build(tmp_path, monkeypatch)
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        client_id = (await _register(b)).json()["client_id"]
        params = _authorize_params(client_id)
        alice = await _idp_round_trip(b, idp, "/oauth/oidc/start", params)
        _assert_sso_review(alice)
        assert ClientStore(tmp_path / "clients.json").get(client_id).owner_client_id is None

        # bob also gets a ticket, finishes first and owns it
        idp.claims["sub"] = "bob"
        bob = await _idp_round_trip(b, idp, "/oauth/oidc/start", params)
        done = await b.post("/oauth/authorize/finalize", data={"ticket": _ticket(bob)})
        assert done.status_code == 302
        late = await b.post("/oauth/authorize/finalize", data={"ticket": _ticket(alice)})
    assert late.status_code == 403
    store = ClientStore(tmp_path / "clients.json")
    assert store.get(store.get(client_id).owner_client_id).sso_subject.endswith("#bob")


async def test_open_dcr_needs_the_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    idp.claims["groups"] = ["dev"]
    async with _browser(app) as b:
        client_id = (await _register(b)).json()["client_id"]
        cb = await _idp_round_trip(
            b, idp, "/oauth/oidc/start", _authorize_params(client_id),
        )
    assert "allowed to authorize this client" in cb.text


async def test_open_dcr_off_without_identity_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(
        tmp_path, monkeypatch, rules=[OidcRule(client="*", groups=["tsa-beaconmcp"])],
    )
    async with _browser(app) as b:
        meta = (await b.get("/.well-known/oauth-authorization-server")).json()
        reg = await _register(b)
    assert "registration_endpoint" not in meta
    assert reg.status_code == 403


async def test_open_dcr_rejects_foreign_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    async with _browser(app) as b:
        reg = await b.post("/oauth/register", json={
            "client_name": "x", "redirect_uris": ["https://evil.example.net/cb"],
        })
    assert reg.status_code == 400


async def test_sso_mode_refuses_totp_for_builtin_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, builtin_id = _build(
        tmp_path, monkeypatch, mode="sso",
        rules=IDENTITY + [OidcRule(client=None, emails=["x@example.com"])],
    )
    params = _authorize_params(builtin_id)
    async with _browser(app) as b:
        page = await b.get("/oauth/authorize", params=params)
        post = await b.post("/oauth/authorize", data={**params, "totp": "123456"})
        pk = await b.post("/oauth/passkey/options", json={"client_id": builtin_id})
    # no client rule covers it either: nothing to offer
    assert 'id="authorize-form" hidden' in page.text and 'id="oidc-btn"' not in page.text
    assert "Sign in with SSO" in post.text
    assert pk.status_code in (403, 503)


async def test_dashboard_sso_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        login = await b.get("/app/login")
        assert 'id="sso-btn"' in login.text and "Continue with SSO" in login.text
        assert 'id="builtin-login" hidden' in login.text
        assert (await b.post("/app/login", data={})).status_code == 403

        assert 'href="/app/sso"' in login.text
        with caplog.at_level("INFO", logger="beaconmcp.audit"):
            cb = await _idp_round_trip(
                b, idp, "/app/sso", {"next": "/app/tokens"},
            )
        assert cb.status_code == 303 and cb.headers["location"] == "/app/tokens"
        session_cookie = next(
            c for c in cb.headers.get_list("set-cookie")
            if c.startswith("beaconmcp_session=")
        )
        # lax: the cookie has to ride the redirect back from the IdP
        assert "samesite=lax" in session_cookie.lower()

        tokens = await b.get("/app/tokens")
        assert tokens.status_code == 200
        assert "Confirmed by your SSO sign-in" in tokens.text
        assert 'name="totp"' not in tokens.text.split('action="/app/tokens"', 1)[1].split("</form>", 1)[0]

    events = _audit(caplog, "dashboard.login.ok")
    assert len(events) == 1 and events[0]["via"] == "oidc"


async def test_dashboard_sso_not_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["dev"]
    async with _browser(app) as b:
        cb = await _idp_round_trip(b, idp, "/app/sso", {})
        assert cb.headers["location"] == "/app/login?sso_error=not_allowed"
        page = await b.get(cb.headers["location"])
    assert "isn&#39;t allowed to use this server" in page.text or "isn't allowed" in page.text


async def test_dashboard_both_mode_keeps_builtin_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="both")
    async with _browser(app) as b:
        login = await b.get("/app/login")
    assert 'id="sso-btn"' in login.text
    assert 'id="builtin-login">' in login.text


async def test_sso_login_route_404_in_builtin_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_mcp_http_stack import _build_stack

    app = _build_stack(tmp_path, monkeypatch)["app"]
    async with _browser(app) as b:
        r = await b.get("/app/sso")
        login = await b.get("/app/login")
    assert r.status_code == 302 and r.headers["location"] == "/app/login"
    assert 'id="sso-btn"' not in login.text


async def test_sso_mode_drops_builtin_dashboard_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, builtin_id = _build(tmp_path, monkeypatch, mode="sso")
    from beaconmcp.dashboard.db import Database
    from beaconmcp.dashboard.session import SessionStore

    # a session left over from before the switch to sso
    store = SessionStore(Database(tmp_path / "dashboard.db"))
    old = store.create(
        client_id=builtin_id, client_secret="sk_x", mcp_bearer="b",
        bearer_ttl_seconds=3600, user_agent="t",
    )
    async with _browser(app) as b:
        b.cookies.set("beaconmcp_session", old.cookie)
        r = await b.get("/app/tokens")
    assert r.status_code == 302 and r.headers["location"].startswith("/app/login")
    assert store.load(old.session_id) is None


# --- step-up: OIDC max_age / auth_time --------------------------------------


async def test_reauth_sends_max_age_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    async with _browser(app) as b:
        plain = await b.get("/app/sso")
        reauth = await b.get("/app/sso", params={"reauth": "1", "next": "/app/tokens"})
    assert "max_age" not in parse_qs(urlparse(plain.headers["location"]).query)
    assert parse_qs(urlparse(reauth.headers["location"]).query)["max_age"] == ["0"]


async def test_token_step_up_returns_to_the_selected_guide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims.update(groups=["tsa-beaconmcp"], auth_time=int(time.time()) - 3600)
    target = "/app/tokens?client=vscode"
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
        page = await b.get(target)
        link = page.text.split('href="/app/sso?', 1)[1].split('"', 1)[0]
        params = parse_qs(unescape(link))
        assert params == {"reauth": ["1"], "next": [target]}
        idp.claims["auth_time"] = int(time.time())
        callback = await _idp_round_trip(
            b, idp, "/app/sso", {key: value[0] for key, value in params.items()},
        )
        assert callback.headers["location"] == target
        fresh = await b.get(target)
        assert 'value="vscode" selected' in fresh.text
        assert "Sign in again to continue" not in fresh.text


@pytest.mark.parametrize(("auth_time", "ok"), [
    ("fresh", True),
    ("stale", False),
    ("missing", False),
])
async def test_max_age_checks_auth_time(
    idp: FakeIdP, auth_time: str, ok: bool,
) -> None:
    provider = oidc.OidcProvider(_cfg(allow=IDENTITY))
    if auth_time == "fresh":
        idp.claims["auth_time"] = int(time.time())
    elif auth_time == "stale":
        idp.claims["auth_time"] = int(time.time()) - 3600
    url, binding = await provider.start(
        redirect_uri="https://mcp.example.com/cb", payload={}, max_age=0,
    )
    state = parse_qs(urlparse(url).query)["state"][0]
    pending = provider.take(state, binding)
    assert pending is not None
    if ok:
        claims = await provider.finish(pending, idp.authorize(url))
        assert claims["sub"] == "user-123"
    else:
        with pytest.raises(oidc.OidcError, match="auth_time"):
            await provider.finish(pending, idp.authorize(url))


async def _create_token(b: httpx.AsyncClient) -> httpx.Response:
    page = await b.get("/app/tokens")
    csrf_token = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    return await b.post("/app/tokens", data={"csrf_token": csrf_token, "name": "ci"})


async def test_step_up_follows_idp_auth_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    # the IdP signed this account in silently from an hour-old authentication
    idp.claims["auth_time"] = int(time.time()) - 3600
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
        stale = await _create_token(b)
        assert "sign in again with SSO" in stale.text
        assert "New token: ci" not in stale.text

        idp.claims["auth_time"] = int(time.time())
        await _idp_round_trip(b, idp, "/app/sso", {"reauth": "1"})
        fresh = await _create_token(b)
    assert "sign in again with SSO" not in fresh.text
    assert "New token: ci" in fresh.text and 'class="token-value"' in fresh.text


def test_session_migration_adds_auth_time(tmp_path: Path) -> None:
    from beaconmcp.dashboard.db import Database

    db = Database(tmp_path / "d.db")
    cols = {r[1] for r in db.conn().execute("PRAGMA table_info(sessions)")}
    assert "auth_time" in cols


# --- review #72: edges --------------------------------------------------------


def test_unknown_rule_key_refused() -> None:
    # a misspelt `client` used to become an identity rule
    with pytest.raises(ConfigError, match="unknown key"):
        _oidc([{"clinet": "beaconmcp_7f3a", "emails": ["alice@example.com"]}])


async def test_step_up_fails_closed_without_auth_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    idp.claims.pop("auth_time", None)
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
        # a brand-new session proves nothing about when the IdP authenticated
        r = await _create_token(b)
    assert "sign in again with SSO" in r.text and "New token: ci" not in r.text


def _sessions(tmp_path: Path):
    from beaconmcp.dashboard.db import Database
    from beaconmcp.dashboard.session import SessionStore

    return SessionStore(Database(tmp_path / "dashboard.db"))


async def test_sso_sign_in_replaces_the_previous_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
        first = b.cookies.get("beaconmcp_session")
        await _idp_round_trip(b, idp, "/app/sso", {})
        second = b.cookies.get("beaconmcp_session")
    assert first and second and first != second
    store = _sessions(tmp_path)
    assert store.load(store.id_from_cookie(first)) is None
    assert store.load(store.id_from_cookie(second)) is not None


async def test_stale_bearer_renews_without_max_age_and_errors_show(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
        sid = b.cookies.get("beaconmcp_session")
        store = _sessions(tmp_path)
        assert store.update_bearer(store.id_from_cookie(sid), mcp_bearer="gone", bearer_ttl_seconds=-1)

        refresh = await b.get("/app/refresh", params={"next": "/app/tokens"})
        assert refresh.status_code == 302
        assert refresh.headers["location"] == "/app/sso?next=/app/tokens"
        renew = await b.get(refresh.headers["location"])
        assert "max_age" not in parse_qs(urlparse(renew.headers["location"]).query)

        # the IdP failing must land on a page, not bounce back to it
        failed = await b.get("/app/login", params={"sso_error": "failed"})
    assert failed.status_code == 200 and "SSO sign-in failed" in failed.text


async def test_sso_session_dropped_when_sso_identity_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(
        tmp_path, monkeypatch, mode="both",
        rules=[OidcRule(client="*", groups=["tsa-beaconmcp"])],
    )
    user = ClientStore(tmp_path / "clients.json").ensure_sso_user("https://idp#u1", "alice")
    store = _sessions(tmp_path)
    old = store.create(
        client_id=user, client_secret="", mcp_bearer="b",
        bearer_ttl_seconds=-1, user_agent="t",
    )
    async with _browser(app) as b:
        b.cookies.set("beaconmcp_session", old.cookie)
        first = await b.get("/app/refresh")
        login = await b.get("/app/login")
    assert first.status_code == 302 and first.headers["location"] == "/app/login"
    assert login.status_code == 200
    assert store.load(old.session_id) is None


def test_session_cookie_lax_only_with_sso() -> None:
    from starlette.responses import Response

    from beaconmcp.dashboard.app import _set_session_cookie

    strict, lax = Response(), Response()
    _set_session_cookie(strict, "s", True)
    _set_session_cookie(lax, "s", True, lax=True)
    assert "samesite=strict" in strict.headers["set-cookie"].lower()
    assert "samesite=lax" in lax.headers["set-cookie"].lower()


def test_open_dcr_unbound_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "OPEN_DCR_UNBOUND_MAX", 2)
    store = ClientStore(tmp_path / "clients.json")
    store.create_open_dcr(name="a")
    store.create_open_dcr(name="b")
    with pytest.raises(auth.OpenDcrFull):
        store.create_open_dcr(name="c")


async def test_unverified_email_not_used_as_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims.update({
        "groups": ["tsa-beaconmcp"], "email": "ceo@example.com",
        "email_verified": False, "name": "Mallory",
    })
    async with _browser(app) as b:
        await _idp_round_trip(b, idp, "/app/sso", {})
    users = [c for c in ClientStore(tmp_path / "clients.json").list_clients() if c["sso_subject"]]
    assert [u["name"] for u in users] == ["Mallory"]


async def test_registered_redirect_uri_required_at_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    async with _browser(app) as browser:
        registration = await _register(browser)
        assert registration.status_code == 201
        params = _authorize_params(registration.json()["client_id"])
        page = await browser.get("/oauth/authorize", params=params)
        assert page.status_code == 200
        other = await browser.get("/oauth/authorize", params={
            **params, "redirect_uri": REDIRECT + "/different",
        })
        assert other.status_code == 400
        assert other.json()["error"] == "invalid_request"



async def test_open_dcr_keeps_registry_when_storage_disappears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, owner_id = _build(tmp_path, monkeypatch)
    path = tmp_path / "clients.json"
    snapshot = path.read_bytes()
    path.unlink()
    async with _browser(app) as browser:
        refused = await _register(browser)
        assert refused.status_code == 503
        assert not path.exists()
        path.write_bytes(snapshot)
        accepted = await _register(browser)
        assert accepted.status_code == 201
        assert ClientStore(path).exists(owner_id)


async def test_registered_loopback_redirect_with_new_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, _ = _build(tmp_path, monkeypatch)
    async with _browser(app) as browser:
        registration = await browser.post("/oauth/register", json={
            "client_name": "Native fixture",
            "redirect_uris": ["http://127.0.0.1:33418/callback?test=1"],
        })
        assert registration.status_code == 201
        params = _authorize_params(registration.json()["client_id"])
        callback = "http://127.0.0.1:51763/callback?test=1"
        page = await browser.get("/oauth/authorize", params={**params, "redirect_uri": callback})
        assert page.status_code == 200
        other = await browser.get("/oauth/authorize", params={**params, "redirect_uri": callback.replace("test=1", "test=2")})
        assert other.status_code == 400



async def test_dashboard_connector_revocation_audited_when_tokens_db_locked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import sqlite3

    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    async with _browser(app) as browser:
        cb = await _idp_round_trip(browser, idp, "/app/sso", {"next": "/app/connectors"})
        assert cb.status_code == 303
        registry = ClientStore(tmp_path / "clients.json")
        owner_id = next(c["client_id"] for c in registry.list_clients() if c["sso_subject"])
        derived, _ = registry.create_dynamic(
            owner_client_id=owner_id, name="fixture connector", registration_source="chatgpt:fixture",
        )
        tokens = auth._active_token_store
        assert tokens is not None and tokens._db is not None
        bearer, _ = tokens.issue(derived, name="fixture token")
        page = await browser.get("/app/connectors")
        assert page.status_code == 200
        csrf_token = browser.cookies["beaconmcp_csrf_token"]
        tokens._db.execute("PRAGMA busy_timeout=0")
        blocker = sqlite3.connect(str(tmp_path / "tokens.db"))
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with caplog.at_level("INFO", logger="beaconmcp.audit"):
                resp = await browser.post("/app/connectors/revoke", data={
                    "client_id": derived, "csrf_token": csrf_token,
                })
            assert resp.status_code == 303
            assert not registry.exists(derived)
            assert tokens.validate(bearer) is None
            assert [e["client_id"] for e in _audit(caplog, "auth.client.revoke")] == [derived]
        finally:
            blocker.rollback()
            blocker.close()


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("flow", ["dashboard", "authorize"])
async def test_sso_callback_registry_unavailable_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture, existing: bool, flow: str,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    registry = tmp_path / "clients.json"
    backup = registry.with_suffix(".backup")
    async with _browser(app) as browser:
        if existing:
            cb = await _idp_round_trip(browser, idp, "/app/sso", {})
            assert cb.status_code == 303
            browser.cookies.clear()
        if flow == "dashboard":
            path, data = "/app/sso", {}
        else:
            client_id = (await _register(browser)).json()["client_id"]
            path, data = "/oauth/oidc/start", _authorize_params(client_id)

        before = registry.read_bytes()
        registry.rename(backup)
        with caplog.at_level("INFO", logger="beaconmcp.audit"):
            failed = await _idp_round_trip(browser, idp, path, data)
        assert failed.status_code == 503
        assert failed.headers["cache-control"] == "no-store"
        assert "temporarily unavailable" in failed.text
        assert "clients.json" not in failed.text and str(tmp_path) not in failed.text
        assert "beaconmcp_oidc" not in browser.cookies
        assert "beaconmcp_session" not in browser.cookies
        if flow == "authorize":
            assert '<section id="step-done" hidden>' in failed.text
            assert not _ticket(failed)
        assert "location" not in failed.headers
        assert not registry.exists()
        assert backup.read_bytes() == before
        failure_event = "dashboard.login.fail" if flow == "dashboard" else "auth.authorize.fail"
        assert _audit(caplog, failure_event)[-1]["reason"] == "oidc:registry_unavailable"

        backup.rename(registry)
        retried = await _idp_round_trip(browser, idp, path, data)
        if flow == "dashboard":
            assert retried.status_code == 303 and "beaconmcp_session" in browser.cookies
        else:
            assert retried.status_code == 200 and _ticket(retried)


async def test_finalize_registry_unavailable_consumes_ticket_without_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    registry = tmp_path / "clients.json"
    backup = registry.with_suffix(".backup")
    async with _browser(app) as browser:
        client_id = (await _register(browser)).json()["client_id"]
        params = _authorize_params(client_id)
        pending = await _idp_round_trip(browser, idp, "/oauth/oidc/start", params)
        ticket = _ticket(pending)
        registry.rename(backup)
        with caplog.at_level("INFO", logger="beaconmcp.audit"):
            failed = await browser.post("/oauth/authorize/finalize", data={"ticket": ticket})
        assert failed.status_code == 503
        assert failed.json()["error"] == "temporarily_unavailable"
        assert failed.headers["cache-control"] == "no-store"
        assert "Start the authorization again" in failed.text
        assert "location" not in failed.headers and "code" not in failed.json()
        assert not registry.exists()
        assert not _audit(caplog, "auth.authorize.ok")
        assert _audit(caplog, "auth.authorize.fail")[-1]["reason"] == "oidc:registry_unavailable"

        backup.rename(registry)
        assert ClientStore(registry).get(client_id).owner_client_id is None
        replay = await browser.post("/oauth/authorize/finalize", data={"ticket": ticket})
        assert replay.status_code == 400
        assert ClientStore(registry).get(client_id).owner_client_id is None

        fresh = await _idp_round_trip(browser, idp, "/oauth/oidc/start", params)
        done = await browser.post("/oauth/authorize/finalize", data={"ticket": _ticket(fresh)})
        assert done.status_code == 302 and "code" in parse_qs(urlparse(done.headers["location"]).query)
        assert ClientStore(registry).get(client_id).owner_client_id is not None


async def test_dashboard_connector_revoke_registry_unavailable_reports_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, idp: FakeIdP,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    idp.claims["groups"] = ["tsa-beaconmcp"]
    registry_path = tmp_path / "clients.json"
    backup = registry_path.with_suffix(".backup")
    async with _browser(app) as browser:
        await _idp_round_trip(browser, idp, "/app/sso", {})
        registry = ClientStore(registry_path)
        owner = next(c["client_id"] for c in registry.list_clients() if c["sso_subject"])
        derived, _ = registry.create_dynamic(
            owner_client_id=owner, name="fixture", registration_source="chatgpt:fixture",
        )
        tokens = auth._active_token_store
        assert tokens is not None
        bearer, _ = tokens.issue(derived, name="fixture")
        assert (await browser.get("/app/connectors")).status_code == 200
        data = {"client_id": derived, "csrf_token": browser.cookies["beaconmcp_csrf_token"]}
        registry_path.rename(backup)
        with caplog.at_level("INFO", logger="beaconmcp.audit"):
            failed = await browser.post("/app/connectors/revoke", data=data)
        assert failed.status_code == 503 and failed.json()["error"] == "temporarily_unavailable"
        assert failed.headers["cache-control"] == "no-store"
        assert not registry_path.exists()
        assert not _audit(caplog, "auth.client.revoke")
        assert tokens.validate(bearer) == derived
        backup.rename(registry_path)
        assert registry.exists(derived)
        assert (await browser.post("/app/connectors/revoke", data=data)).status_code == 303
        assert not registry.exists(derived)
        assert tokens.validate(bearer) is None


@pytest.mark.parametrize("delay", [0, 15])
async def test_sso_update_rechecks_provider_time_at_dispatch(tmp_path, monkeypatch, idp, delay):
    import asyncio
    from types import SimpleNamespace

    from beaconmcp import updates
    from beaconmcp.dashboard import app as dashboard

    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    now = int(time.time())
    idp.claims.update(groups=["tsa-beaconmcp"], auth_time=now - dashboard.SSO_STEP_UP_WINDOW + 10)
    calls = []

    def apply(**kwargs):
        calls.append(kwargs["expected_sha"])
        return updates.UpdateResult(ok=True)

    async def delayed(function, *args, **kwargs):
        clock[0] += delay
        return await asyncio.to_thread(function, *args, **kwargs)

    async with _browser(app) as browser:
        await _idp_round_trip(browser, idp, "/app/sso", {})
        clock = [now]
        monkeypatch.setattr(updates, "apply_update", apply)
        monkeypatch.setattr(dashboard, "asyncio", SimpleNamespace(to_thread=delayed))
        monkeypatch.setattr(dashboard, "time", SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic))
        response = await browser.post("/app/api/update/apply", json={"expected_sha": "b" * 40},
                                      headers={"X-CSRF-Token": browser.cookies["beaconmcp_csrf_token"]})
    assert calls == ([] if delay else ["b" * 40])
    assert response.status_code == (401 if delay else 200)
    if delay:
        assert "SSO" in response.json()["error"]
