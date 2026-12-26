"""Dashboard integration tests using Starlette's TestClient.

Mocks ClientStore + TokenStore so we don't need the real auth backend.
Run with::

    pytest tests/test_dashboard_integration.py -v
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp.auth import TOTP_REPLAY_MESSAGE, TotpResult
from beaconmcp.dashboard.app import (
    BEARER_TTL_SECONDS,
    DashboardDeps,
    SESSION_COOKIE,
    build_dashboard_routes,
)
from beaconmcp.dashboard.csrf import CSRF_COOKIE
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.session import SessionStore


# ---------------------------------------------------------------------------
# Mocks
# ---------------------------------------------------------------------------

class FakeClientStore:
    # only builtin clients here: no Client rows, so no sso user either
    def get(self, client_id): return None

    def __init__(self):
        self.clients = {
            "beaconmcp_test": {
                "secret": "sk_test",
                "name": "Test Client",
                "totp": "123456",
            }
        }

    def exists(self, client_id):
        return client_id in self.clients

    def verify(self, client_id, secret):
        c = self.clients.get(client_id)
        return bool(c and c["secret"] == secret)

    def check_totp(self, client_id, code):
        c = self.clients.get(client_id)
        return TotpResult.OK if (c and c["totp"] == code) else TotpResult.INVALID

    def get_name(self, client_id):
        c = self.clients.get(client_id)
        return c["name"] if c else None


class FakeTokenStore:
    def __init__(self):
        self._tokens: dict[str, str] = {}
        self.next_ttl = BEARER_TTL_SECONDS
        self.revoked: list[str] = []
        self._counter = 0

    def issue(self, client_id):
        self._counter += 1
        token = f"bearer_{client_id}_{self._counter}"
        self._tokens[token] = client_id
        return token, self.next_ttl

    def validate(self, token):
        return self._tokens.get(token)

    def revoke(self, token):
        self.revoked.append(token)
        self._tokens.pop(token, None)
        return True


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def deps(tmp_path, monkeypatch):
    monkeypatch.setenv("BEACONMCP_DASHBOARD_DB", str(tmp_path / "dashboard.db"))
    db = Database(tmp_path / "dashboard.db")
    session_store = SessionStore(db, key=os.urandom(32))
    failures: dict[str, tuple[int, float]] = {}

    def totp_locked(cid, ip=None):
        e = failures.get(cid)
        if not e:
            return False
        count, until = e
        return count >= 5 and time.time() < until

    def totp_record_failure(cid, ip=None):
        c, _ = failures.get(cid, (0, 0.0))
        failures[cid] = (c + 1, time.time() + 300)

    def totp_record_success(cid, ip=None):
        failures.pop(cid, None)

    # A sentinel non-None engine so the post-login landing stays /app/chat.
    # These integration tests exercise chat-mode routing; the tokens-only
    # mode (engine=None) is covered separately.
    return DashboardDeps(
        database=db,
        session_store=session_store,
        client_store=FakeClientStore(),
        token_store=FakeTokenStore(),
        totp_locked=totp_locked,
        totp_record_failure=totp_record_failure,
        totp_record_success=totp_record_success,
        engine=object(),  # type: ignore[arg-type]
    )


@pytest.fixture()
def client(deps):
    app = Starlette(routes=build_dashboard_routes(deps))
    return TestClient(app, follow_redirects=False)


@pytest.fixture()
def tokens_only_client(tmp_path):
    """A fixture mirroring ``deps``/``client`` but with engine=None.

    Exercises the tokens-only mode of the dashboard: no Gemini key set,
    so ``/app/chat`` redirects to ``/app/tokens`` and post-login lands
    there directly.
    """
    db = Database(tmp_path / "dashboard-tokens-only.db")
    session_store = SessionStore(db, key=os.urandom(32))
    failures: dict[str, tuple[int, float]] = {}

    deps_local = DashboardDeps(
        database=db,
        session_store=session_store,
        client_store=FakeClientStore(),
        token_store=FakeTokenStore(),
        totp_locked=lambda cid, ip=None: (
            failures.get(cid, (0, 0.0))[0] >= 5
            and time.time() < failures.get(cid, (0, 0.0))[1]
        ),
        totp_record_failure=lambda cid, ip=None: failures.__setitem__(
            cid,
            (failures.get(cid, (0, 0.0))[0] + 1, time.time() + 300),
        ),
        totp_record_success=lambda cid, ip=None: (failures.pop(cid, None), None)[1],
        engine=None,
    )
    app = Starlette(routes=build_dashboard_routes(deps_local))
    return TestClient(app, follow_redirects=False)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def _login_form(csrf_token: str, **overrides) -> dict:
    data = {
        "csrf_token": csrf_token,
        "client_id": "beaconmcp_test",
        "client_secret": "sk_test",
        "totp": "123456",
        "remember": "on",
    }
    data.update(overrides)
    return data


def _csrf(client: TestClient) -> str:
    """Hit the login page to obtain a CSRF cookie."""
    r = client.get("/app/login")
    assert r.status_code == 200
    token = r.cookies.get(CSRF_COOKIE)
    assert token, "CSRF cookie missing"
    return token


def test_index_redirects_to_login(client):
    r = client.get("/")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/login"


def test_login_page_renders(client):
    r = client.get("/app/login")
    assert r.status_code == 200
    assert "Sign in" in r.text
    assert "Client ID" in r.text
    assert r.cookies.get(CSRF_COOKIE)


def _markup_controls(html):
    """Read the delivered markup, not a string fixture or simulated JS."""
    from html.parser import HTMLParser

    class Controls(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if "id" in attrs:
                self.ids[attrs["id"]] = (tag, attrs)

    parser = Controls()
    parser.feed(html)
    return parser.ids


def test_native_login_form_remains_usable_without_js(client):
    response = client.get("/app/login")
    controls = _markup_controls(response.text)
    assert "hidden" not in controls["step-1"][1]
    assert "hidden" not in controls["step-2"][1]
    assert "hidden" in controls["to-step-2"][1]
    code = controls["totp"][1]
    assert code["name"] == "totp" and code["type"] == "text"
    assert code["autocomplete"] == "one-time-code"
    assert code["pattern"] == "[0-9]{6}"
    assert "disabled" not in controls["verify-btn"][1]
    assert "Keep me signed in" not in response.text
    assert "fonts.googleapis.com" not in response.text


def test_native_dark_palette_loads_with_the_dashboard(client):
    page = client.get("/app/login")
    client.post("/app/login", data=_login_form(page.cookies.get(CSRF_COOKIE)))
    dashboard = client.get("/app/overview")
    for markup in (page.text, dashboard.text):
        tag, attrs = _markup_controls(markup)["theme-dark"]
        assert tag == "link" and attrs["rel"] == "stylesheet"
        assert attrs["media"] == "(prefers-color-scheme: dark)"
        assert attrs["blocking"] == "render"
        assert attrs["href"].startswith("/app/static/app-dark.css?v=")
        assert markup.index("/app/static/app.css?") < markup.index(attrs["href"])
        assert markup.index(attrs["href"]) < markup.index("/app/static/theme.js?")
        palette = client.get(attrs["href"])
        assert palette.status_code == 200 and "text/css" in palette.headers["content-type"]
        assert "immutable" in palette.headers["cache-control"]


def test_login_focus_targets_reference_their_step_errors(client):
    controls = _markup_controls(client.get("/app/login").text)
    for target in ("client_id", "client_secret", "credentials-title"):
        assert "step-1-error" in controls[target][1]["aria-describedby"].split()
    assert "step-2-error" in controls["verification-title"][1]["aria-describedby"].split()


def test_console_pages_render_for_tokens_only_client(tokens_only_client):
    token = _csrf(tokens_only_client)
    tokens_only_client.post("/app/login", data=_login_form(token))
    for route, view in [("/app/overview", "overview"), ("/app/usage", "usage")]:
        response = tokens_only_client.get(route)
        assert response.status_code == 200
        assert f'data-console-view="{view}"' in response.text
        assert 'href="/app/chat"' not in response.text
        assert 'href="/app/overview"' in response.text
        assert 'href="/app/tokens"' in response.text
        assert 'action="/app/logout"' in response.text
        assert "Coming soon" not in response.text
    assert tokens_only_client.get("/app/api/usage").json()["usage"]["limit_5h_usd"] == 0


def test_login_post_csrf_required(client):
    r = client.post(
        "/app/login",
        data={
            "client_id": "beaconmcp_test",
            "client_secret": "sk_test",
            "totp": "123456",
        },
    )
    assert r.status_code == 403
    assert r.json() == {"error": "csrf"}


@pytest.mark.parametrize("route", ["login", "refresh", "logout"])
def test_expired_native_form_offers_recovery_without_reissuing_cookies(client, route):
    token = _csrf(client)
    if route != "login":
        client.post("/app/login", data=_login_form(token))
    response = client.post(
        "/app/" + route, headers={"Accept": "text/html"},
        data=_login_form("stale", client_secret="never-echo"),
    )
    assert response.status_code == 403
    assert "text/html" in response.headers["content-type"]
    assert "set-cookie" not in response.headers
    assert "never-echo" not in response.text and token not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert 'href="/app/login"' in response.text
    if route == "logout":
        assert "could not sign you out" in response.text
        assert client.get("/app/login").headers["location"] == "/app/chat"


def test_dashboard_code_lockout_does_not_block_passkey_sign_in(client, deps):
    token = _csrf(client)
    for _ in range(5):
        deps.totp_record_failure("beaconmcp_test")
    native = client.post("/app/login", data=_login_form(token))
    assert native.status_code == 429
    ids = _markup_controls(native.text)
    assert "disabled" not in ids["client_secret"][1]
    assert "disabled" in ids["totp"][1]
    assert "disabled" in ids["verify-btn"][1]
    response = client.post(
        "/app/login", data=_login_form(token), headers={"X-BeaconMCP-Mode": "json"},
    )
    assert response.status_code == 429
    assert response.json()["locked"] and response.json()["code_locked"]


def test_native_sign_in_missing_fields_is_actionable_in_english(client):
    response = client.post("/app/login", data={"csrf_token": _csrf(client)})
    assert response.status_code == 400
    assert "All fields are required." in response.text


def test_login_post_wrong_credentials(client):
    token = _csrf(client)
    r = client.post(
        "/app/login",
        data=_login_form(token, client_secret="wrong"),
    )
    assert r.status_code == 401
    assert "Invalid credentials" in r.text


def test_login_post_wrong_totp(client):
    token = _csrf(client)
    r = client.post(
        "/app/login",
        data=_login_form(token, totp="000000"),
    )
    assert r.status_code == 401
    assert "Invalid 2FA code" in r.text


def test_login_post_success(client, deps):
    token = _csrf(client)
    r = client.post("/app/login", data=_login_form(token))
    assert r.status_code == 303
    assert r.headers["location"] == "/app/chat"
    assert r.cookies.get(SESSION_COOKIE)
    # Session persisted
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    assert len(sessions) == 1
    assert sessions[0].mcp_bearer.startswith("bearer_beaconmcp_test_")


def test_chat_requires_session(client):
    r = client.get("/app/chat")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/login"


def test_chat_accessible_after_login(client):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    r = client.get("/app/chat")
    assert r.status_code == 200
    assert "beaconmcp_test" in r.text


def test_logout_revokes_bearer(client, deps):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    bearer = sessions[0].mcp_bearer

    # CSRF cookie is rotated on login, fetch the fresh one.
    new_token = client.cookies.get(CSRF_COOKIE)
    r = client.post("/app/logout", data={"csrf_token": new_token})
    assert r.status_code == 303
    assert r.headers["location"] == "/app/login"
    assert bearer in deps.token_store.revoked
    assert deps.session_store.list_for_client("beaconmcp_test") == []


def test_refresh_requires_session(client):
    r = client.get("/app/refresh")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/login"


def test_refresh_when_bearer_still_valid_redirects_to_chat(client):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    r = client.get("/app/refresh")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/chat"


def test_refresh_when_bearer_expired_renders_form(client, deps):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = ? WHERE session_id = ?",
        (0, sessions[0].session_id),
    )

    r = client.get("/app/refresh")
    assert r.status_code == 200
    assert "Test Client" in r.text
    assert "6-digit code" in r.text


def test_refresh_post_re_issues_bearer(client, deps):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    sid = sessions[0].session_id
    old_bearer = sessions[0].mcp_bearer
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = ? WHERE session_id = ?",
        (0, sid),
    )

    new_token = client.cookies.get(CSRF_COOKIE)
    r = client.post(
        "/app/refresh",
        data={"csrf_token": new_token, "totp": "123456"},
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/app/chat"

    refreshed = deps.session_store.load(sid)
    assert refreshed is not None
    assert refreshed.mcp_bearer != old_bearer
    assert refreshed.bearer_valid()


def test_refresh_wrong_totp(client, deps):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = ? WHERE session_id = ?",
        (0, sessions[0].session_id),
    )

    new_token = client.cookies.get(CSRF_COOKIE)
    r = client.post(
        "/app/refresh",
        data={"csrf_token": new_token, "totp": "999999"},
    )
    assert r.status_code == 401
    assert "Invalid 2FA code" in r.text
    ids = _markup_controls(r.text)
    assert "refresh-error" in ids["totp"][1]["aria-describedby"].split()
    assert ids["refresh-error"][1]["role"] == "alert"


def test_refresh_lockout_offers_a_get_without_reposting_the_code(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    (session,) = deps.session_store.list_for_client("beaconmcp_test")
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = 0 WHERE session_id = ?",
        (session.session_id,),
    )
    for _ in range(4):
        deps.totp_record_failure("beaconmcp_test")
    response = client.post(
        "/app/refresh",
        data={
            "csrf_token": client.cookies.get(CSRF_COOKIE),
            "totp": "999999",
            "next": "/app/settings",
        },
    )
    assert response.status_code == 401
    assert "disabled" in _markup_controls(response.text)["totp"][1]
    assert "5 minutes" in response.text
    assert 'href="/app/refresh?next=/app/settings"' in response.text
    assert 'value="999999"' not in response.text
    retry = client.get("/app/refresh?next=/app/settings")
    assert retry.status_code == 200 and "5 minutes" in retry.text


def test_login_after_5_failed_totp_locks_out(client, deps):
    token = _csrf(client)
    for _ in range(5):
        r = client.post("/app/login", data=_login_form(token, totp="000000"))
        assert r.status_code == 401

    r = client.post("/app/login", data=_login_form(token))
    assert r.status_code == 429
    assert "Too many attempts" in r.text


def test_replayed_totp_never_locks_the_operator_out(deps, monkeypatch):
    """Re-submitting an already-spent code is an ordinary mistake, not a
    failed auth attempt: the dashboard asks for 2FA on several actions, so an
    operator hitting two of them inside one 30 s step would otherwise burn
    through the 5-strike lockout without ever typing a wrong code.
    """
    # The operator already spent this code on a previous action.
    spent = {"123456"}

    def check_totp(client_id, code):
        if code != "123456":
            return TotpResult.INVALID
        return TotpResult.REPLAY if code in spent else TotpResult.OK

    monkeypatch.setattr(deps.client_store, "check_totp", check_totp)
    client = TestClient(
        Starlette(routes=build_dashboard_routes(deps)), follow_redirects=False
    )
    token = _csrf(client)

    # Well past the 5-strike lockout, if replays counted.
    for _ in range(10):
        r = client.post("/app/login", data=_login_form(token))
        assert r.status_code == 401
        assert TOTP_REPLAY_MESSAGE in r.text
        # Not "wrong code" -- the operator must not be sent clock-hunting.
        assert "clock is in sync" not in r.text

    assert not deps.totp_locked("beaconmcp_test")
    # And the next code rolls over into a normal login.
    spent.clear()
    assert client.post("/app/login", data=_login_form(token)).status_code == 303


def test_logout_csrf_required(client):
    r = client.post("/app/logout", data={})
    assert r.status_code == 403


def test_existing_session_skips_login_page(client):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    r = client.get("/app/login")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/chat"


def test_existing_session_with_stale_bearer_redirects_to_refresh(client, deps):
    token = _csrf(client)
    client.post("/app/login", data=_login_form(token))
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = ? WHERE session_id = ?",
        (0, sessions[0].session_id),
    )

    r = client.get("/app/login")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/refresh"


def test_security_headers_present(client):
    r = client.get("/app/login")
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Referrer-Policy" in r.headers
    assert "Content-Security-Policy" in r.headers


# ---------------------------------------------------------------------------
# Tokens-only mode (engine=None): chat redirects to tokens
# ---------------------------------------------------------------------------


def test_tokens_only_login_lands_on_tokens(tokens_only_client):
    r = tokens_only_client.get("/app/login")
    token = r.cookies.get(CSRF_COOKIE)
    assert token
    r = tokens_only_client.post(
        "/app/login",
        data={
            "csrf_token": token,
            "client_id": "beaconmcp_test",
            "client_secret": "sk_test",
            "totp": "123456",
            "remember": "on",
        },
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/app/tokens"


def test_tokens_only_chat_redirects_to_tokens(tokens_only_client):
    r = tokens_only_client.get("/app/login")
    token = r.cookies.get(CSRF_COOKIE)
    tokens_only_client.post(
        "/app/login",
        data={
            "csrf_token": token,
            "client_id": "beaconmcp_test",
            "client_secret": "sk_test",
            "totp": "123456",
            "remember": "on",
        },
    )
    r = tokens_only_client.get("/app/chat")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/tokens"


def test_tokens_only_login_page_redirects_when_authenticated(tokens_only_client):
    r = tokens_only_client.get("/app/login")
    token = r.cookies.get(CSRF_COOKIE)
    tokens_only_client.post(
        "/app/login",
        data={
            "csrf_token": token,
            "client_id": "beaconmcp_test",
            "client_secret": "sk_test",
            "totp": "123456",
            "remember": "on",
        },
    )
    # Already authenticated: /app/login should bounce to the tokens page
    # since there is no chat engine configured.
    r = tokens_only_client.get("/app/login")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/tokens"


# ---------------------------------------------------------------------------
# CSRF cookie Secure flag follows the same proxy trust as the session cookie
# ---------------------------------------------------------------------------

def _csrf_cookie_is_secure(deps, trusted_proxies: tuple[str, ...]) -> bool:
    deps.trusted_proxies = trusted_proxies
    app = Starlette(routes=build_dashboard_routes(deps))
    c = TestClient(app, follow_redirects=False)
    r = c.get("/app/login", headers={"X-Forwarded-Proto": "https"})
    assert r.status_code == 200
    cookies = [h for h in r.headers.get_list("set-cookie") if h.startswith(CSRF_COOKIE + "=")]
    assert len(cookies) == 1, cookies
    return "Secure" in cookies[0]


def test_csrf_cookie_secure_flag_follows_trusted_proxies(deps):
    # TestClient's peer is the literal "testclient": not a trusted proxy, not
    # a local address. With no proxy declared X-Forwarded-Proto is honoured
    # from anyone; once one is declared, this peer no longer gets to say
    # https, for the CSRF cookie exactly as for the session cookie.
    assert _csrf_cookie_is_secure(deps, ()) is True
    assert _csrf_cookie_is_secure(deps, ("10.0.0.0/8",)) is False


def test_deleted_client_session_is_removed(client, deps):
    token = _csrf(client)
    assert client.post("/app/login", data=_login_form(token)).status_code == 303
    sessions = deps.session_store.list_for_client("beaconmcp_test")
    assert len(sessions) == 1
    bearer = sessions[0].mcp_bearer
    deps.client_store.clients.pop("beaconmcp_test")
    response = client.get("/app/chat")
    assert response.status_code == 302
    assert response.headers["location"] == "/app/login"
    assert deps.session_store.list_for_client("beaconmcp_test") == []
    assert bearer in deps.token_store.revoked


def test_dashboard_rejects_another_clients_valid_bearer(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    other_token, ttl = deps.token_store.issue("another-owner")
    deps.session_store.update_bearer(
        session.session_id, mcp_bearer=other_token, bearer_ttl_seconds=ttl,
    )
    response = client.get("/app/overview")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/app/refresh")
    assert deps.token_store.validate(other_token) == "another-owner"


@pytest.mark.parametrize("view", ["overview", "operations", "usage", "settings"])
def test_console_navigation_is_private_and_works_without_ai(tokens_only_client, view):
    client = tokens_only_client
    route = f"/app/{view}"
    assert client.get(route).headers["location"] == "/app/login"
    client.post("/app/login", data=_login_form(_csrf(client)))
    response = client.get(route)
    assert response.status_code == 200
    assert 'href="/app/chat"' not in response.text
    assert 'href="/app/settings"' in response.text
    assert 'href="/app/operations"' in response.text
    assert f'href="{route}" aria-current="page"' in response.text
    assert "fonts.google" not in response.text + response.headers["content-security-policy"]
    assert 'id="console-view"' in response.text
    assert "Test Client" in response.text
    assert "sk_test" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_malformed_csrf_is_a_forbidden_request(client):
    _csrf(client)
    response = client.post("/app/login", data=_login_form("é"))
    assert response.status_code == 403
    assert response.json() == {"error": "csrf"}


def test_refresh_retires_the_previous_bearer(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    response = client.post("/app/refresh", data={
        "csrf_token": client.cookies.get(CSRF_COOKIE), "totp": "123456",
    })
    assert response.status_code == 303
    assert deps.token_store.validate(session.mcp_bearer) is None
    current = deps.session_store.load(session.session_id)
    assert deps.token_store.validate(current.mcp_bearer) == session.client_id


def test_logout_during_refresh_cannot_leave_a_new_bearer(client, deps, monkeypatch):
    client.post("/app/login", data=_login_form(_csrf(client)))
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    issue = deps.token_store.issue
    minted = []

    def after_logout(client_id):
        previous = deps.session_store.delete(session.session_id)
        deps.token_store.revoke(previous)
        bearer, ttl = issue(client_id)
        minted.append(bearer)
        return bearer, ttl

    monkeypatch.setattr(deps.token_store, "issue", after_logout)
    response = client.post("/app/refresh", data={
        "csrf_token": client.cookies.get(CSRF_COOKIE), "totp": "123456",
    })
    assert minted and deps.token_store.validate(minted[0]) is None
    assert response.status_code == 302 and response.headers["location"] == "/app/login"
    assert deps.session_store.load(session.session_id) is None


def test_logout_does_not_revoke_another_clients_token(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    other_token, ttl = deps.token_store.issue("another-owner")
    deps.session_store.update_bearer(
        session.session_id, mcp_bearer=other_token, bearer_ttl_seconds=ttl,
    )
    response = client.post("/app/logout", data={"csrf_token": client.cookies.get(CSRF_COOKIE)})
    assert response.status_code == 303
    assert deps.session_store.load(session.session_id) is None
    assert deps.token_store.validate(other_token) == "another-owner"


def test_session_save_failure_revokes_unattached_bearers(client, deps, monkeypatch):
    import sqlite3

    def unavailable(**kwargs):
        raise sqlite3.OperationalError("fixture storage failure")

    monkeypatch.setattr(deps.session_store, "create", unavailable)
    response = client.post("/app/login", data=_login_form(_csrf(client)))
    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"
    assert not deps.token_store._tokens
    assert not client.cookies.get("beaconmcp_session")


def test_second_builtin_login_replaces_the_browsers_old_session(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    response = client.post("/app/login", data=_login_form(client.cookies.get(CSRF_COOKIE)))
    assert response.status_code == 303
    assert deps.session_store.load(session.session_id) is None
    assert deps.token_store.validate(session.mcp_bearer) is None
    assert len(deps.session_store.list_for_client("beaconmcp_test")) == 1


def test_malformed_csrf_cookie_is_replaced_on_login_page(client):
    response = client.get("/app/login", headers={"cookie": f"{CSRF_COOKIE}=malformed"})
    issued = response.cookies.get(CSRF_COOKIE)
    assert issued and issued != "malformed"
    assert client.post("/app/login", data=_login_form(issued)).status_code == 303


def test_dashboard_selector_cannot_be_used_as_a_cookie(client, deps):
    client.post("/app/login", data=_login_form(_csrf(client)))
    cookie = client.cookies.get(SESSION_COOKIE)
    session = deps.session_store.list_for_client("beaconmcp_test")[0]
    assert session.session_id != cookie
    assert deps.session_store.id_from_cookie(cookie) == session.session_id
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, session.session_id)
    denied = client.get("/app/chat")
    assert denied.status_code == 302 and denied.headers["location"].startswith("/app/login")
    client.cookies.set(SESSION_COOKIE, cookie)
    assert client.get("/app/chat").status_code == 200
