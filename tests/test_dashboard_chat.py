"""Integration tests for Stage 2: conversations + chat stream with FakeChatEngine."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp.auth import TotpResult
from beaconmcp.dashboard.app import BEARER_TTL_SECONDS, DashboardDeps, build_dashboard_routes
from beaconmcp.dashboard.chat import (
    ErrorEvent,
    FakeChatEngine,
    FakeScript,
    TextDelta,
    ToolCallEnd,
    ToolCallStart,
    ToolConfirmRequired,
)
from beaconmcp.dashboard.confirmations import ConfirmationStore
from beaconmcp.dashboard.conversations import ConversationStore
from beaconmcp.dashboard.csrf import CSRF_COOKIE
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.session import SessionStore


class FakeClientStore:
    # only builtin clients here: no Client rows, so no sso user either
    def get(self, client_id): return None

    def verify(self, cid, sec): return cid == "c" and sec == "s"
    def check_totp(self, cid, code):
        return TotpResult.OK if code == "123456" else TotpResult.INVALID
    def get_name(self, cid): return "Test"


class _FakeTokenCapExceeded(Exception):
    pass


class FakeTokenStore:
    NAMED_TOKEN_CAP = 3

    def __init__(self):
        self.revoked = []
        self._n = 0
        self._live: dict[str, str] = {}
        # token -> (name, created_at, expires_at) for named tokens only
        self._named: dict[str, tuple[str, float, float]] = {}

    def issue(self, cid, *, name=None):
        if name is not None:
            active = sum(
                1 for t, meta in self._named.items()
                if self._live.get(t) == cid
            )
            if active >= self.NAMED_TOKEN_CAP:
                err = _FakeTokenCapExceeded(f"max {self.NAMED_TOKEN_CAP}")
                err.__class__.__name__ = "TokenCapExceeded"
                raise err
        self._n += 1
        token = f"b_{self._n}" + ("x" * 60)  # pad so prefix[:12] is stable
        self._live[token] = cid
        if name is not None:
            self._named[token] = (name, time.time(), time.time() + BEARER_TTL_SECONDS)
        return token, BEARER_TTL_SECONDS

    def validate(self, token):
        return self._live.get(token)

    def revoke(self, token):
        self.revoked.append(token)
        self._live.pop(token, None)
        self._named.pop(token, None)
        return True

    # Named-token APIs ------------------------------------------------
    def list_named(self, cid):
        from dataclasses import dataclass

        @dataclass
        class _Row:
            token: str
            name: str
            created_at: float
            expires_at: float

        return [
            _Row(token=t, name=meta[0], created_at=meta[1], expires_at=meta[2])
            for t, meta in self._named.items()
            if self._live.get(t) == cid
        ]

    def count_named(self, cid):
        return len(self.list_named(cid))

    def revoke_named(self, token_prefix, cid):
        if len(token_prefix) < 6:
            return False
        matches = [
            t for t in self._named
            if t.startswith(token_prefix) and self._live.get(t) == cid
        ]
        if len(matches) != 1:
            return False
        return self.revoke(matches[0])


@pytest.fixture()
def engine():
    return FakeChatEngine(FakeScript(events=[TextDelta(text="pong")], title_text="Un titre"))


@pytest.fixture()
def deps(tmp_path, engine):
    db = Database(tmp_path / "dashboard.db")
    return DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=FakeTokenStore(),
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        conversations=ConversationStore(db),
        engine=engine,
        confirmations=ConfirmationStore(),
        mcp_public_url="https://mcp.example/",
    )


@pytest.fixture()
def app_and_client(deps):
    app = Starlette(routes=build_dashboard_routes(deps))
    with TestClient(app, follow_redirects=False) as client:
        yield app, client


def _login(client):
    r = client.get("/app/login")
    csrf = r.cookies.get(CSRF_COOKIE)
    r = client.post("/app/login", data={
        "csrf_token": csrf, "client_id": "c",
        "client_secret": "s", "totp": "123456", "remember": "on",
    })
    assert r.status_code == 303
    return client.cookies.get(CSRF_COOKIE)


# ---------------------------------------------------------------------------
# Conversations API
# ---------------------------------------------------------------------------

def test_conv_list_empty(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.get("/app/api/conversations")
    assert r.status_code == 200
    assert r.json() == {"conversations": []}


def test_conv_list_requires_auth(app_and_client):
    _, client = app_and_client
    r = client.get("/app/api/conversations")
    assert r.status_code == 401


def test_conv_create_and_list(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"model": "gemini-3.5-flash-lite", "effort": "medium"}),
    )
    assert r.status_code == 201
    conv = r.json()["conversation"]
    assert conv["model"] == "gemini-3.5-flash-lite"
    assert conv["thinking_effort"] == "medium"

    r = client.get("/app/api/conversations")
    assert r.status_code == 200
    assert len(r.json()["conversations"]) == 1


def test_conv_create_csrf(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"Content-Type": "application/json"},
        content="{}",
    )
    assert r.status_code == 403


def test_conv_patch(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content="{}",
    )
    cid = r.json()["conversation"]["id"]
    r = client.patch(
        f"/app/api/conversations/{cid}",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"title": "Nouveau titre", "effort": "high"}),
    )
    assert r.status_code == 200
    conv = r.json()["conversation"]
    assert conv["title"] == "Nouveau titre"
    assert conv["thinking_effort"] == "high"


def test_conv_patch_rejects_invalid_effort(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]
    r = client.patch(
        f"/app/api/conversations/{cid}",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"effort": "ULTRA"}),
    )
    assert r.status_code == 200
    assert r.json()["conversation"]["thinking_effort"] == "low"  # unchanged


def test_conv_delete(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]
    r = client.delete(f"/app/api/conversations/{cid}",
                      headers={"X-CSRF-Token": csrf})
    assert r.status_code == 204
    r = client.get(f"/app/api/conversations/{cid}")
    assert r.status_code == 404


def test_conv_scoped_to_client(deps, app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    # Create a conversation for client c
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    # Another client's conversation -- should not be visible
    other = deps.conversations.create(client_id="otherclient", model="gemini-3-flash", effort="low")

    r = client.get("/app/api/conversations")
    ids = [c["id"] for c in r.json()["conversations"]]
    assert cid in ids
    assert other.id not in ids


# ---------------------------------------------------------------------------
# Chat stream (SSE) with FakeChatEngine
# ---------------------------------------------------------------------------

def _parse_sse(text):
    events = []
    for frame in text.strip().split("\n\n"):
        ev = None
        data = []
        for line in frame.split("\n"):
            if line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].strip())
        payload = json.loads("\n".join(data)) if data else {}
        events.append((ev, payload))
    return events


def test_chat_stream_simple_text(app_and_client, engine, deps):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "ping"}),
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")

    events = _parse_sse(r.text)
    names = [e[0] for e in events]
    assert "text_delta" in names
    assert "done" in names
    assert "title_updated" in names

    text_events = [e[1] for e in events if e[0] == "text_delta"]
    assert text_events[0]["text"] == "pong"

    # Engine saw the call
    assert len(engine.calls) == 1
    turn = engine.calls[0]
    assert turn.user_text == "ping"
    assert turn.bearer.startswith("b_")
    # Local mode (default) ignores mcp_public_url and uses loopback so
    # the dashboard never round-trips through its own reverse proxy.
    assert turn.mcp_url == "http://127.0.0.1:8420/mcp"
    assert turn.history == []

    # Message persisted in DB
    msgs = deps.conversations.list_messages(cid)
    assert [m.role for m in msgs] == ["user", "assistant"]
    assert msgs[0].content == "ping"
    assert msgs[1].content == "pong"


def test_chat_stream_tool_call(app_and_client, engine, deps):
    _, client = app_and_client
    engine.script = FakeScript(events=[
        ToolCallStart(id="tc1", name="proxmox_list_vms", args={"node": "pve1"}),
        ToolCallEnd(id="tc1", status="ok", preview="2 VMs", duration_ms=42),
        TextDelta(text="Voici la liste."),
    ])
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "liste"}),
    )
    events = _parse_sse(r.text)
    names = [e[0] for e in events]
    assert "tool_call" in names
    assert "tool_result" in names

    msgs = deps.conversations.list_messages(cid)
    assistant = msgs[1]
    assert len(assistant.tool_calls) == 1
    tc = assistant.tool_calls[0]
    assert tc.name == "proxmox_list_vms"
    assert tc.status == "ok"
    assert tc.preview == "2 VMs"
    assert tc.duration_ms == 42


def test_refresh_page_shows_totp_when_token_wiped(tmp_path, engine):
    """After a restart, /app/refresh must render the TOTP form instead
    of redirecting back to /app/chat and creating a redirect loop.
    """
    class WipedTokenStore(FakeTokenStore):
        def validate(self, token):
            return None  # TokenStore wiped by restart

    db = Database(tmp_path / "dashboard.db")
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=WipedTokenStore(),
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        conversations=ConversationStore(db),
        engine=engine,
    )
    app = Starlette(routes=build_dashboard_routes(deps))
    client = TestClient(app, follow_redirects=False)

    _login(client)
    r = client.get("/app/refresh")
    # Must render the TOTP form, NOT 302 back to /app/chat.
    assert r.status_code == 200
    assert "totp" in r.text.lower()


def test_chat_page_redirects_to_refresh_when_token_wiped(tmp_path, engine):
    """/app/chat must send the user to /app/refresh when the bearer
    is wiped, to break the refresh<->chat redirect loop.
    """
    class WipedTokenStore(FakeTokenStore):
        def validate(self, token):
            return None

    db = Database(tmp_path / "dashboard.db")
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=WipedTokenStore(),
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        conversations=ConversationStore(db),
        engine=engine,
    )
    app = Starlette(routes=build_dashboard_routes(deps))
    client = TestClient(app, follow_redirects=False)

    _login(client)
    r = client.get("/app/chat")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/refresh"


def test_chat_stream_detects_token_wiped_after_restart(tmp_path, engine):
    """After a service restart TokenStore is empty but the session's
    bearer is still there; we must emit session_expired before reaching
    the MCP server with a stale token.

    We simulate the "restart mid-session" flow: login + create
    conversation succeed while the token is live, then we flip the
    store into its post-restart state and try to stream.
    """
    class SwitchableTokenStore(FakeTokenStore):
        wiped = False
        def validate(self, token):
            if self.wiped:
                return None
            return super().validate(token)

    db = Database(tmp_path / "dashboard.db")
    token_store = SwitchableTokenStore()
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=token_store,
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        conversations=ConversationStore(db),
        engine=engine,
    )
    app = Starlette(routes=build_dashboard_routes(deps))
    client = TestClient(app, follow_redirects=False)

    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    # Simulate `systemctl restart beaconmcp` wiping every issued token.
    token_store.wiped = True

    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "ping"}),
    )
    events = _parse_sse(r.text)
    assert events[0][0] == "session_expired"
    # Engine must NOT have been called with a doomed bearer.
    assert len(engine.calls) == 0


def test_chat_stream_session_expired(app_and_client, deps):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    # Expire the bearer
    sessions = deps.session_store.list_for_client("c")
    deps.session_store._db.conn().execute(
        "UPDATE sessions SET mcp_bearer_expires_at = 0 WHERE session_id = ?",
        (sessions[0].session_id,),
    )

    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "ping"}),
    )
    events = _parse_sse(r.text)
    assert events[0][0] == "session_expired"


def test_chat_stream_invalid_body(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({}),
    )
    assert r.status_code == 400


def test_chat_stream_not_found(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": "nope", "content": "x"}),
    )
    assert r.status_code == 404


def test_chat_stream_error_event(app_and_client, engine):
    _, client = app_and_client
    engine.script = FakeScript(events=[
        TextDelta(text="partial "),
        ErrorEvent(code="boom", message="tool failure"),
    ])
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]
    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "ping"}),
    )
    events = _parse_sse(r.text)
    codes = [e[0] for e in events]
    assert "error" in codes
    # Stream should still emit a done event so client state is coherent.
    assert "done" in codes


def test_chat_persists_history_for_second_turn(app_and_client, engine, deps):
    _, client = app_and_client
    engine.script = FakeScript(events=[TextDelta(text="ack")], title_text="t")
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "first"}),
    )
    client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "second"}),
    )
    # Second turn: history should contain the first user + first assistant.
    history = engine.calls[1].history
    assert [m.role for m in history] == ["user", "assistant"]
    assert history[0].content == "first"
    assert history[1].content == "ack"


def test_chat_stream_ssh_tool_emits_confirm_event(app_and_client, engine, deps):
    """ssh_run triggers a tool_confirm_required SSE frame and the
    engine must wait for a decision via /app/api/chat/confirm.
    """
    import threading
    import time as _t

    engine.script = FakeScript(events=[
        ToolCallStart(id="tc1", name="ssh_run", args={"host": "pve1", "command": "ls"}),
        ToolConfirmRequired(id="tc1", name="ssh_run", args={"host": "pve1", "command": "ls"}),
        ToolCallEnd(id="tc1", status="ok", preview="ok", duration_ms=50),
        TextDelta(text="done"),
    ])

    _, client = app_and_client
    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]

    # Approve the confirmation from a parallel thread so the SSE stream
    # is free to unblock and finish.
    def approve_when_ready():
        deadline = _t.time() + 5
        while _t.time() < deadline:
            pending = deps.confirmations.pending_for(
                deps.session_store.list_for_client("c")[0].session_id
            )
            if pending:
                client.post(
                    "/app/api/chat/confirm",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content=json.dumps({"call_id": pending[0], "approve": True}),
                )
                return
            _t.sleep(0.05)

    t = threading.Thread(target=approve_when_ready)
    t.start()
    try:
        r = client.post(
            "/app/api/chat/stream",
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
            content=json.dumps({"conversation_id": cid, "content": "run ls"}),
        )
    finally:
        t.join(timeout=5)

    events = _parse_sse(r.text)
    names = [e[0] for e in events]
    assert "tool_confirm_required" in names
    assert "tool_result" in names
    # done must still fire so the client state settles.
    assert "done" in names


def test_confirm_endpoint_requires_csrf(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.post(
        "/app/api/chat/confirm",
        headers={"Content-Type": "application/json"},
        content=json.dumps({"call_id": "x", "approve": True}),
    )
    assert r.status_code == 403


def test_confirm_endpoint_rejects_unknown_call_id(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/api/chat/confirm",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"call_id": "nope", "approve": True}),
    )
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Tokens page
# ---------------------------------------------------------------------------

def test_tokens_page_requires_auth(app_and_client):
    _, client = app_and_client
    r = client.get("/app/tokens")
    assert r.status_code == 302
    assert r.headers["location"] == "/app/login"


def test_tokens_page_lists_empty(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.get("/app/tokens")
    assert r.status_code == 200
    assert "No active tokens" in r.text
    assert "0 / 3" in r.text  # count indicator


def test_new_token_and_validation_errors_open_the_bearer_tab(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    for name in ("", "Fixture token"):
        result = client.post(
            "/app/tokens",
            data={"csrf_token": csrf, "name": name, "totp": "123456"},
        )
        assert result.status_code == 200
        assert 'id="view-method" checked' in result.text
        assert 'id="tab-bearer" checked' in result.text
        assert 'id="tab-oauth" checked' not in result.text


def test_tokens_create_requires_name(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/tokens",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/x-www-form-urlencoded"},
        data={"csrf_token": csrf, "name": "", "totp": "123456"},
    )
    assert r.status_code == 200
    assert "Name is required" in r.text


def test_tokens_create_requires_totp(app_and_client):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/tokens",
        data={"csrf_token": csrf, "name": "Gemini Web", "totp": "999999"},
    )
    assert r.status_code == 200
    assert "Invalid 2FA code" in r.text


def test_tokens_create_success(app_and_client, deps):
    _, client = app_and_client
    csrf = _login(client)
    r = client.post(
        "/app/tokens",
        data={"csrf_token": csrf, "name": "Gemini Web", "totp": "123456"},
    )
    assert r.status_code == 200
    assert "New token: Gemini Web" in r.text
    assert deps.token_store.count_named("c") == 1


def test_tokens_create_enforces_cap(app_and_client, deps):
    _, client = app_and_client
    csrf = _login(client)
    for i in range(3):
        r = client.post(
            "/app/tokens",
            data={"csrf_token": csrf, "name": f"Client {i}", "totp": "123456"},
        )
        assert r.status_code == 200, f"issue {i} failed"
    # Fourth attempt should fail
    r = client.post(
        "/app/tokens",
        data={"csrf_token": csrf, "name": "Client 4", "totp": "123456"},
    )
    assert r.status_code == 200
    assert "Limit reached" in r.text or "3 active tokens" in r.text
    assert deps.token_store.count_named("c") == 3


def test_tokens_revoke_removes_token(app_and_client, deps):
    _, client = app_and_client
    csrf = _login(client)
    # Create two tokens
    client.post("/app/tokens",
                data={"csrf_token": csrf, "name": "A", "totp": "123456"})
    client.post("/app/tokens",
                data={"csrf_token": csrf, "name": "B", "totp": "123456"})
    assert deps.token_store.count_named("c") == 2

    rows = deps.token_store.list_named("c")
    prefix = rows[0].token[:12]

    r = client.post(
        "/app/tokens/revoke",
        data={"csrf_token": csrf, "token_prefix": prefix},
    )
    assert r.status_code == 303
    assert deps.token_store.count_named("c") == 1


def test_tokens_revoke_csrf_required(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.post(
        "/app/tokens/revoke",
        data={"token_prefix": "abcdef"},
    )
    assert r.status_code == 403


def test_tokens_revoke_scoped_to_client(app_and_client, deps):
    """A client cannot revoke another client's token even with the right prefix."""
    _, client = app_and_client
    csrf = _login(client)
    client.post("/app/tokens",
                data={"csrf_token": csrf, "name": "A", "totp": "123456"})

    # Craft a fake token belonging to another client
    deps.token_store._live["foreign_token_xxxxxxxxxxxx"] = "other"
    deps.token_store._named["foreign_token_xxxxxxxxxxxx"] = ("ForeignApp", 0, 1e12)

    r = client.post(
        "/app/tokens/revoke",
        data={"csrf_token": csrf, "token_prefix": "foreign_toke"},
    )
    # Route still redirects (no enumeration), but the token stays alive.
    assert r.status_code == 303
    assert deps.token_store.validate("foreign_token_xxxxxxxxxxxx") == "other"


def test_chat_page_auth_required(app_and_client):
    _, client = app_and_client
    r = client.get("/app/chat")
    assert r.status_code == 302


def test_chat_stream_remote_mode_still_routes_public_url(tmp_path, engine):
    """In remote mode the public URL is still the resolved target.

    The engine itself refuses to drive a remote turn (the SDK's
    backend-driven MCP mode is broken under our auth), but the URL
    resolution logic is independent and continues to honour the
    configured public hostname. That lets us keep remote-mode
    configuration around for a future re-enablement without changing
    the routing layer.
    """
    db = Database(tmp_path / "dashboard.db")
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=FakeTokenStore(),
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        conversations=ConversationStore(db),
        engine=engine,
        mcp_public_url="https://mcp.example/",
        mcp_mode="remote",
    )
    app = Starlette(routes=build_dashboard_routes(deps))
    client = TestClient(app, follow_redirects=False)

    csrf = _login(client)
    r = client.post("/app/api/conversations",
                    headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    content="{}")
    cid = r.json()["conversation"]["id"]
    client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": cid, "content": "ping"}),
    )
    assert engine.calls[-1].mcp_url == "https://mcp.example/mcp"
    assert engine.calls[-1].mcp_mode == "remote"


def test_gemini_engine_rejects_remote_mode():
    """GeminiChatEngine yields an ErrorEvent instead of calling the SDK."""
    import asyncio
    from beaconmcp.dashboard.chat import (
        ErrorEvent,
        GeminiChatEngine,
        TurnInput,
    )

    engine_real = GeminiChatEngine(api_key="test")
    turn = TurnInput(
        history=[], user_text="x", model="gemini-3-flash-preview",
        effort="low", bearer="b",
        mcp_url="https://mcp.example/mcp", mcp_mode="remote",
    )

    async def _drain():
        return [e async for e in engine_real.run(turn)]

    events = asyncio.run(_drain())
    assert len(events) == 1
    assert isinstance(events[0], ErrorEvent)
    assert events[0].code == "remote_mode_disabled"


def test_chat_page_renders_after_login(app_and_client):
    _, client = app_and_client
    _login(client)
    r = client.get("/app/chat")
    assert r.status_code == 200
    assert "chat-root" in r.text
    assert "gemini-3.6-flash" in r.text
    assert "gemini-3.5-flash-lite" in r.text
    assert "gemini-3.1-pro-preview" in r.text


def test_needs_confirmation_includes_run_tools():
    """Every tool that can fire arbitrary shell on a host/VM must require
    human approval -- both the SSH and the QEMU Guest Agent exec paths,
    now unified as ``ssh_run`` / ``proxmox_run``. Legacy ``*_exec_command*``
    names stay in the allow-list defensively in case an older MCP server
    is still wired up.
    """
    from beaconmcp.dashboard.chat import (
        _NEEDS_CONFIRMATION,
        _tool_call_requires_confirmation,
    )

    # Unified names: required.
    assert "ssh_run" in _NEEDS_CONFIRMATION
    assert "proxmox_run" in _NEEDS_CONFIRMATION
    # Legacy names: still guarded.
    assert "ssh_exec_command" in _NEEDS_CONFIRMATION
    assert "ssh_exec_command_async" in _NEEDS_CONFIRMATION
    assert "proxmox_exec_command" in _NEEDS_CONFIRMATION
    assert "proxmox_exec_command_async" in _NEEDS_CONFIRMATION

    # Sync + async-start (command present) must confirm on unified tools.
    assert _tool_call_requires_confirmation(
        "ssh_run", {"host": "pve1", "command": "ls"}
    )
    assert _tool_call_requires_confirmation(
        "proxmox_run", {"node": "pve1", "vmid": 101, "command": "ls"}
    )
    assert _tool_call_requires_confirmation(
        "ssh_run", {"host": "pve1", "command": "ls", "wait": False}
    )

    # Poll-only call (exec_id, no command) is read-only: no modal.
    assert not _tool_call_requires_confirmation("ssh_run", {"exec_id": "abc"})
    assert not _tool_call_requires_confirmation("proxmox_run", {"exec_id": "abc"})

    # Legacy sync tools still prompt (no poll-exempt shortcut -- they
    # always carry a ``command``).
    assert _tool_call_requires_confirmation(
        "ssh_exec_command", {"host": "pve1", "command": "ls"}
    )

    # Read-only result-fetchers and unrelated tools never confirm.
    assert "proxmox_exec_get_result" not in _NEEDS_CONFIRMATION
    assert "ssh_exec_get_result" not in _NEEDS_CONFIRMATION
    assert not _tool_call_requires_confirmation("proxmox_list_nodes", {})
    assert not _tool_call_requires_confirmation("cluster_overview", {})


def test_self_update_needs_confirmation_when_applied():
    """Applying an update is the most consequential call this server has.

    ``beaconmcp_self_update(confirm=True)`` pulls new code, reinstalls
    dependencies and restarts the service. Nothing stops an injected
    instruction from asking for it, so it must reach the modal -- while the
    ``confirm=False`` preview shape stays a plain read.
    """
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    assert _tool_call_requires_confirmation("beaconmcp_self_update", {"confirm": True})
    # (the preview shapes need the card too: the server's own dialog would
    # turn them into an apply, see test_chat_self_update_preview_needs_card)
    # Checking is read-only and must not raise a modal.
    assert not _tool_call_requires_confirmation("beaconmcp_check_update", {})


def test_vm_create_with_config_needs_confirmation():
    """A ``config`` dict on vm-create can carry code-execution keys.

    ``proxmox_vm_create`` forwards its ``config`` straight to the PVE API, so
    an injected instruction could smuggle a ``hookscript`` or raw QEMU
    ``args`` that runs code on the host. The create-with-config shape must
    reach the modal, while a bare create (an empty shell VM) stays a plain
    unattended add like clone/start.
    """
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    assert _tool_call_requires_confirmation(
        "proxmox_vm_create",
        {"node": "pve1", "vmid": 100, "config": {"hookscript": "local:snippets/x.sh"}},
    )
    # A benign config still gets the modal -- we gate on presence, not on
    # inspecting keys, mirroring the proxmox_vm_config ``updates`` treatment.
    assert _tool_call_requires_confirmation(
        "proxmox_vm_create", {"node": "pve1", "vmid": 100, "config": {"cores": 2}},
    )
    # No config -> empty shell, nothing to smuggle, no modal.
    assert not _tool_call_requires_confirmation(
        "proxmox_vm_create", {"node": "pve1", "vmid": 100},
    )
    assert not _tool_call_requires_confirmation(
        "proxmox_vm_create", {"node": "pve1", "vmid": 100, "config": None},
    )


def test_every_registered_tool_is_gated_or_deliberately_not():
    """Guard against a new tool quietly landing outside the gate.

    The list below is the reviewed set of tools that may run unattended:
    reads, and calls that only add (create/clone/start/backup). A new tool
    name showing up here means someone must decide which side it is on --
    which is exactly how ``beaconmcp_self_update`` slipped through when the
    self-update tools were added.
    """
    import pathlib
    import re

    from beaconmcp.dashboard.chat import (
        _CONFIRM_WHEN_ARG_PRESENT,
        _NEEDS_CONFIRMATION,
    )

    src_root = pathlib.Path(__file__).parent.parent / "src" / "beaconmcp"
    registered: set[str] = set()
    for path in src_root.rglob("*.py"):
        registered.update(
            re.findall(
                r"@mcp\.tool\((?:[^)]*|\s*\n(?:.*\n)*?\s*)\)\s*\n\s*(?:async )?def (\w+)",
                path.read_text(),
            )
        )
    assert "ssh_run" in registered, "tool discovery regex stopped matching"

    ungated_by_design = {
        "beaconmcp_check_update",
        "bmc_get_event_log", "bmc_health_status", "bmc_list_devices",
        "bmc_power_on", "bmc_power_status", "bmc_server_info",
        "cluster_health", "cluster_overview", "cluster_overview_interactive",
        "proxmox_backup_create", "proxmox_backup_list",
        "proxmox_get_logs", "proxmox_get_tasks", "proxmox_task_status",
        "proxmox_list_nodes", "proxmox_list_transfers", "proxmox_list_vms",
        "proxmox_logs_panel", "proxmox_network_config", "proxmox_node_status",
        "proxmox_read_file", "proxmox_snapshot_create", "proxmox_snapshot_list",
        "proxmox_storage_status", "proxmox_vm_clone",
        "proxmox_vm_panel", "proxmox_vm_start", "proxmox_vm_status",
        "security_end_session", "ssh_list_sessions", "vm_find",
    }
    gated = set(_NEEDS_CONFIRMATION) | set(_CONFIRM_WHEN_ARG_PRESENT)
    unclassified = registered - gated - ungated_by_design
    assert not unclassified, (
        "new tool(s) outside the confirmation gate; decide and list them: "
        f"{sorted(unclassified)}"
    )


def test_clone_and_backup_create_need_confirmation():
    # Both mutate the cluster (new guest, storage writes) with no undo, yet
    # ran without a modal while vm_create was gated.
    from beaconmcp.dashboard.chat import _NEEDS_CONFIRMATION

    assert "proxmox_vm_clone" in _NEEDS_CONFIRMATION
    assert "proxmox_backup_create" in _NEEDS_CONFIRMATION


def test_snapshot_create_with_vmstate_needs_confirmation():
    """``vmstate=true`` dumps the whole guest RAM onto the storage pool.

    An agent loop can fill the pool that way, so a snapshot that carries
    ``vmstate`` must reach the modal, while a plain snapshot (no ``vmstate``
    or ``vmstate=False``) stays ungated.
    """
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    assert _tool_call_requires_confirmation(
        "proxmox_snapshot_create", {"vmid": 201, "vmstate": True}
    )
    assert not _tool_call_requires_confirmation(
        "proxmox_snapshot_create", {"vmid": 201, "vmstate": False}
    )
    assert not _tool_call_requires_confirmation("proxmox_snapshot_create", {})


@pytest.fixture
def server_confirm_tools():
    """Set the server-side confirm list for one test, restore the default after."""
    from beaconmcp import confirm

    yield confirm.set_active_tools
    confirm.set_active_tools(None)


def test_chat_card_follows_server_confirm_tools(server_confirm_tools):
    """A tool the operator adds to ``confirm_tools`` needs the card too.

    The dashboard session accepts the server's own dialog, which is only safe
    if the chat already asked the human whatever the server would ask.
    """
    from beaconmcp.dashboard.chat import _NEEDS_CONFIRMATION, _tool_call_requires_confirmation

    assert "proxmox_vm_start" not in _NEEDS_CONFIRMATION
    assert not _tool_call_requires_confirmation("proxmox_vm_start", {"vmid": 1})
    server_confirm_tools(["proxmox_vm_start"])
    assert _tool_call_requires_confirmation("proxmox_vm_start", {"vmid": 1})


def test_chat_undeclared_dry_run_does_not_bypass_server_rule(server_confirm_tools):
    """``dry_run`` is dropped by pydantic on tools that do not declare it."""
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    server_confirm_tools(["proxmox_vm_start", "proxmox_snapshot_delete"])
    assert _tool_call_requires_confirmation("proxmox_vm_start", {"vmid": 1, "dry_run": True})
    # a tool that really implements dry_run still skips the card
    assert not _tool_call_requires_confirmation(
        "proxmox_snapshot_delete", {"vmid": 1, "snapname": "s", "dry_run": True},
    )


def test_chat_card_for_sensitive_guest_config():
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    args = {"node": "n", "vmid": 101, "updates": {"mp1": "local:102/vm-102-disk-9.raw,mp=/m"}}
    assert _tool_call_requires_confirmation("proxmox_vm_config", args)


def test_chat_self_update_preview_needs_card():
    """The server dialog turns a preview into an apply, so the preview needs the card."""
    from beaconmcp.dashboard.chat import _tool_call_requires_confirmation

    assert _tool_call_requires_confirmation("beaconmcp_self_update", {"confirm": False})
    assert _tool_call_requires_confirmation("beaconmcp_self_update", {})


@pytest.mark.parametrize("value", ["false", 1, None, [], {}])
def test_confirm_endpoint_requires_json_boolean(app_and_client, value):
    _, client = app_and_client
    csrf = _login(client)
    response = client.post(
        "/app/api/chat/confirm",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        json={"call_id": "test", "approve": value},
    )
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_confirmation_ids_are_unique_and_session_scoped():
    store = ConfirmationStore()
    a, af = store.create(session_id="test-a")
    b, bf = store.create(session_id="test-a")
    c, cf = store.create(session_id="test-b")
    assert len({a, b, c}) == 3
    assert not store.resolve(call_id=c, session_id="test-a", approved=True)
    store.cancel(c, session_id="test-a")
    assert not cf.done()
    assert store.resolve(call_id=b, session_id="test-a", approved=True)
    assert await bf is True
    assert not af.done()
    assert not store.resolve(call_id=b, session_id="test-a", approved=False)
    store.cancel(a, session_id="test-a")
    assert af.cancelled()
    assert store.resolve(call_id=c, session_id="test-b", approved=False)
    assert await cf is False
    assert not store.pending_for("test-a")


@pytest.mark.parametrize("change", ["arguments", "signout", "revocation", "none"])
def test_confirmation_rechecks_the_request_after_waiting(app_and_client, deps, engine, change):
    import asyncio

    _, client = app_and_client
    csrf = _login(client)
    conv_id = client.post(
        "/app/api/conversations", headers={"X-CSRF-Token": csrf}, json={},
    ).json()["conversation"]["id"]
    received = []

    async def run(turn):
        session = deps.session_store.list_for_client("c")[0]
        req = ToolConfirmRequired("demo", "proxmox_vm_stop", {"node": "lab", "vmid": 100})
        yield req
        decision = asyncio.create_task(turn.confirm_tool(req))
        await asyncio.sleep(0)
        call_id, = deps.confirmations.pending_for(session.session_id)
        if change == "arguments":
            req.args["vmid"] = 101
        elif change == "signout":
            deps.session_store.delete(session.session_id)
        elif change == "revocation":
            deps.token_store.revoke(turn.bearer)
        assert deps.confirmations.resolve(call_id=call_id, session_id=session.session_id, approved=True)
        received.append(await decision)

    engine.run = run
    response = client.post(
        "/app/api/chat/stream", headers={"X-CSRF-Token": csrf},
        json={"conversation_id": conv_id, "content": "stop guest 100"},
    )
    assert response.status_code == 200
    assert received == [change == "none"]
    assert not any(name == "error" for name, _ in _parse_sse(response.text))


def test_sse_error_does_not_expose_exception_details(app_and_client, engine):
    async def broken(turn):
        raise RuntimeError("private detail")
        yield

    engine.run = broken
    _, client = app_and_client
    csrf = _login(client)
    headers = {"X-CSRF-Token": csrf}
    conv = client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]
    reply = client.post("/app/api/chat/stream", headers=headers,
                        json={"conversation_id": conv["id"], "content": "fixture"})
    assert "private detail" not in reply.text
    assert any(name == "error" for name, _ in _parse_sse(reply.text))


def test_confirmation_describes_target_and_expires_without_a_decision(app_and_client, engine, deps, monkeypatch):
    from beaconmcp.dashboard import confirmations

    monkeypatch.setattr(confirmations, "APPROVAL_TTL", 0.02, raising=False)
    _, client = app_and_client
    csrf = _login(client)
    headers = {"X-CSRF-Token": csrf}
    conv = client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]

    async def run(turn):
        request = ToolConfirmRequired("tc", "proxmox_vm_restart", {"node": "lab", "vmid": 120})
        yield request
        assert not await turn.confirm_tool(request)
        yield ToolCallEnd("tc", request.decision, "fixture", 20)

    engine.run = run
    reply = client.post("/app/api/chat/stream", headers=headers,
                        json={"conversation_id": conv["id"], "content": "test"})
    events = dict(_parse_sse(reply.text))
    prompt = events["tool_confirm_required"]
    assert "lab" in prompt["question"] and "120" in prompt["question"]
    assert prompt["expires_in"] == 0.02
    assert events["tool_result"]["status"] == "expired"
    assert not deps.confirmations.pending_for(deps.session_store.list_for_client("c")[0].session_id)


@pytest.mark.parametrize("overrides", [
    {"content": 7}, {"content": "x" * 32769}, {"content": ["hello"]},
    {"allow_search": "false"}, {"effort": "ULTRA"}, {"model": "unknown"},
])
def test_bad_stream_parameters_do_not_create_messages(app_and_client, deps, engine, overrides):
    _, client = app_and_client
    headers = {"X-CSRF-Token": _login(client)}
    cid = client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]["id"]
    response = client.post("/app/api/chat/stream", headers=headers, json={
        "conversation_id": cid, "content": "hello", **overrides,
    })
    assert response.status_code == 400
    assert not engine.calls and not deps.conversations.list_messages(cid)


def test_failed_stream_remains_interrupted_in_history(app_and_client, deps, engine):
    _, client = app_and_client
    headers = {"X-CSRF-Token": _login(client)}
    cid = client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]["id"]
    engine.script = FakeScript(
        events=[TextDelta(text="Starting…"), ErrorEvent("failure", "Interrupted.")],
        title_text="Misleading title",
    )
    response = client.post("/app/api/chat/stream", headers=headers, json={
        "conversation_id": cid, "content": "hi", "allow_search": True,
    })
    events = dict(_parse_sse(response.text))
    assert events["done"]["status"] == "error"
    assert engine.calls[0].allow_search
    assert "title_updated" not in events
    history = client.get(f"/app/api/conversations/{cid}").json()["messages"]
    assert history[-1]["status"] == "error"
    assert history[-1]["content"] == "Starting…"


def test_second_connection_cannot_start_a_parallel_turn_or_delete_the_first(app_and_client, deps, tmp_path):
    _, client = app_and_client
    headers = {"X-CSRF-Token": _login(client)}
    ids = [client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]["id"]
           for _ in range(2)]
    other = ConversationStore(Database(tmp_path / "dashboard.db"))
    with other.turn("c", ids[0]) as ticket:
        assert ticket
        response = client.post("/app/api/chat/stream", headers=headers, json={
            "conversation_id": ids[1], "content": "hi",
        })
        assert dict(_parse_sse(response.text))["error"]["code"] == "turn_in_progress"
        assert not deps.conversations.list_messages(ids[1])
        assert client.delete(f"/app/api/conversations/{ids[0]}", headers=headers).status_code == 409
        with other.turn("different", "other") as own:
            assert own
    assert client.delete(f"/app/api/conversations/{ids[0]}", headers=headers).status_code == 204


def test_timed_out_stream_cannot_resume_after_another_turn_starts(tmp_path, monkeypatch):
    store = ConversationStore(Database(tmp_path / "lease.db"))
    t0 = time.time()
    with store.turn("c", "one") as first:
        assert store.renew_turn("c", first)
        monkeypatch.setattr(time, "time", lambda: t0 + 7200)
        with store.turn("c", "two") as second:
            assert second and first != second
            assert not store.renew_turn("c", first)
            assert store.renew_turn("c", second)


def test_pending_task_can_be_resumed_from_stream_and_history(app_and_client, engine, deps):
    _, client = app_and_client
    task = {"node": "lab", "upid": "UPID:lab:00001234:00000001:640B77FA:qmstart:201:ops@pve!api:"}
    engine.script = FakeScript(events=[
        ToolCallStart(id="op", name="proxmox_vm_start", args={"node": "lab", "vmid": 201}),
        ToolCallEnd(id="op", status="pending", preview="submitted", duration_ms=11, task=task),
    ])
    headers = {"X-CSRF-Token": _login(client)}
    cid = client.post("/app/api/conversations", headers=headers, json={}).json()["conversation"]["id"]
    response = client.post(
        "/app/api/chat/stream", headers=headers, json={"conversation_id": cid, "content": "start"},
    )
    assert dict(_parse_sse(response.text))["tool_result"]["task"] == task
    assistant = deps.conversations.list_messages(cid)[1]
    assert assistant.tool_calls[0].task == task


def test_unknown_history_never_becomes_a_completed_task():
    from beaconmcp.dashboard.conversations import _decode_tool_calls

    for raw in ["null", "0", "false", "{}", "[null]"]:
        assert not _decode_tool_calls(raw)
    incomplete = _decode_tool_calls('[{"name":"incomplete","id":"op","task":{"node":"lab","upid":"?"}}]')
    assert incomplete[0].status == "unknown"
    assert incomplete[0].task is None
