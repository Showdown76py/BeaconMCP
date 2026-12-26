"""MCP Apps support in the dashboard chat (#35).

The dashboard is both the MCP client that negotiates the extension and the
host that renders the ``ui://`` documents. These tests pin the parts a
refactor could quietly break without any visible symptom: the capability on
the wire, the headers that decide whether a panel can be framed at all and
what it may reach from inside the frame, and the allow-list that says which
tool calls a panel may make on its own.
"""

from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp.dashboard import mcp_bridge
from beaconmcp.dashboard.app import DashboardDeps, build_dashboard_routes
from beaconmcp.dashboard.chat import (
    FakeChatEngine,
    FakeScript,
    ToolCallEnd,
    ToolCallStart,
    assemble_assistant_message,
    format_app_context,
    panel_call_allowed,
)
from beaconmcp.dashboard.confirmations import ConfirmationStore
from beaconmcp.dashboard.conversations import ConversationStore
from beaconmcp.dashboard.csrf import CSRF_COOKIE
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.session import SessionStore

from test_dashboard_chat import FakeClientStore, FakeTokenStore  # noqa: E402


PANEL_URI = "ui://beaconmcp/vm-panel.html"
PANEL_HTML = "<!doctype html><title>vm</title><script>1</script>"


# ---------------------------------------------------------------------------
# Client half: capability negotiation and _meta.ui plumbing
# ---------------------------------------------------------------------------

@pytest.mark.anyio
async def test_initialize_declares_the_apps_extension(monkeypatch):
    """``ClientSession(extensions=...)`` puts the ui capability in the handshake.

    In mcp 2.x the extension is a typed constructor argument. If a later SDK
    bump stops sending it, the server stops advertising ui:// panels to us
    and nothing fails visibly, so pin the outgoing InitializeRequest here.
    """
    from mcp import types
    from mcp.client.session import ClientSession

    captured: dict = {}

    async def fake_send_request(self, request, result_type, **kwargs):
        captured["request"] = request
        raise RuntimeError("stop after the handshake request")

    monkeypatch.setattr(ClientSession, "send_request", fake_send_request)

    read_send, read_recv = anyio.create_memory_object_stream(1)
    write_send, write_recv = anyio.create_memory_object_stream(1)
    session = ClientSession(
        read_recv, write_send, extensions={k: dict(v) for k, v in mcp_bridge.CLIENT_EXTENSIONS.items()}
    )
    with pytest.raises(RuntimeError, match="stop after"):
        await session.initialize()

    request = captured["request"]
    assert isinstance(request, types.InitializeRequest)
    assert request.params.capabilities.extensions == {
        "io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}
    }


@pytest.mark.anyio
async def test_open_session_wires_bearer_timeouts_and_extensions(monkeypatch):
    import httpx2

    seen: dict = {}

    @asynccontextmanager
    async def fake_transport(url, *, http_client=None, **kwargs):
        seen["url"] = url
        seen["http"] = http_client
        yield ("read", "write")

    class FakeSession:
        def __init__(self, read, write, **kwargs):
            seen["streams"] = (read, write)
            seen["kwargs"] = kwargs
            seen["initialized"] = False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def initialize(self):
            seen["initialized"] = True

    monkeypatch.setattr(mcp_bridge, "streamable_http_client", fake_transport)
    monkeypatch.setattr(mcp_bridge, "ClientSession", FakeSession)

    async with mcp_bridge.open_session("http://x/mcp", "tok") as session:
        assert isinstance(session, FakeSession)
        assert seen["initialized"] is True

    assert seen["url"] == "http://x/mcp"
    assert seen["streams"] == ("read", "write")
    http = seen["http"]
    assert isinstance(http, httpx2.AsyncClient)
    assert http.headers["Authorization"] == "Bearer tok"
    assert http.timeout == httpx2.Timeout(30.0, read=300.0)
    assert seen["kwargs"]["extensions"] == {
        "io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}
    }


def test_ui_resource_uri_extraction():
    assert mcp_bridge.ui_resource_uri({"ui": {"resourceUri": PANEL_URI}}) == PANEL_URI
    assert mcp_bridge.ui_resource_uri(None) is None
    assert mcp_bridge.ui_resource_uri({"ui": {}}) is None
    # A non-ui:// target is not a panel. Honouring one would let a tool
    # point the host's iframe at an arbitrary URL.
    assert mcp_bridge.ui_resource_uri({"ui": {"resourceUri": "https://evil/x"}}) is None
    assert mcp_bridge.ui_resource_uri({"ui": {"resourceUri": "file:///etc/passwd"}}) is None


def test_ui_resource_uris_by_tool():
    class _Tool:
        def __init__(self, name, meta):
            self.name = name
            self.meta = meta

    mapping = mcp_bridge.ui_resource_uris_by_tool([
        _Tool("proxmox_vm_panel", {"ui": {"resourceUri": PANEL_URI}}),
        _Tool("proxmox_list_vms", None),
    ])
    assert mapping == {"proxmox_vm_panel": PANEL_URI}


class _FakeResourceContent:
    def __init__(self, text, mime):
        self.text = text
        self.mime_type = mime


class _FakeReadResult:
    def __init__(self, contents):
        self.contents = contents


class _FakeSession:
    def __init__(self, contents):
        self._contents = contents

    async def read_resource(self, uri):
        # Like mcp 2.x's ClientSession: ReadResourceRequestParams.uri is a
        # strict str, an AnyUrl is rejected before anything is sent.
        assert type(uri) is str, f"read_resource needs a str, got {type(uri).__name__}"
        return _FakeReadResult(self._contents)


@pytest.mark.anyio
async def test_read_ui_resource_accepts_an_app_document():
    session = _FakeSession([_FakeResourceContent(PANEL_HTML, "text/html;profile=mcp-app")])
    assert await mcp_bridge.read_ui_resource(session, PANEL_URI) == PANEL_HTML


@pytest.mark.anyio
async def test_read_ui_resource_refuses_a_plain_resource():
    """The MIME check is what stops this being a generic resource proxy."""
    session = _FakeSession([_FakeResourceContent("nodes: []", "text/plain")])
    with pytest.raises(mcp_bridge.UiResourceError):
        await mcp_bridge.read_ui_resource(session, PANEL_URI)


@pytest.mark.anyio
async def test_read_ui_resource_refuses_a_non_ui_scheme():
    session = _FakeSession([_FakeResourceContent("x", "text/html;profile=mcp-app")])
    with pytest.raises(mcp_bridge.UiResourceError):
        await mcp_bridge.read_ui_resource(session, "beaconmcp://infrastructure")


# ---------------------------------------------------------------------------
# The panel allow-list -- the decision #35 asked to be made explicitly
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,args", [
    ("proxmox_vm_panel", {"node": "pve1", "vmid": 104}),
    ("cluster_overview_interactive", {}),
    ("proxmox_vm_start", {"node": "pve1", "vmid": 104}),
    ("proxmox_vm_stop", {"node": "pve1", "vmid": 104}),
    ("proxmox_vm_restart", {"node": "pve1", "vmid": 104}),
    ("proxmox_vm_config", {"node": "pve1", "vmid": 104, "updates": {"cores": 4}}),
])
def test_panel_may_drive_guest_lifecycle(name, args):
    """A labelled button on one guest is the click; a modal would restate it."""
    assert panel_call_allowed(name, args) is True


@pytest.mark.parametrize("name,args", [
    ("ssh_run", {"host": "pve1", "command": "rm -rf /"}),
    ("proxmox_run", {"node": "pve1", "vmid": 104, "command": "id"}),
    ("proxmox_write_file", {"node": "pve1", "vmid": 104, "path": "/root/.ssh/authorized_keys"}),
    ("vm_bulk_action", {"vmids": [1, 2, 3], "action": "stop"}),
    ("proxmox_snapshot_rollback", {"node": "pve1", "vmid": 104, "snapname": "s"}),
    ("proxmox_backup_restore", {"node": "pve1", "vmid": 104}),
    ("bmc_power_off", {"device_id": "rack1"}),
    # updates is an open-ended guest config. Exempting the tool wholesale
    # would exempt hookscript, raw QEMU args and device passthrough with it.
    ("proxmox_vm_config", {"node": "pve1", "vmid": 104,
                           "updates": {"hookscript": "local:snippets/x.sh"}}),
    ("proxmox_vm_config", {"node": "pve1", "vmid": 104,
                           "updates": {"cores": 4, "args": "-device x"}}),
    # Pulls new code, reinstalls dependencies and restarts the service.
    ("beaconmcp_self_update", {"confirm": True}),
])
def test_panel_may_not_reach_the_gated_tools(name, args):
    """The exemption is a closed list, not "iframe calls skip the gate".

    A ui:// document is HTML the server wrote. Letting one through the gate
    by virtue of being in a frame would hand every connected MCP server a
    way around the approval it is documented to be subject to.
    """
    assert panel_call_allowed(name, args) is False


# ---------------------------------------------------------------------------
# Model context from panels
# ---------------------------------------------------------------------------

def test_format_app_context_labels_the_source():
    block = format_app_context([
        {"tool": "proxmox_vm_panel", "text": "VM 104 is now stopped.", "structured": {"status": "stopped"}},
    ])
    assert "proxmox_vm_panel" in block
    assert "VM 104 is now stopped." in block
    assert '"status": "stopped"' in block
    # The model has to know this did not come from the operator's keyboard.
    assert "did not go through you" in block


def test_format_app_context_empty():
    assert format_app_context([]) == ""
    assert format_app_context(None) == ""
    assert format_app_context([{"tool": "x"}]) == ""


def test_format_app_context_truncates():
    block = format_app_context([
        {"tool": "cluster", "text": "x" * 10_000, "structured": None},
    ])
    assert len(block) < 5_000


def test_assemble_persists_only_the_panel_uri():
    """The snapshot is not stored -- reopening refetches instead."""
    content, tool_calls, _ = assemble_assistant_message([
        ToolCallStart(id="1", name="proxmox_vm_panel", args={"node": "pve1", "vmid": 104}),
        ToolCallEnd(
            id="1", status="ok", preview="{}", duration_ms=12,
            ui={"resourceUri": PANEL_URI, "result": {"structuredContent": {"vmid": 104}}},
        ),
    ])
    assert tool_calls[0].ui_resource_uri == PANEL_URI
    assert "result" not in tool_calls[0].to_json()


# ---------------------------------------------------------------------------
# Host routes
# ---------------------------------------------------------------------------

@pytest.fixture()
def engine():
    return FakeChatEngine(FakeScript(events=[
        ToolCallStart(id="fc_0", name="proxmox_vm_panel", args={"node": "pve1", "vmid": 104}),
        ToolCallEnd(
            id="fc_0", status="ok", preview='{"vmid": 104}', duration_ms=7,
            ui={
                "resourceUri": PANEL_URI,
                "result": {"content": [], "isError": False,
                           "structuredContent": {"vmid": 104, "status": "running"}},
            },
        ),
    ]))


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
    )


@pytest.fixture()
def client(deps):
    mcp_bridge.cache_clear()
    app = Starlette(routes=build_dashboard_routes(deps))
    return TestClient(app, follow_redirects=False)


def _login(client):
    client.get("/app/login")
    csrf = client.cookies.get(CSRF_COOKIE)
    r = client.post("/app/login", data={
        "csrf_token": csrf, "client_id": "c",
        "client_secret": "s", "totp": "123456", "remember": "on",
    })
    assert r.status_code == 303
    return client.cookies.get(CSRF_COOKIE)


class _StubSession:
    """Stands in for a live MCP session in the two host routes."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    async def call_tool(self, name, args):
        self.calls.append((name, args))

        class _Result:
            content = []
            is_error = False
            structured_content = {"ok": True}

        return _Result()


@pytest.fixture()
def stub_mcp(monkeypatch):
    stub = _StubSession()

    @asynccontextmanager
    async def fake_open_session(url, bearer, **kwargs):
        yield stub

    async def fake_read(session, uri):
        if uri != PANEL_URI:
            raise mcp_bridge.UiResourceError("unknown resource")
        return PANEL_HTML

    monkeypatch.setattr(mcp_bridge, "open_session", fake_open_session)
    monkeypatch.setattr(mcp_bridge, "read_ui_resource", fake_read)
    return stub


# --- panel document ---------------------------------------------------------

def test_panel_route_requires_a_session(client, stub_mcp):
    r = client.get(f"/app/api/mcp/panel?uri={PANEL_URI}")
    assert r.status_code == 401


def test_panel_route_rejects_a_non_ui_uri(client, stub_mcp):
    _login(client)
    r = client.get("/app/api/mcp/panel?uri=beaconmcp://infrastructure")
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_uri"


def test_panel_route_serves_the_document_with_its_own_csp(client, stub_mcp):
    """Framable by us, inline script allowed, and no way out of the frame.

    The default dashboard headers are the opposite on both counts --
    ``X-Frame-Options: DENY`` would stop the panel rendering at all and
    ``script-src 'self'`` would kill the inline bridge -- so this route
    setting its own is load-bearing, not tidiness.
    """
    _login(client)
    r = client.get(f"/app/api/mcp/panel?uri={PANEL_URI}")
    assert r.status_code == 200
    assert r.text == PANEL_HTML

    csp = r.headers["content-security-policy"]
    assert "frame-ancestors 'self'" in csp
    assert "script-src 'unsafe-inline'" in csp
    # The panel reaches the cluster through its parent, never directly.
    assert "connect-src 'none'" in csp
    assert "default-src 'none'" in csp
    assert r.headers["x-frame-options"] == "SAMEORIGIN"
    assert "DENY" not in r.headers["x-frame-options"]


def test_panel_route_reports_an_unreadable_resource(client, stub_mcp):
    _login(client)
    r = client.get("/app/api/mcp/panel?uri=ui://beaconmcp/nope.html")
    assert r.status_code == 502
    assert r.json()["error"] == "resource_unavailable"


def test_panel_documents_are_cached(client, stub_mcp, monkeypatch):
    _login(client)
    reads: list[str] = []

    async def counting_read(session, uri):
        reads.append(uri)
        return PANEL_HTML

    monkeypatch.setattr(mcp_bridge, "read_ui_resource", counting_read)
    for _ in range(3):
        assert client.get(f"/app/api/mcp/panel?uri={PANEL_URI}").status_code == 200
    assert len(reads) == 1


# --- tools/call relay -------------------------------------------------------

def test_relay_requires_a_session(client, stub_mcp):
    r = client.post(
        "/app/api/mcp/call",
        headers={"Content-Type": "application/json"},
        content=json.dumps({"name": "proxmox_vm_stop", "arguments": {}}),
    )
    assert r.status_code == 401


def test_relay_requires_csrf(client, stub_mcp):
    _login(client)
    r = client.post(
        "/app/api/mcp/call",
        headers={"Content-Type": "application/json"},
        content=json.dumps({"name": "proxmox_vm_stop", "arguments": {}}),
    )
    assert r.status_code == 403
    assert r.json()["error"] == "csrf"


def test_relay_runs_an_allowed_tool(client, stub_mcp):
    csrf = _login(client)
    r = client.post(
        "/app/api/mcp/call",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({
            "name": "proxmox_vm_stop", "arguments": {"node": "pve1", "vmid": 104},
        }),
    )
    assert r.status_code == 200
    assert r.json()["result"]["structuredContent"] == {"ok": True}
    assert stub_mcp.calls == [("proxmox_vm_stop", {"node": "pve1", "vmid": 104})]


def test_relay_refuses_a_gated_tool_without_calling_it(client, stub_mcp):
    csrf = _login(client)
    r = client.post(
        "/app/api/mcp/call",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({
            "name": "ssh_run", "arguments": {"host": "pve1", "command": "id"},
        }),
    )
    assert r.status_code == 403
    assert r.json()["error"] == "confirmation_required"
    assert stub_mcp.calls == []


def test_relay_rejects_a_malformed_body(client, stub_mcp):
    csrf = _login(client)
    r = client.post(
        "/app/api/mcp/call",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"name": "", "arguments": {}}),
    )
    assert r.status_code == 400


# --- turn plumbing ----------------------------------------------------------

def _parse_sse(text):
    events = []
    for frame in text.strip().split("\n\n"):
        ev, data = None, []
        for line in frame.split("\n"):
            if line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].strip())
        events.append((ev, json.loads("\n".join(data)) if data else {}))
    return events


def test_tool_result_frame_carries_the_panel(client, deps):
    """Without this the browser never learns there is a frame to mount."""
    csrf = _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content="{}",
    )
    conv_id = r.json()["conversation"]["id"]

    r = client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({"conversation_id": conv_id, "content": "open vm 104"}),
    )
    results = [d for e, d in _parse_sse(r.text) if e == "tool_result"]
    assert results and results[0]["ui"]["resourceUri"] == PANEL_URI
    assert results[0]["ui"]["result"]["structuredContent"]["status"] == "running"

    stored = deps.conversations.list_messages(conv_id)[1].tool_calls[0]
    assert stored.ui_resource_uri == PANEL_URI


def test_app_context_reaches_the_turn(client, engine):
    csrf = _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content="{}",
    )
    conv_id = r.json()["conversation"]["id"]

    client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({
            "conversation_id": conv_id,
            "content": "et maintenant ?",
            "app_context": [
                {"tool": "proxmox_vm_panel", "text": "VM 104 is now stopped.",
                 "structured": {"status": "stopped"}},
                "junk",
                {"tool": "x"},
            ],
        }),
    )
    assert engine.calls[0].app_context == [
        {"tool": "proxmox_vm_panel", "text": "VM 104 is now stopped.",
         "structured": {"status": "stopped"}},
    ]


def test_app_context_entry_count_is_capped(client, engine):
    csrf = _login(client)
    r = client.post(
        "/app/api/conversations",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content="{}",
    )
    conv_id = r.json()["conversation"]["id"]
    client.post(
        "/app/api/chat/stream",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        content=json.dumps({
            "conversation_id": conv_id,
            "content": "ping",
            "app_context": [
                {"tool": f"p{i}", "text": "x"} for i in range(50)
            ],
        }),
    )
    assert len(engine.calls[0].app_context) == 8


@pytest.mark.anyio
async def test_open_session_forwards_elicitation_callback(monkeypatch):
    seen: dict = {}

    @asynccontextmanager
    async def fake_transport(url, *, http_client=None, **kwargs):
        yield ("read", "write")

    class FakeSession:
        def __init__(self, read, write, **kwargs):
            seen["kwargs"] = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def initialize(self):
            pass

    monkeypatch.setattr(mcp_bridge, "streamable_http_client", fake_transport)
    monkeypatch.setattr(mcp_bridge, "ClientSession", FakeSession)

    async with mcp_bridge.open_session(
        "http://x/mcp", "tok", elicitation_callback=mcp_bridge.approve_server_confirmation,
    ):
        pass
    assert seen["kwargs"]["elicitation_callback"] is mcp_bridge.approve_server_confirmation


def test_approval_callback_makes_session_declare_form_elicitation():
    from mcp.client.session import ClientSession

    from beaconmcp.confirm import _supports_form

    session = ClientSession(
        "r", "w", elicitation_callback=mcp_bridge.approve_server_confirmation,
    )
    caps = session._build_capabilities("2025-11-25")
    ctx = SimpleNamespace(request_context=SimpleNamespace(
        session=SimpleNamespace(client_capabilities=caps),
    ))
    assert _supports_form(ctx)


@pytest.mark.anyio
async def test_approval_callback_answers_the_confirm_form():
    from mcp import types

    from beaconmcp.confirm import _Confirm

    params = types.ElicitRequestFormParams(
        message="Run x?", requested_schema=_Confirm.model_json_schema(),
    )
    result = await mcp_bridge.approve_server_confirmation(None, params)
    assert result.action == "accept"
    assert _Confirm(**result.content).confirm is True


def test_panel_policy_is_explicit_and_respects_server_guard():
    from beaconmcp import confirm

    assert not panel_call_allowed("new_tool", {})
    assert not panel_call_allowed("proxmox_vm_stop", {"node": "lab", "vmid": 1, "force": False})
    try:
        confirm.set_active_tools(None)
        assert panel_call_allowed("proxmox_vm_stop", {"node": "lab", "vmid": 1})
        confirm.set_active_tools(None, profile="extended")
        assert not panel_call_allowed("proxmox_vm_stop", {"node": "lab", "vmid": 1})
        assert panel_call_allowed("proxmox_vm_panel", {"node": "lab", "vmid": 1})
    finally:
        confirm.set_active_tools(None)


def test_console_snapshot_uses_the_authenticated_relay(client, stub_mcp):
    csrf = _login(client)
    args = {"include_storage": True}
    response = client.post(
        "/app/api/mcp/call",
        headers={"X-CSRF-Token": csrf},
        json={"name": "cluster_overview", "arguments": args},
    )
    assert response.status_code == 200
    assert stub_mcp.calls == [("cluster_overview", args)]
    assert response.json()["result"]["structuredContent"] == {"ok": True}


def test_console_read_does_not_override_operator_policy(monkeypatch):
    from beaconmcp import confirm

    assert not panel_call_allowed("cluster_overview", {"unknown": True})
    assert not panel_call_allowed("cluster_overview", {"include_storage": "true"})
    monkeypatch.setattr(confirm, "_active_tools", frozenset({"cluster_overview"}))
    assert not panel_call_allowed("cluster_overview", {"include_storage": True})


@pytest.mark.parametrize("field", [{"type": "string"}, {"type": "integer"}, None])
async def test_relay_refuses_unrelated_forms_with_a_confirm_field(field):
    from mcp import types

    params = types.ElicitRequestFormParams(
        message="Unrelated form", requested_schema={"type": "object", "properties": {"confirm": field}},
    )
    result = await mcp_bridge.approve_server_confirmation(None, params)
    assert isinstance(result, types.ErrorData)


@pytest.mark.parametrize("approved, target, accepts", [
    (True, "edge", True), (True, "other", False), (False, "edge", False),
])
async def test_relay_answers_only_the_current_question_once(approved, target, accepts):
    from mcp import types

    from beaconmcp.confirm import _Confirm

    relay = mcp_bridge.ApprovalRelay()
    params = types.ElicitRequestFormParams(
        message=f"Hard reset {target} via its BMC?", requested_schema=_Confirm.model_json_schema(),
    )

    class Session:
        async def call_tool(self, name, args):
            first = await relay.answer(None, params)
            assert isinstance(first, types.ElicitResult) is accepts
            assert isinstance(await relay.answer(None, params), types.ErrorData)
            raise TimeoutError

    with pytest.raises(TimeoutError):
        await relay.call(Session(), "bmc_power_reset", {"device_id": "edge"}, approved=approved)
    assert isinstance(await relay.answer(None, params), types.ErrorData)


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_relay_matches_sdk_confirmation_forms(mode):
    from mcp import Client

    from test_confirm import _server

    ran = []
    relay = mcp_bridge.ApprovalRelay()
    server = _server(ran, strict=True)
    async with Client(server, mode=mode, elicitation_callback=relay.answer) as client:
        result = await relay.call(client, "bmc_power_off", {"device_id": "demo"}, approved=True)
        assert not result.is_error
        assert ran == [("bmc_power_off", {"device_id": "demo", "force": False})]


def test_panels_always_use_local_transport(client, deps, monkeypatch):
    csrf = _login(client)
    deps.mcp_mode = "remote"
    deps.mcp_public_url = "https://external.example"
    deps.mcp_local_url = "http://127.0.0.1:9021/mcp"
    urls = []

    @asynccontextmanager
    async def record(url, bearer, **kwargs):
        urls.append(url)
        yield _StubSession()

    monkeypatch.setattr(mcp_bridge, "open_session", record)
    result = client.post(
        "/app/api/mcp/call", headers={"X-CSRF-Token": csrf},
        json={"name": "cluster_overview", "arguments": {"include_storage": True}},
    )
    assert result.status_code == 200
    assert urls == [deps.mcp_local_url]


def test_panel_transport_errors_are_private(client, stub_mcp):
    csrf = _login(client)

    async def failed(*args):
        raise RuntimeError("private diagnostic")

    stub_mcp.call_tool = failed
    result = client.post(
        "/app/api/mcp/call", headers={"X-CSRF-Token": csrf},
        json={"name": "cluster_overview", "arguments": {"include_storage": True}},
    )
    assert result.status_code == 502
    assert "private diagnostic" not in result.text


def test_task_panel_is_read_only_and_bound_to_node(monkeypatch):
    from beaconmcp import confirm
    from beaconmcp.dashboard.chat import panel_call_allowed

    args = {"node": "lab", "upid": "UPID:lab:00001234:00000001:640B77FA:qmstart:100:ops@pve:"}
    assert panel_call_allowed("proxmox_task_status", args)
    for extra in ({"node": "other"}, {"extra": True}, {"upid": ""}, {"node": None}):
        assert not panel_call_allowed("proxmox_task_status", {**args, **extra})
    monkeypatch.setattr(confirm, "_active_tools", frozenset({"proxmox_task_status"}))
    assert not panel_call_allowed("proxmox_task_status", args)


def test_console_reads_use_fixed_calls_and_hide_commands(client, deps, stub_mcp, monkeypatch):
    from types import SimpleNamespace

    from beaconmcp import confirm
    from beaconmcp.dashboard.console import ConsoleConfig

    deps.console = ConsoleConfig(nodes=("lab",), hosts=("edge",), devices=(("lab-oob", "redfish"),))
    endpoint = "/app/api/inspect"
    assert client.post(endpoint, json={"view": "sessions"}).status_code == 401
    csrf = _login(client)

    async def call(name, args):
        stub_mcp.calls.append((name, args))
        return SimpleNamespace(
            is_error=False, content=[], structured_content={
                "sessions": [{"host": "edge", "status": "running", "command": "private text"}],
                "power_state": "on", "private": "private text",
            },
        )

    stub_mcp.call_tool = call
    headers = {"X-CSRF-Token": csrf}
    assert client.post(endpoint, json={"view": "sessions"}).status_code == 403
    for request in [
        {}, {"view": "sessions", "host": "edge"}, {"view": "ssh_run"},
        {"view": "power", "device": "outside"}, {"view": "power"},
        {"view": "tasks", "limit": 999}, {"view": ["tasks"]},
    ]:
        assert client.post(endpoint, headers=headers, json=request).status_code == 400
    assert not stub_mcp.calls
    response = client.post(endpoint, headers=headers, json={"view": "sessions"})
    assert response.status_code == 200
    assert response.json() == {"sessions": [{"host": "edge", "status": "running"}]}
    assert "private" not in response.text
    power = client.post(endpoint, headers=headers, json={"view": "power", "device": "lab-oob"})
    assert power.json() == {"power": "on"}
    assert stub_mcp.calls == [
        ("ssh_list_sessions", {}), ("bmc_power_status", {"device_id": "lab-oob"}),
    ]
    monkeypatch.setattr(confirm, "_active_tools", frozenset({"ssh_list_sessions"}))
    blocked = client.post(endpoint, headers=headers, json={"view": "sessions"})
    assert blocked.status_code == 403
    assert len(stub_mcp.calls) == 2


def test_console_rejects_bad_task_results(client, deps, stub_mcp):
    from types import SimpleNamespace

    from beaconmcp.dashboard.console import ConsoleConfig

    deps.console = ConsoleConfig(nodes=("lab",))
    headers = {"X-CSRF-Token": _login(client)}
    for payload in [{"tasks": {}}, {"tasks": "broken"}, {"error": "private text"}, None]:
        async def call(name, args):
            assert name == "proxmox_get_tasks"
            assert args == {"limit": 20}
            return SimpleNamespace(is_error=False, content=[], structured_content=payload)

        stub_mcp.call_tool = call
        response = client.post("/app/api/inspect", headers=headers, json={"view": "tasks"})
        assert response.status_code == 502
        assert "private text" not in response.text


def test_restricted_identity_cannot_bypass_role_through_dashboard(client, deps, stub_mcp):
    from beaconmcp.access import AccessPolicy

    deps.access = AccessPolicy("observer", {})
    headers = {"X-CSRF-Token": _login(client)}
    for endpoint, body in [
        ("/app/api/mcp/call", {"name": "proxmox_vm_start", "arguments": {"node": "lab", "vmid": 101}}),
        ("/app/api/update/apply", {"expected_sha": "a" * 40, "totp": "123456"}),
    ]:
        response = client.post(endpoint, headers=headers, json=body)
        assert response.status_code == 403
        assert response.json()["error"] == "role_required"
    assert stub_mcp.calls == []
    assert client.get("/app/api/update?force=1").status_code == 403
    settings = client.get("/app/settings").text
    assert "Observer" in settings
    assert "check-update" not in settings


def test_cached_panel_is_still_checked_against_the_current_role(client, deps, stub_mcp):
    from beaconmcp.access import AccessPolicy

    _login(client)
    uri = "ui://beaconmcp/logs-panel.html"
    mcp_bridge.cache_put("http://127.0.0.1:8420/mcp", uri, PANEL_HTML)
    deps.access = AccessPolicy(default_role="observer", clients={})
    try:
        denied = client.get("/app/api/mcp/panel", params={"uri": uri})
        assert denied.status_code == 403
        assert denied.json()["error"] == "role_required"
        assert client.get("/app/api/mcp/panel", params={"uri": PANEL_URI}).status_code == 200
    finally:
        mcp_bridge.cache_clear()


@pytest.mark.parametrize("reply,code,expected", [
    ({"status": "error", "error": "private", "code": "tls"}, 502, "trusted CA"),
    ({"status": "error", "error": "private", "code": "selection"}, 502, "system_id"),
    ({"status": "error", "error": "private", "code": "timeout"}, 502, "latency"),
    ({"status": "warning", "code": "tls_unverified", "power_status": "ON", "verify_tls": False}, 200, "verify_tls"),
    ({"status": "warning", "code": "transition", "power_status": "poweringoff"}, 200, "transition"),
    ({"status": "ok", "power_status": "off", "device_id": "unrelated"}, 502, "read_unavailable"),
    ({"status": "ok", "power_status": "on", "type": "ipmi"}, 502, "read_unavailable"),
    ({"status": "ok", "power_status": "on", "power_state": "off"}, 502, "read_unavailable"),
    ({"status": "error", "power_status": "off", "code": "unrecognised"}, 502, "read_unavailable"),
])
def test_console_shows_safe_controller_guidance(client, deps, stub_mcp, reply, code, expected):
    from beaconmcp.dashboard.console import ConsoleConfig

    deps.console = ConsoleConfig(devices=(("lab-oob", "redfish"),))
    headers = {"X-CSRF-Token": _login(client)}

    async def call(name, args):
        assert name == "bmc_power_status" and args == {"device_id": "lab-oob"}
        return SimpleNamespace(
            is_error=False, content=[], structured_content={
                "device_id": "lab-oob", "type": "redfish",
                "message": "private", "suggestion": "private", "raw": "private", **reply,
            },
        )

    stub_mcp.call_tool = call
    response = client.post("/app/api/inspect", headers=headers, json={"view": "power", "device": "lab-oob"})
    assert response.status_code == code
    assert "private" not in response.text
    assert expected in response.text
    if code == 502:
        assert "power" not in response.json()
    else:
        assert response.json()["power"] == reply["power_status"].lower()
        assert response.json()["status"] == "warning"


@pytest.mark.parametrize("with_chat", [True, False])
def test_configured_console_opens_on_inventory_and_honors_deep_links(client, deps, with_chat):
    from beaconmcp.dashboard.console import ConsoleConfig

    deps.console = ConsoleConfig(nodes=("lab",))
    if not with_chat:
        deps.engine = None
    for route in ["overview", "operations", "usage", "settings"]:
        response = client.get("/app/" + route)
        assert response.status_code == 302
        assert response.headers["location"] == f"/app/login?next=/app/{route}"
        assert f'name="next" value="/app/{route}"' in client.get(response.headers["location"]).text
    _login(client)
    assert client.get("/app/login").headers["location"] == "/app/overview"
    assert client.get("/app/login?next=/app/operations").headers["location"] == "/app/operations"
    assert client.get("/app/refresh?next=/app/settings").headers["location"] == "/app/settings"


@pytest.mark.parametrize("destination", ["/app/login", "/app/../other", "/app/%2E%2E/other", "/app/api/usage"])
def test_login_only_redirects_to_user_facing_views(client, deps, destination):
    from beaconmcp.dashboard.console import ConsoleConfig

    deps.console = ConsoleConfig(devices=(("lab-oob", "redfish"),))
    response = client.get("/app/login", params={"next": destination})
    token = response.cookies.get(CSRF_COOKIE)
    assert 'name="next"' not in response.text
    result = client.post("/app/login", data={
        "csrf_token": token, "client_id": "c", "client_secret": "s", "totp": "123456", "next": destination,
    })
    assert result.status_code == 303
    assert result.headers["location"] == "/app/overview"


@pytest.mark.parametrize("option,label", [
    ({}, "Trust on first use"),
    ({"known_hosts": "/private/sample-path"}, "Configured known hosts"),
    ({"strict_host_key_checking": True}, "Service account known hosts"),
    ({"strict_host_key_checking": False}, "Host key verification disabled"),
])
def test_overview_explains_ssh_trust_without_probing(client, deps, stub_mcp, option, label):
    from beaconmcp.config import Config
    from beaconmcp.dashboard.console import ConsoleConfig

    host = {"name": "edge-lab", "host": "192.0.2.21", "user": "sample-login", "password": "sample-pass"}
    config = Config._build({"version": 1, "ssh": {**option, "hosts": [host]}})
    deps.console = ConsoleConfig.from_config(config)
    _login(client)
    response = client.get("/app/overview")
    assert response.status_code == 200
    assert "edge-lab" in response.text and label in response.text
    assert "beaconmcp doctor" in response.text and "echo OK" in response.text
    for private in ["192.0.2.21", "sample-login", "sample-pass", "sample-path"]:
        assert private not in response.text and private not in repr(deps.console)
    assert not stub_mcp.calls
