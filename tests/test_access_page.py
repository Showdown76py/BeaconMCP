"""Authenticated dashboard access and registration on a temporary database."""

from __future__ import annotations

import re
import time

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from beaconmcp.dashboard.app import DashboardDeps, build_dashboard_routes
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.dyn_reg import DynamicSlugStore
from beaconmcp.dashboard.session import SessionStore
from test_dashboard_chat import FakeClientStore, FakeTokenStore, _login
from test_dashboard_integration import _markup_controls


@pytest.fixture
def access(tmp_path):
    db = Database(tmp_path / "dashboard.db")
    store = FakeClientStore()
    store.list_derived = lambda _: []
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=b"x" * 32),
        client_store=store,
        token_store=FakeTokenStore(),
        totp_locked=lambda *args: False,
        totp_record_failure=lambda *args: None,
        totp_record_success=lambda *args: None,
        dyn_reg=DynamicSlugStore(db),
        mcp_public_url="https://lab.example/",
    )
    app = Starlette(routes=build_dashboard_routes(deps))
    with TestClient(app, follow_redirects=False) as browser:
        yield browser, deps, _login(browser)


def test_created_link_has_the_public_origin_and_can_be_cancelled_once(access):
    browser, deps, csrf = access
    created = browser.post(
        "/app/connectors/slug",
        data={"csrf_token": csrf, "label": "Workshop", "totp": "123456"},
    )
    assert created.status_code == 200 and created.headers["cache-control"] == "no-store"
    (row,) = deps.dyn_reg.list_for_owner("c")
    assert f"https://lab.example/mcp/c/{row.slug}" in created.text
    assert created.text.count(row.slug) == 1
    pending = browser.get("/app/connectors").text
    assert "Workshop" in pending
    assert row.slug not in pending and row.slug[:10] not in pending
    reference = re.search(r'name="pending_id" value="([a-f0-9]+)"', pending)[1]
    form = {"csrf_token": csrf, "pending_id": reference}
    assert browser.post("/app/connectors/slug/delete", data=form).status_code == 303
    assert deps.dyn_reg.load(row.slug) is None
    other = deps.dyn_reg.mint(owner_client_id="c", label="Workshop")
    assert browser.post("/app/connectors/slug/delete", data=form).status_code == 303
    assert deps.dyn_reg.load(other.slug) == other


@pytest.mark.parametrize(
    ("route", "field"),
    [("/app/tokens", "name"), ("/app/connectors/slug", "label")],
)
def test_native_disclosure_has_a_selectable_value_before_done(access, route, field):
    browser, _, csrf = access
    response = browser.post(
        route,
        data={"csrf_token": csrf, field: "Laptop", "totp": "123456"},
    )
    section = response.text.split('<section class="issued"', 1)[1].split("</section>", 1)[0]
    controls = _markup_controls(section)
    title = controls["issued-title"][1]
    assert title["aria-describedby"] in controls
    tag, value = controls["issued-value"]
    assert tag == "textarea" and "readonly" in value and "name" not in value
    assert value["aria-label"] and value["autocomplete"] == "off"
    assert section.index('<details class="disclosure">') < section.index('id="issued-value"')
    assert section.index("</details>") < section.index(">Done</a>")


def test_revoke_controls_distinguish_tokens_with_the_same_name(access):
    browser, deps, _ = access
    tokens = [deps.token_store.issue("c", name="Notebook")[0] for _ in range(2)]
    page = browser.get("/app/tokens").text
    for token in tokens:
        target = f"Notebook ({token[:12]}…)"
        assert token not in page
        assert f'Keep token<span class="sr-only"> {target}' in page
        assert f'aria-label="Revoke token {target}"' in page


def test_cancel_is_owner_scoped_and_preserves_a_racing_registration(access):
    browser, deps, csrf = access
    owned = deps.dyn_reg.mint(owner_client_id="c", label="Ours")
    other = deps.dyn_reg.mint(owner_client_id="other", label="Foreign")
    page = browser.get("/app/connectors").text
    assert "Foreign" not in page
    assert owned.slug not in page and other.slug not in page
    reference = re.search(r'name="pending_id" value="([a-f0-9]+)"', page)[1]
    form = {"pending_id": reference}
    assert browser.post("/app/connectors/slug/delete", data=form).status_code == 403
    registered = deps.dyn_reg.consume(owned.slug, resulting_client_id="registered")
    for identity in (reference, other.cancel_id, "", "invalid"):
        result = browser.post(
            "/app/connectors/slug/delete",
            data={"pending_id": identity, "csrf_token": csrf},
        )
        assert result.status_code == 303
    assert deps.dyn_reg.load(other.slug) == other
    assert deps.dyn_reg.load(owned.slug) == registered


def test_live_links_are_not_hidden_by_registration_history(access):
    browser, deps, csrf = access
    pending = deps.dyn_reg.mint(owner_client_id="c", label="Still pending")
    for i in range(50):
        row = deps.dyn_reg.mint(owner_client_id="c", label="Already used")
        deps.dyn_reg.consume(row.slug, resulting_client_id=f"registered-{i}")
    page = browser.get("/app/connectors").text
    assert "Still pending" in page and "Already used" not in page
    result = browser.post(
        "/app/connectors/slug/delete",
        data={"csrf_token": csrf, "slug": pending.slug},
    )
    assert result.status_code == 303
    assert deps.dyn_reg.load(pending.slug) is None


@pytest.mark.parametrize(
    "invalid",
    [
        "https://example.test/mcp",
        "http://example.test:0",
        "https://example.test:65536",
        "https://user@example.test",
        "https://example.test?x",
        "https://[bad",
        "internal",
        "https://example.test#x",
        "https://example.test/\n",
        "https://example.test:abc",
    ],
)
def test_bad_public_origin_is_not_copied_or_used_for_links(access, invalid):
    browser, deps, csrf = access
    deps.mcp_public_url = invalid
    tokens = browser.get("/app/tokens")
    assert "Check the dashboard public URL" in tokens.text
    assert "example.test" not in tokens.text
    result = browser.post(
        "/app/connectors/slug",
        data={"csrf_token": csrf, "label": "Fixture", "totp": "123456"},
    )
    assert "Check the dashboard public URL" in result.text
    assert not deps.dyn_reg.list_for_owner("c")


@pytest.mark.parametrize(
    "ttl, label", [(0, "until revoked"), (600, "10 minutes"), (86400, "1 day")]
)
def test_token_expiry_matches_the_configured_lifetime(access, ttl, label):
    browser, deps, _ = access
    deps.token_store.named_token_ttl = ttl
    token, _ = deps.token_store.issue("c", name="Test")
    deps.token_store._named[token] = ("Test", time.time(), time.time() + 20)
    page = browser.get("/app/tokens").text
    assert label in page
    assert "expires in 0" not in page
    assert "UTC" in page
    assert token not in page


def test_pending_limit_is_per_owner_and_releases_a_slot_after_registration(access):
    browser, deps, csrf = access
    store = deps.dyn_reg
    for _ in range(store.MAX_PENDING):
        link = store.mint(owner_client_id="c", label="Pending")
    form = {"csrf_token": csrf, "label": "Next link", "totp": "123456"}
    result = browser.post("/app/connectors/slug", data=form)
    assert "Too many pending links" in result.text
    assert len(store.pending_for_owner("c")) == store.MAX_PENDING
    store.mint(owner_client_id="other", label="Other owner")
    store.consume(link.slug, resulting_client_id="registered")
    result = browser.post("/app/connectors/slug", data=form)
    assert "Too many pending links" not in result.text
    assert len(store.pending_for_owner("c")) == store.MAX_PENDING
    assert store.pending_for_owner("c")[0].label == "Next link"


def test_forwarded_origin_only_used_for_trusted_peer(access):
    browser, deps, csrf = access
    deps.mcp_public_url = None
    deps.trusted_proxies = ("127.0.0.1",)
    headers = {"X-Forwarded-Host": "edge.example", "X-Forwarded-Proto": "https"}
    page = browser.get("/app/tokens", headers=headers)
    assert "http://testserver/mcp" in page.text and "edge.example" not in page.text
    with TestClient(
        browser.app, client=("127.0.0.1", 9000), follow_redirects=False
    ) as local:
        deps.trusted_proxies = ("127.0.0.1",)
        csrf = _login(local)
        page = local.get("/app/tokens", headers=headers)
        assert "https://edge.example/mcp" in page.text
        result = local.post(
            "/app/connectors/slug",
            headers=headers,
            data={"csrf_token": csrf, "label": "Proxy", "totp": "123456"},
        )
        assert "https://edge.example/mcp/c/" in result.text


def test_bearer_disclosure_only_in_the_native_response(access):
    browser, deps, csrf = access
    posted = browser.post(
        "/app/tokens",
        data={
            "csrf_token": csrf,
            "totp": "123456",
            "name": 'Workshop <"token">',
            "client": "vibe",
        },
    )
    (row,) = deps.token_store.list_named("c")
    assert posted.headers["cache-control"] == "no-store"
    assert posted.text.count(row.token) == 1
    assert (
        row.token
        in posted.text.split('<details class="disclosure">')[1].split("</details>")[0]
    )
    assert 'href="/app/tokens?client=vibe#setup"' in posted.text
    listed = browser.get("/app/tokens").text
    assert row.token not in listed and row.token[:12] in listed
    assert 'Workshop <"token">' not in listed
    confirm = listed.split('action="/app/tokens/revoke"')[1].split("</form>")[0]
    assert row.token[:12] in confirm and "Revoke token" in confirm


def test_replayed_token_form_opens_without_a_stale_code(access):
    browser, _, csrf = access
    result = browser.post(
        "/app/tokens",
        data={"csrf_token": csrf, "name": "Workshop", "totp": "945178"},
    )
    assert 'id="create-token" open' in result.text
    assert 'role="alert"' in result.text and "Invalid 2FA code" in result.text
    assert 'value="Workshop"' in result.text and "945178" not in result.text


def test_guide_still_has_a_destination_after_reaching_the_limit(access):
    browser, deps, csrf = access
    for i in range(deps.token_store.NAMED_TOKEN_CAP):
        deps.token_store.issue("c", name=f"Notebook {i}")
    full = browser.get("/app/tokens")
    stale = browser.post(
        "/app/tokens",
        data={"csrf_token": csrf, "name": "Office", "totp": "123456"},
    )
    for page in (full, stale):
        assert 'href="#create-token"' in page.text
        tag, attrs = _markup_controls(page.text)["create-token"]
        assert tag == "p" and attrs["tabindex"] == "-1"
        assert page.text.count('id="create-token"') == 1


def test_locked_issue_form_keeps_the_guide_without_an_orphan_hint(access):
    browser, deps, _ = access
    deps.totp_locked = lambda *args: True
    page = browser.get("/app/tokens?client=vscode").text
    assert 'href="/app/tokens?client=vscode">try again' in page
    assert 'aria-describedby="code-tip"' not in page


def test_client_guides_do_not_require_dynamic_registration(access):
    browser, deps, _ = access
    deps.dyn_reg = None
    blocked = browser.get("/app/tokens?client=chatgpt")
    assert "Dynamic registration is off" in blocked.text
    assert 'href="/app/connectors"' not in blocked.text
    codex = browser.get("/app/tokens?client=codex")
    assert "bearer_token_env_var" in codex.text
    assert "BEACONMCP_TOKEN" in codex.text
    assert "https://lab.example/mcp" in codex.text
    assert browser.get("/app/connectors").status_code == 302
    unknown = browser.get("/app/tokens", params={"client": "probe-unknown"})
    assert unknown.status_code == 200 and "probe-unknown" not in unknown.text


@pytest.mark.parametrize(
    "client",
    ["codex", "claude-code", "gemini-cli", "cursor", "vscode", "opencode", "vibe"],
)
def test_settings_are_parseable_and_reference_a_secret_only_at_runtime(access, client):
    import json
    import tomllib
    from html import unescape

    browser, deps, _ = access
    secret, _ = deps.token_store.issue("c", name="Notebook")
    page = browser.get("/app/tokens", params={"client": client})
    assert page.status_code == 200 and secret not in page.text
    markup = re.search(r'<code id="example"[^>]*>(.*?)</code>', page.text, re.DOTALL)[1]
    example = unescape(markup)
    assert secret[:12] not in example
    if client == "codex":
        item = tomllib.loads(example)["mcp_servers"]["beacon"]
        assert item["bearer_token_env_var"] == "BEACONMCP_TOKEN"
    elif client == "vibe":
        item = tomllib.loads(example)["mcp_servers"][0]
        assert item["transport"] == "streamable-http"
        assert item["auth"] == {"type": "static", "api_key_env": "BEACONMCP_TOKEN"}
    else:
        config = json.loads(example)
        if client == "vscode":
            item = config["servers"]["beacon"]
            assert config["inputs"][0]["password"] is True
            reference = "${input:beaconToken}"
        elif client == "opencode":
            item = config["mcp"]["servers"]["beacon"]
            assert item["type"] == "remote" and item["oauth"] is False
            reference = "{env:BEACONMCP_TOKEN}"
        else:
            item = config["mcpServers"]["beacon"]
            reference = (
                "${env:BEACONMCP_TOKEN}" if client == "cursor" else "${BEACONMCP_TOKEN}"
            )
        assert item["headers"]["Authorization"] == f"Bearer {reference}"
    assert (
        item["httpUrl" if client == "gemini-cli" else "url"]
        == "https://lab.example/mcp"
    )


def test_locked_forms_offer_recovery_and_never_issue_credentials(access):
    browser, deps, csrf = access
    deps.totp_locked = lambda *args: True
    for route, field in (("/app/tokens", "name"), ("/app/connectors/slug", "label")):
        result = browser.post(
            route,
            data={"csrf_token": csrf, "totp": "123456", field: "Test"},
        )
        assert "try again" in result.text
        fields = result.text.split(f'action="{route}"', 1)[1].split("</form>", 1)[0]
        assert re.search(r'name="totp"[^>]*disabled', fields)
        assert re.search(r'type="submit"[^>]*disabled', fields)
    assert not deps.token_store.count_named("c")
    assert not deps.dyn_reg.pending_for_owner("c")


def test_public_endpoint_accepts_valid_loopback_and_ipv6_origins(access):
    browser, deps, _ = access
    for origin in (
        "http://localhost:8420",
        "https://[2001:db8::1]:9443",
        "http://127.0.0.1:8420",
    ):
        deps.mcp_public_url = origin
        page = browser.get("/app/tokens")
        assert f"{origin}/mcp" in page.text


def test_pending_limit_holds_with_two_connections(tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from beaconmcp.dashboard.dyn_reg import PendingLimitReached

    path = tmp_path / "dashboard.db"
    db = Database(path)
    barrier = threading.Barrier(2, timeout=5)

    def try_mint():
        store = DynamicSlugStore(Database(path))
        store.MAX_PENDING = 1
        barrier.wait()
        try:
            store.mint(owner_client_id="c", label="Race")
        except PendingLimitReached:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        calls = [executor.submit(try_mint) for _ in range(2)]
        assert sorted(call.result() for call in calls) == [False, True]
    assert len(DynamicSlugStore(db).pending_for_owner("c")) == 1
