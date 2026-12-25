import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
import pytest

from beaconmcp import oidc
from beaconmcp.auth import ClientStore
from test_mcp_http_stack import _build_stack
from test_oidc import REDIRECT, FakeIdP, _authorize_params, _browser
from test_sso_identity import _build, _idp_round_trip, _register, _ticket

FINALIZE = "/oauth/authorize/finalize"


@pytest.fixture
def pending(tmp_path, monkeypatch):
    client_id, _, seed = ClientStore(tmp_path / "clients.json").create("Review")
    app = _build_stack(tmp_path, monkeypatch)["app"]
    params = _authorize_params(client_id)
    params["redirect_uri"] += "?context=review"
    params["state"] = "tabs & spaces"
    return app, params, seed


async def _verify(browser, params, seed):
    response = await browser.post(
        "/oauth/authorize", data={**params, "totp": pyotp.TOTP(seed).now()}
    )
    assert response.status_code == 200
    assert "Two-factor confirmed" in response.text
    ticket = _ticket(response)
    assert ticket
    return ticket


@pytest.mark.parametrize("decision", ["allow", "deny"])
async def test_review_preserves_state_and_spends_ticket_once(pending, decision):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": decision}
        )
        assert result.status_code == 302
        assert result.headers["cache-control"] == "no-store"
        target = urlsplit(result.headers["location"])
        assert target._replace(query="").geturl() == REDIRECT
        query = parse_qs(target.query)
        if decision == "allow":
            assert query.pop("code")[0]
        else:
            assert query.pop("error") == ["access_denied"]
        assert query == {"state": [params["state"]], "context": ["review"]}
        replay = await browser.post(FINALIZE, data={"ticket": ticket})
        assert replay.status_code == 400
        assert "location" not in replay.headers


@pytest.mark.parametrize("decision", ["", "unknown", ["deny", "allow"]])
async def test_ambiguous_decision_never_issues_code(pending, decision):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": decision}
        )
        assert result.status_code == 400
        assert "location" not in result.headers
        assert result.json()["error"] == "invalid_request"


async def test_revocation_while_reviewing_stops_redirect(pending, tmp_path):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        assert ClientStore(tmp_path / "clients.json").revoke(params["client_id"])
        result = await browser.post(FINALIZE, data={"ticket": ticket})
        assert result.status_code == 400
        assert "location" not in result.headers
        assert result.json()["error"] == "unauthorized_client"


async def test_sso_denial_leaves_open_connector_unbound(tmp_path, monkeypatch):
    idp = FakeIdP()
    idp.claims["groups"] = ["tsa-beaconmcp"]
    monkeypatch.setattr(
        oidc.OidcProvider, "transport", httpx.MockTransport(idp.handler)
    )
    app, _ = _build(tmp_path, monkeypatch)
    async with _browser(app) as browser:
        client_id = (await _register(browser)).json()["client_id"]
        pending = await _idp_round_trip(
            browser, idp, "/oauth/oidc/start", _authorize_params(client_id)
        )
        ticket = _ticket(pending)
        assert ticket
        denied = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": "deny"}
        )
        assert denied.status_code == 302
        assert parse_qs(urlsplit(denied.headers["location"]).query) == {
            "error": ["access_denied"],
            "state": ["client-state"],
        }
        client = ClientStore(tmp_path / "clients.json").get(client_id)
        assert client is not None and client.owner_client_id is None
        replay = await browser.post(FINALIZE, data={"ticket": ticket})
        assert replay.status_code == 400


async def test_expired_review_cannot_grant_access(pending, monkeypatch):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        later = time.time() + 601
        monkeypatch.setattr(time, "time", lambda: later)
        result = await browser.post(FINALIZE, data={"ticket": ticket})
        assert result.status_code == 400
        assert "location" not in result.headers
        assert result.headers["cache-control"] == "no-store"


async def test_duplicate_tickets_never_select_a_client(pending):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        result = await browser.post(FINALIZE, data={"ticket": ["", ticket]})
        assert result.status_code == 400
        assert "location" not in result.headers


async def test_empty_query_gets_an_unambiguous_decision(pending):
    app, params, seed = pending
    params["redirect_uri"] = REDIRECT + "?"
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": "deny"}
        )
        assert result.headers["location"].startswith(REDIRECT + "?error=access_denied")


async def test_stale_native_review_instructs_restart_without_leaking_ticket(pending):
    app, params, seed = pending
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        await browser.post(FINALIZE, data={"ticket": ticket, "decision": "deny"})
        stale = await browser.post(
            FINALIZE, data={"ticket": ticket}, headers={"Accept": "text/html"}
        )
        assert stale.status_code == 400
        assert stale.headers["content-type"].startswith("text/html")
        assert "Start again" in stale.text and ticket not in stale.text
        assert "location" not in stale.headers
        assert stale.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("decision", ["allow", "deny"])
async def test_live_registry_required_on_both_decisions(pending, tmp_path, decision):
    app, params, seed = pending
    registry = tmp_path / "clients.json"
    backup = tmp_path / "offline.json"
    async with _browser(app) as browser:
        ticket = await _verify(browser, params, seed)
        registry.rename(backup)
        result = await browser.post(
            FINALIZE, data={"ticket": ticket, "decision": decision}
        )
        assert result.status_code == 503
        assert "location" not in result.headers
        assert result.json()["error"] == "temporarily_unavailable"
        assert result.headers["cache-control"] == "no-store"
        backup.rename(registry)
        replay = await browser.post(FINALIZE, data={"ticket": ticket})
        assert replay.status_code == 400


@pytest.mark.parametrize("role", ["observer", "operator", "admin"])
async def test_consent_describes_only_the_inherited_role(pending, role, monkeypatch):
    from beaconmcp import server
    from beaconmcp.access import AccessPolicy

    app, params, seed = pending
    monkeypatch.setattr(server.config.server, "access", AccessPolicy("observer", {params["client_id"]: role}))
    async with _browser(app) as browser:
        review = await browser.post("/oauth/authorize", data={**params, "totp": pyotp.TOTP(seed).now()})
    assert review.status_code == 200
    assert role.capitalize() in review.text
    assert ("Run shell commands" in review.text) is (role == "admin")
    assert ("gracefully stop" in review.text) is (role == "operator")
