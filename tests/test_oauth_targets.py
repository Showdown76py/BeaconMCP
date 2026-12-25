"""OAuth callbacks, PKCE and advertised resource identifiers."""
from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import pyotp
import pytest

from beaconmcp import auth, oidc
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.dyn_reg import DynamicSlugStore
from test_oidc import REDIRECT, _authorize_params, _browser
from test_sso_identity import _build, _ticket


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


@pytest.mark.parametrize("verifier", ["a" * 42, "a" * 129, "a" * 42 + "=", "é" * 43])
def test_pkce_refuses_invalid_verifier_even_if_digest_matches(verifier):
    assert not auth.verify_pkce(verifier, _challenge(verifier), "S256")


@pytest.mark.parametrize("verifier", ["._-~" + "0" * 39, "a" * 128])
def test_pkce_boundaries_and_code_expiry(verifier, monkeypatch):
    codes = auth.CodeStore()
    challenge = _challenge(verifier)
    assert auth.verify_pkce(verifier, challenge, "S256")
    assert not auth.verify_pkce(verifier, "é" * 43, "S256")
    monkeypatch.setattr(auth.time, "time", lambda: 1_000)
    code = codes.issue("fixture", REDIRECT, challenge, "S256")
    monkeypatch.setattr(auth.time, "time", lambda: 1_000 + codes.CODE_TTL)
    assert not codes.consume(code, "fixture", REDIRECT, verifier)


@pytest.mark.parametrize("uri", [
    "http://localhost:0/cb", "http://localhost:99999/cb", "http://localhost:abc/cb",
    "http://localhost:/cb", "http://user@localhost/cb", "http://127.0.0.1/cb#",
    "http://[::1]:8080/cb#fragment", " https://claude.ai/cb", "https://claude.ai/cb ",
    "https://claude.ai/cb\t", "https://claude.ai/cb#fragment", "https://claude.ai/a\\b",
])
def test_callback_requires_a_valid_authority_and_no_fragment(uri):
    assert not auth.is_trusted_redirect_uri(uri, ["https://claude.ai"])


async def test_bad_callback_and_challenges_fail_without_redirect_or_approval(tmp_path, monkeypatch):
    app, owner = _build(tmp_path, monkeypatch)
    params = _authorize_params(owner)
    async with _browser(app) as browser:
        for bad in (
            {"code_challenge": "x" * 42}, {"code_challenge": "+" * 43},
            {"code_challenge": "é" * 43}, {"redirect_uri": "http://[::1/cb"},
            {"redirect_uri": "http://localhost:bad/cb"},
        ):
            response = await browser.get("/oauth/authorize", params={**params, **bad})
            assert response.status_code == 400
            assert "location" not in response.headers and 'id="ticket"' not in response.text
        registration = await browser.post("/oauth/register", json={
            "redirect_uris": ["http://localhost:bad/cb"],
        })
        assert registration.status_code == 400 and registration.json()["error"] == "invalid_redirect_uri"


async def test_explicit_foreign_or_repeated_resources_fail_at_all_entry_points(tmp_path, monkeypatch):
    def no_discovery(request):
        pytest.fail("invalid authorization parameters reached the IdP")

    monkeypatch.setattr(oidc.OidcProvider, "transport", httpx.MockTransport(no_discovery))
    owner, secret, seed = auth.ClientStore(tmp_path / "clients.json").create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    params = _authorize_params(owner)
    async with _browser(app) as browser:
        meta = (await browser.get("/.well-known/oauth-protected-resource")).json()
        resource = meta["resource"]
        foreign = "https://other.invalid/mcp"
        page = await browser.get("/oauth/authorize", params={**params, "resource": resource})
        assert page.status_code == 200 and f'name="resource" value="{resource}"' in page.text
        for other in (foreign, resource + "/c/unknown", resource + "?x=1", resource + "#", ""):
            for endpoint in ("/oauth/authorize", "/oauth/oidc/start"):
                denied = await browser.post(endpoint, data={**params, "resource": other})
                assert denied.status_code == 400
                assert denied.json()["error"] == "invalid_target"
        duplicate = urlencode({**params, "resource": [foreign, resource]}, doseq=True)
        assert (await browser.get("/oauth/authorize?" + duplicate)).status_code == 400
        credentials = {
            "grant_type": "client_credentials", "client_id": owner,
            "client_secret": secret, "totp": pyotp.TOTP(seed).now(),
        }
        for other in (foreign, [foreign, resource], None):
            failed = await browser.post("/oauth/token", json={**credentials, "resource": other})
            assert failed.status_code == 400 and "access_token" not in failed.json()
        duplicate = urlencode({**credentials, "resource": [foreign, resource]}, doseq=True)
        denied = await browser.post(
            "/oauth/token", content=duplicate,
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert denied.status_code == 400
        allowed = await browser.post("/oauth/token", data={**credentials, "resource": resource})
        assert allowed.status_code == 200 and "access_token" in allowed.json()


async def test_slug_connector_resource_matches_discovery_code_and_refresh(tmp_path, monkeypatch):
    owner, _, seed = auth.ClientStore(tmp_path / "clients.json").create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    slug = DynamicSlugStore(Database(tmp_path / "dashboard.db")).mint(
        owner_client_id=owner, label="fixture",
    ).slug
    async with _browser(app) as browser:
        meta = (await browser.get(f"/.well-known/oauth-protected-resource/mcp/c/{slug}")).json()
        resource = meta["resource"]
        registration = await browser.post(f"/oauth/register/c/{slug}", json={
            "client_name": "fixture", "redirect_uris": [REDIRECT],
        })
        assert registration.status_code == 201
        client_id = registration.json()["client_id"]
        verifier = "x" * 43
        params = {
            **_authorize_params(client_id), "code_challenge": _challenge(verifier),
            "resource": resource,
        }
        other = resource + "-different"
        denied = await browser.get("/oauth/authorize", params={**params, "resource": other})
        assert denied.status_code == 400 and denied.json()["error"] == "invalid_target"
        approved = await browser.post("/oauth/authorize", data={
            **params, "totp": pyotp.TOTP(seed).now(),
        })
        redirect = await browser.post("/oauth/authorize/finalize", data={"ticket": _ticket(approved)})
        code = parse_qs(urlparse(redirect.headers["location"]).query)["code"][0]
        credentials = {"client_id": client_id, "client_secret": registration.json()["client_secret"]}
        exchange = {
            **credentials, "grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT, "code_verifier": verifier,
        }
        denied = await browser.post("/oauth/token", data={**exchange, "resource": other})
        assert denied.status_code == 400 and denied.json()["error"] == "invalid_target"
        grant = await browser.post("/oauth/token", data={**exchange, "resource": resource})
        assert grant.status_code == 200
        refresh = {
            **credentials, "grant_type": "refresh_token", "refresh_token": grant.json()["refresh_token"],
        }
        denied = await browser.post("/oauth/token", data={**refresh, "resource": other})
        assert denied.status_code == 400 and denied.json()["error"] == "invalid_target"
        rotated = await browser.post("/oauth/token", data={**refresh, "resource": resource})
        assert rotated.status_code == 200 and rotated.json()["refresh_token"] != refresh["refresh_token"]


@pytest.mark.parametrize("uri", ["vscode://client/cb", "vscode-insiders://client/cb", "cursor://client/cb"])
async def test_dcr_only_advertises_callbacks_supported_by_authorize(tmp_path, monkeypatch, uri):
    app, owner = _build(tmp_path, monkeypatch)
    before = auth.ClientStore(tmp_path / "clients.json").known_client_ids()
    async with _browser(app) as browser:
        rejected = await browser.get(
            "/oauth/authorize", params={**_authorize_params(owner), "redirect_uri": uri},
        )
        assert rejected.status_code == 400
        refused = await browser.post("/oauth/register", json={"redirect_uris": [uri]})
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_redirect_uri"
    assert auth.ClientStore(tmp_path / "clients.json").known_client_ids() == before
