"""Defensive OAuth response and outbound-fetch invariants, entirely in-process."""
from __future__ import annotations

import asyncio
import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import httpx
import pyotp
import pytest

from beaconmcp import client_identity as ci, oidc
from beaconmcp.auth import ClientStore
from beaconmcp.dashboard.db import Database
from beaconmcp.dashboard.dyn_reg import DynamicSlugStore
from test_client_logos import PNG, _fake_dns
from test_oidc import REDIRECT, FakeIdP, _authorize_params, _browser, _cfg
from test_sso_identity import _build, _idp_round_trip, _register, _ticket


def _no_cache(response: httpx.Response) -> None:
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_auth_credentials_and_codes_not_cacheable(tmp_path, monkeypatch):
    known_id, known_secret, seed = ClientStore(tmp_path / "clients.json").create("known")
    idp = FakeIdP()
    idp.claims["groups"] = ["tsa-beaconmcp"]
    monkeypatch.setattr(oidc.OidcProvider, "transport", httpx.MockTransport(idp.handler))
    app, owner_id = _build(tmp_path, monkeypatch)
    slug = DynamicSlugStore(Database(tmp_path / "dashboard.db")).mint(
        owner_client_id=owner_id, label="fixture",
    )
    async with _browser(app) as browser:
        resp = await browser.post("/oauth/token", data={
            "grant_type": "client_credentials",
            "client_id": known_id, "client_secret": known_secret,
            "totp": pyotp.TOTP(seed).now(),
        })
        assert resp.status_code == 200
        assert resp.json()["access_token"]
        _no_cache(resp)
        dcr = await browser.post(f"/oauth/register/c/{slug.slug}", json={
            "client_name": "fixture", "redirect_uris": [REDIRECT],
        })
        assert dcr.status_code == 201
        assert dcr.json()["client_secret"]
        _no_cache(dcr)
        reg = await _register(browser)
        assert reg.status_code == 201
        _no_cache(reg)
        client_id = reg.json()["client_id"]
        verifier = "x" * 43
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest(),
        ).decode().rstrip("=")
        params = _authorize_params(client_id)
        params["code_challenge"] = challenge
        pending = await _idp_round_trip(browser, idp, "/oauth/oidc/start", params)
        assert pending.status_code == 200
        _no_cache(pending)
        done = await browser.post("/oauth/authorize/finalize", data={"ticket": _ticket(pending)})
        assert done.status_code == 302
        _no_cache(done)
        code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
        grant = await browser.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "client_secret": reg.json()["client_secret"], "code": code,
            "redirect_uri": REDIRECT, "code_verifier": verifier,
        })
        assert grant.status_code == 200
        _no_cache(grant)
        refreshed = await browser.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "client_secret": reg.json()["client_secret"],
            "refresh_token": grant.json()["refresh_token"],
        })
        assert refreshed.status_code == 200
        _no_cache(refreshed)


@pytest.mark.parametrize("endpoint", [
    "relative/token", "http://auth.example/token", "https://user@auth.example/token",
    "https://auth.example/token#fragment", "https://auth.example:bad/token",
    "http://localhost/token",
])
@pytest.mark.parametrize("key", ["token_endpoint", "authorization_endpoint", "jwks_uri"])
async def test_oidc_invalid_discovery_endpoint(monkeypatch, key, endpoint):
    cfg = _cfg()
    provider = oidc.OidcProvider(cfg)
    metadata = {
        "issuer": cfg.issuer, "token_endpoint": "https://token.example/token",
        "authorization_endpoint": "https://authorize.example/login",
        "jwks_uri": "https://keys.example/jwks",
        key: endpoint,
    }
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=metadata))
    monkeypatch.setattr(provider, "transport", transport)
    with pytest.raises(oidc.OidcError, match=f"invalid {key}"):
        await provider.metadata()


@pytest.mark.parametrize("issuer,endpoint", [
    ("https://issuer.example", "https://different.example/token?tenant=x"),
    ("http://localhost:9000", "http://127.0.0.1:9001/token"),
])
async def test_oidc_accepts_valid_distinct_endpoints(monkeypatch, issuer, endpoint):
    provider = oidc.OidcProvider(_cfg(issuer=issuer))
    metadata = {
        "issuer": issuer, "token_endpoint": endpoint,
        "authorization_endpoint": endpoint, "jwks_uri": endpoint,
    }
    monkeypatch.setattr(provider, "transport", httpx.MockTransport(
        lambda req: httpx.Response(200, json=metadata),
    ))
    assert await provider.metadata() == metadata


async def test_logo_direct_identity_fetch(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    original = httpx.AsyncClient
    kwargs_seen = []

    def make_client(**kwargs):
        kwargs_seen.append(kwargs)
        return original(**kwargs)

    def handler(req):
        assert req.headers["accept-encoding"] == "identity"
        return httpx.Response(200, stream=httpx.ByteStream(PNG))

    monkeypatch.setattr(httpx, "AsyncClient", make_client)
    assert await ci.safe_fetch("https://logo.example/icon", transport=httpx.MockTransport(handler)) == (
        PNG, "png",
    )
    assert kwargs_seen[0]["trust_env"] is False


async def test_logo_encoded_response_refused(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("encoded body must not be consumed")
            yield b""  # pragma: no cover

    transport = httpx.MockTransport(lambda req: httpx.Response(
        200, headers={"Content-Encoding": "gzip"}, stream=Body(),
    ))
    with pytest.raises(ci.UnsafeLogoURL, match="encoded"):
        await ci.safe_fetch("https://logo.example/icon", transport=transport)


async def test_logo_dns_budget(monkeypatch):
    async def delayed_dns(host, port):
        await asyncio.sleep(10)

    monkeypatch.setattr(ci, "_public_ip", delayed_dns)
    monkeypatch.setattr(ci, "_LOGO_FETCH_TIMEOUT", 0.02)
    with pytest.raises(ci.UnsafeLogoURL, match="timed out"):
        await ci.safe_fetch("https://logo.example/icon")


async def test_logo_body_budget(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    monkeypatch.setattr(ci, "_LOGO_FETCH_TIMEOUT", 0.02)

    class SlowBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield PNG
            await asyncio.sleep(10)

    transport = httpx.MockTransport(lambda req: httpx.Response(200, stream=SlowBody()))
    with pytest.raises(ci.UnsafeLogoURL, match="timed out"):
        await ci.safe_fetch("https://logo.example/icon", transport=transport)


async def test_logo_raw_size_limit(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    monkeypatch.setattr(ci, "_MAX_LOGO_BYTES", 64)

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield PNG
            yield b"x" * 64

    transport = httpx.MockTransport(lambda req: httpx.Response(200, stream=Body()))
    with pytest.raises(ci.UnsafeLogoURL, match="too large"):
        await ci.safe_fetch("https://logo.example/icon", transport=transport)


async def test_slug_rollback_registry_unavailable_does_not_disclose_created_credentials(
    tmp_path, monkeypatch,
):
    app, owner_id = _build(tmp_path, monkeypatch)
    slug = DynamicSlugStore(Database(tmp_path / "dashboard.db")).mint(
        owner_client_id=owner_id, label="fixture",
    )
    registry = tmp_path / "clients.json"
    backup = registry.with_suffix(".backup")

    def fail_consume(self, slug, resulting_client_id):
        registry.rename(backup)
        raise ValueError("fixture lost race")

    monkeypatch.setattr(DynamicSlugStore, "consume", fail_consume)
    async with _browser(app) as browser:
        failed = await browser.post(f"/oauth/register/c/{slug.slug}", json={
            "client_name": "fixture", "redirect_uris": [REDIRECT],
        })
        assert failed.status_code == 503
        assert failed.json() == {"error": "temporarily_unavailable"}
        _no_cache(failed)
        assert not registry.exists()
        assert backup.exists()
