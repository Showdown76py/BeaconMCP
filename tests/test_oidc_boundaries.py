"""Fresh authentication, provider data validation and bounded SSO errors."""
from __future__ import annotations

import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from beaconmcp import oidc
from beaconmcp.dashboard.app import _sso_step_up_error
from test_oidc import FakeIdP, _cfg


@pytest.fixture
def provider(monkeypatch):
    idp = FakeIdP()
    monkeypatch.setattr(oidc.OidcProvider, "transport", httpx.MockTransport(idp.handler))
    return idp, oidc.OidcProvider(_cfg())


@pytest.mark.parametrize("auth_time", [
    "future", True, float("inf"), float("nan"), -1, "today",
])
async def test_auth_time_cannot_extend_a_sign_in(provider, auth_time):
    idp, relying_party = provider
    if auth_time == "future":
        auth_time = time.time() + 3600
    with pytest.raises(oidc.OidcError, match="auth_time"):
        await relying_party.validate_id_token(idp.id_token("n", auth_time=auth_time), nonce="n")
    assert _sso_step_up_error(SimpleNamespace(auth_time=auth_time))


async def test_auth_time_allows_normal_clock_skew(provider):
    idp, relying_party = provider
    auth_time = int(time.time()) + 15
    claims = await relying_party.validate_id_token(idp.id_token("n", auth_time=auth_time), nonce="n")
    assert claims["auth_time"] == auth_time
    assert _sso_step_up_error(SimpleNamespace(auth_time=auth_time)) is None


@pytest.mark.parametrize("claim", [
    {"nonce": "é"}, {"exp": []}, {"iat": {}}, {"exp": float("inf")}, {"iat": False},
])
async def test_malformed_provider_claims_raise_a_typed_error(provider, claim):
    idp, relying_party = provider
    with pytest.raises(oidc.OidcError):
        await relying_party.validate_id_token(idp.id_token("n", **claim), nonce="n")


async def test_pending_login_expires_at_deadline(provider):
    now = [time.time()]
    relying_party = oidc.OidcProvider(_cfg(), clock=lambda: now[0])
    url, binding = await relying_party.start(redirect_uri="https://fixture.invalid/cb", payload={})
    state = parse_qs(urlparse(url).query)["state"][0]
    now[0] += oidc.PENDING_TTL
    assert relying_party.take(state, binding) is None


async def test_key_choice_requires_a_unique_signature_key(provider):
    idp, relying_party = provider
    key = idp.jwk()
    assert relying_party._pick_key([key], idp.kid, "RS256") == key
    assert relying_party._pick_key([key, key.copy()], idp.kid, "RS256") is None
    assert relying_party._pick_key([{**key, "key_ops": ["encrypt"]}], idp.kid, "RS256") is None


@pytest.mark.parametrize("on_token", [True, False])
async def test_remote_errors_never_copy_arbitrary_values_into_logs(provider, on_token):
    idp, relying_party = provider

    def handler(request):
        if request.url.path == "/oauth2/token":
            return httpx.Response(400, json={"error": "fixture-private"})
        if not on_token:
            return httpx.Response(200, json={"issuer": "fixture-private"})
        return idp.handler(request)

    relying_party.transport = httpx.MockTransport(handler)
    with pytest.raises(oidc.OidcError) as error:
        url, binding = await relying_party.start(redirect_uri="https://fixture.invalid/cb", payload={})
        state = parse_qs(urlparse(url).query)["state"][0]
        await relying_party.finish(relying_party.take(state, binding), idp.authorize(url))
    assert "fixture-private" not in str(error.value)


async def test_oidc_stops_before_reading_an_oversized_document(provider):
    _, relying_party = provider

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(17):
                yield b" " * 65536
            pytest.fail("SSO read beyond the size bound")

    relying_party.transport = httpx.MockTransport(lambda req: httpx.Response(200, stream=Body()))
    with pytest.raises(oidc.OidcError, match="size"):
        await relying_party.metadata()


async def test_dashboard_sso_does_not_open_a_session_on_future_auth_time(provider, tmp_path, monkeypatch):
    from test_oidc import _browser
    from test_sso_identity import _build, _idp_round_trip

    idp, _ = provider
    idp.claims.update(groups=["tsa-beaconmcp"], auth_time=int(time.time()) + 3600)
    app, _ = _build(tmp_path, monkeypatch, mode="sso")
    async with _browser(app) as browser:
        callback = await _idp_round_trip(browser, idp, "/app/sso", {"reauth": "1"})
        assert callback.headers["location"] == "/app/login?sso_error=failed"
        assert not browser.cookies.get("beaconmcp_session")
        idp.claims["auth_time"] = int(time.time())
        callback = await _idp_round_trip(browser, idp, "/app/sso", {"reauth": "1"})
        assert callback.status_code == 303
        assert browser.cookies["beaconmcp_session"]


@pytest.mark.parametrize("dynamic", [False, True])
async def test_oidc_consent_does_not_authorize_local_passkey_enrollment(
    provider, tmp_path, monkeypatch, dynamic,
):
    from test_oidc import _authorize_params, _browser, _build
    from test_sso_identity import _idp_round_trip, _ticket

    idp, _ = provider
    app, owner = _build(tmp_path, monkeypatch, dynamic=dynamic)
    async with _browser(app) as browser:
        approved = await _idp_round_trip(
            browser, idp, "/oauth/oidc/start", _authorize_params(owner),
        )
        ticket = _ticket(approved)
        for action in ("options", "verify"):
            denied = await browser.post(f"/oauth/passkey/register/{action}", json={"ticket": ticket})
            assert denied.status_code == 403
            assert not denied.json()["ok"]
        final = await browser.post("/oauth/authorize/finalize", data={"ticket": ticket})
        assert final.status_code == 302 and "code=" in final.headers["location"]
