import pyotp
import pytest

from beaconmcp import auth
from test_oidc import _browser
from test_sso_identity import _build


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
async def test_dashboard_refuses_a_stale_registry_and_recovers(tmp_path, monkeypatch, damage):
    path = tmp_path / "clients.json"
    owner, secret, seed = auth.ClientStore(path).create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    store = auth._active_token_store
    named, _ = store.issue(owner, name="fixture")
    async with _browser(app) as browser:
        await browser.get("/app/login")
        response = await browser.post("/app/login", data={
            "client_id": owner, "client_secret": secret,
            "csrf_token": browser.cookies["beaconmcp_csrf_token"],
            "totp": pyotp.TOTP(seed).now(),
        })
        assert response.status_code == 303
        assert (await browser.get("/app/tokens")).status_code == 200
        snapshot = path.read_bytes()
        if damage == "missing":
            path.unlink()
        else:
            path.write_text("{")
        try:
            page = await browser.get("/app/tokens")
            revoke = await browser.post("/app/tokens/revoke", data={
                "csrf_token": browser.cookies["beaconmcp_csrf_token"],
                "token_prefix": named[:12],
            })
            assert (page.status_code, revoke.status_code, store.validate_for_request(named) is not None) == (
                503, 503, True,
            )
            for response in (page, revoke):
                assert response.headers["cache-control"] == "no-store"
        finally:
            path.write_bytes(snapshot)
        assert (await browser.get("/app/tokens")).status_code == 200
        path.unlink()
        try:
            response = await browser.post("/app/logout", data={"csrf_token": browser.cookies["beaconmcp_csrf_token"]})
            assert response.status_code == 303
            assert not browser.cookies.get("beaconmcp_session")
        finally:
            path.write_bytes(snapshot)
