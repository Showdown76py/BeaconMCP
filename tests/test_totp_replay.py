"""TOTP replay-protection tests for :meth:`ClientStore.check_totp`.

A 6-digit TOTP code is valid for its whole 30s step (plus drift), so without
bookkeeping the same code could be redeemed twice. ``check_totp`` records
the last accepted timestep per SEED OWNER and rejects any non-newer code.
For delegated (DCR) clients the key is the owner, so two derived clients
cannot each spend the same code.

A replay reports ``REPLAY`` rather than ``INVALID`` so callers can avoid
charging it to the 5-strike lockout -- see ``test_dashboard_totp_replay.py``.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pyotp
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp.auth import ClientStore, TotpResult


@pytest.fixture()
def clients(tmp_path: Path) -> ClientStore:
    return ClientStore(tmp_path / "clients.json")


def test_first_use_accepts_then_replay_rejected(clients: ClientStore) -> None:
    client_id, _, seed = clients.create("human")
    code = pyotp.TOTP(seed).now()
    assert clients.verify_totp(client_id, code) is True
    # Same code, same step -> replay, must be rejected.
    assert clients.verify_totp(client_id, code) is False
    # And again.
    assert clients.verify_totp(client_id, code) is False


def test_fresh_code_in_later_step_accepted(clients: ClientStore) -> None:
    client_id, _, seed = clients.create("human")
    totp = pyotp.TOTP(seed)
    now = time.time()
    code_now = totp.at(now)
    code_next = totp.at(now + totp.interval)

    assert clients.verify_totp(client_id, code_now) is True
    # A code from the following 30s step is strictly newer -> accepted,
    # even though the current one was just spent.
    assert clients.verify_totp(client_id, code_next) is True
    # Replaying either of the now-consumed codes still fails.
    assert clients.verify_totp(client_id, code_now) is False
    assert clients.verify_totp(client_id, code_next) is False


def test_wrong_code_does_not_advance_step(clients: ClientStore) -> None:
    """A rejected (wrong) code must not poison the replay counter."""
    client_id, _, seed = clients.create("human")
    assert clients.verify_totp(client_id, "000000") is False
    # A subsequent valid current code is still accepted.
    code = pyotp.TOTP(seed).now()
    assert clients.verify_totp(client_id, code) is True


def test_replay_is_per_owner_not_per_client(clients: ClientStore) -> None:
    """Two derived clients delegating to one owner share the replay window:
    a code spent through one cannot be replayed through the other."""
    owner_id, _, owner_seed = clients.create("human")
    d1, _ = clients.create_dynamic(
        owner_client_id=owner_id, name="d1", registration_source="chatgpt:s1",
    )
    d2, _ = clients.create_dynamic(
        owner_client_id=owner_id, name="d2", registration_source="chatgpt:s2",
    )
    code = pyotp.TOTP(owner_seed).now()
    # First derived client spends the code.
    assert clients.verify_totp(d1, code) is True
    # Second derived client cannot replay the SAME owner code.
    assert clients.verify_totp(d2, code) is False
    # The owner itself cannot replay it either.
    assert clients.verify_totp(owner_id, code) is False


def test_distinct_owners_have_independent_windows(
    clients: ClientStore,
) -> None:
    """Replay state is keyed by owner: burning A's window leaves B's intact."""
    a_id, _, a_seed = clients.create("owner_a")
    b_id, _, b_seed = clients.create("owner_b")
    now = time.time()

    # A spends the current step; B has not been touched yet.
    assert clients.verify_totp(a_id, pyotp.TOTP(a_seed).at(now)) is True
    assert clients.verify_totp(a_id, pyotp.TOTP(a_seed).at(now)) is False
    # B's *current* code is still spendable despite A's window being burnt.
    assert clients.verify_totp(b_id, pyotp.TOTP(b_seed).at(now)) is True
    # And B's next step is unaffected by anything A did.
    step = pyotp.TOTP(b_seed).interval
    assert clients.verify_totp(b_id, pyotp.TOTP(b_seed).at(now + step)) is True


def test_replay_is_reported_distinctly_from_a_wrong_code(
    clients: ClientStore,
) -> None:
    """The dashboard needs to tell "already used" apart from "wrong", because
    only the latter may count towards the lockout."""
    client_id, _, seed = clients.create("human")
    code = pyotp.TOTP(seed).now()

    assert clients.check_totp(client_id, code) is TotpResult.OK
    assert clients.check_totp(client_id, code) is TotpResult.REPLAY
    assert clients.check_totp(client_id, "000000") is TotpResult.INVALID
    assert clients.check_totp(client_id, "abc") is TotpResult.INVALID
    assert clients.check_totp("no-such-client", code) is TotpResult.INVALID


def test_replay_survives_restart_and_owner_changes(tmp_path):
    path = tmp_path / "clients.json"
    initial = ClientStore(path)
    owner, _, seed = initial.create("owner")
    second = ClientStore(path)
    code = pyotp.TOTP(seed).now()
    assert initial.check_totp(owner, code) is TotpResult.OK
    connector, _ = second.create_dynamic(
        owner_client_id=owner, name="connector", registration_source="chatgpt:fixture",
    )
    assert second.check_totp(connector, code) is TotpResult.REPLAY
    assert ClientStore(path).check_totp(owner, code) is TotpResult.REPLAY


def test_separate_stores_share_one_totp_claim(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    path = tmp_path / "clients.json"
    initial = ClientStore(path)
    owner, _, seed = initial.create("owner")
    connector, _ = initial.create_dynamic(
        owner_client_id=owner, name="connector", registration_source="chatgpt:fixture",
    )
    code = pyotp.TOTP(seed).now()
    ready = Barrier(8)

    def verify(client):
        store = ClientStore(path)
        ready.wait(timeout=10)
        return store.check_totp(client, code)

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(verify, [owner, connector] * 4))
    assert outcomes.count(TotpResult.OK) == 1
    assert outcomes.count(TotpResult.REPLAY) == 7


def test_totp_verification_rechecks_owner_before_spending(tmp_path, monkeypatch):
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    owner, _, seed = store.create("owner")
    code = pyotp.TOTP(seed).now()
    verify = pyotp.TOTP.verify

    def revoke_during_verification(*args, **kwargs):
        valid = verify(*args, **kwargs)
        if valid:
            assert ClientStore(path).revoke(owner)
        return valid

    monkeypatch.setattr(pyotp.TOTP, "verify", revoke_during_verification)
    assert store.check_totp(owner, code) is TotpResult.INVALID
    assert not ClientStore(path).exists(owner)


async def test_failed_totp_commit_never_confirms_or_charges_lockout(tmp_path, monkeypatch):
    from test_oidc import _authorize_params, _browser
    from test_sso_identity import _build

    owner, secret, seed = ClientStore(tmp_path / "clients.json").create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    code = pyotp.TOTP(seed).now()
    credentials = {"client_id": owner, "client_secret": secret, "totp": code}

    def unavailable(self):
        raise OSError("fixture disk unavailable")

    async with _browser(app) as browser:
        with monkeypatch.context() as patch:
            patch.setattr(ClientStore, "_save", unavailable)
            await browser.get("/app/login")
            csrf = browser.cookies["beaconmcp_csrf_token"]
            attempts = (
                ("/app/login", {**credentials, "csrf_token": csrf}),
                ("/oauth/authorize", {**_authorize_params(owner), "totp": code}),
                ("/oauth/token", {**credentials, "grant_type": "client_credentials"}),
            )
            for url, data in attempts * 2:
                failed = await browser.post(url, data=data)
                assert failed.status_code == 503
                assert failed.json() == {"error": "temporarily_unavailable"}
                assert failed.headers["cache-control"] == "no-store"
                assert not browser.cookies.get("beaconmcp_session")

        successful = await browser.post(
            "/oauth/token", data={**credentials, "grant_type": "client_credentials"},
        )
        assert successful.status_code == 200
        assert successful.json()["access_token"]
