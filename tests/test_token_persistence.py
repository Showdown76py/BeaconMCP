"""Unit tests for TokenStore named-token persistence (SQLite)."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from beaconmcp.auth import TokenCapExceeded, TokenStore, _hash_secret


def test_named_token_survives_restart(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db)
    token, _ = store.issue("client-a", name="laptop")

    reborn = TokenStore(db_path=db)
    assert reborn.validate(token) == "client-a"


def test_internal_bearer_does_not_persist(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db)
    session, _ = store.issue("client-a")  # unnamed: dashboard session bearer

    reborn = TokenStore(db_path=db)
    assert reborn.validate(session) is None


def test_db_file_is_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    TokenStore(db_path=db)
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_revoked_token_not_resurrected_by_restart(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db)
    token, _ = store.issue("client-a", name="laptop")
    store.revoke(token)
    # Still valid in-process during the grace window...
    assert store.validate(token) == "client-a"
    # ...but a restart inside that window must not bring it back.
    reborn = TokenStore(db_path=db)
    assert reborn.validate(token) is None


def test_expired_rows_dropped_on_load(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db)
    token, _ = store.issue("client-a", name="laptop")
    # Force expiry, then simulate the process being down past the TTL.
    store._tokens[_hash_secret(token)].expires_at = 1.0
    store._persist(store._tokens[_hash_secret(token)])

    reborn = TokenStore(db_path=db)
    assert reborn.validate(token) is None
    assert reborn._db is not None
    rows = reborn._db.execute("SELECT COUNT(*) FROM named_tokens").fetchone()
    assert rows[0] == 0


def test_named_cap_enforced_after_reload(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db)
    for i in range(TokenStore.NAMED_TOKEN_CAP):
        store.issue("client-b", name=f"t{i}")

    reborn = TokenStore(db_path=db)
    with pytest.raises(TokenCapExceeded):
        reborn.issue("client-b", name="one-too-many")


def test_named_token_uses_configured_ttl(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db, named_token_ttl=7200)
    _, expires_in = store.issue("client-a", name="laptop")
    assert expires_in == 7200


def test_internal_bearer_keeps_24h_ttl_regardless(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db, named_token_ttl=7200)
    _, expires_in = store.issue("client-a")  # unnamed: session bearer
    assert expires_in == TokenStore.TOKEN_TTL


def test_named_ttl_defaults_to_30_days(tmp_path: Path) -> None:
    store = TokenStore(db_path=tmp_path / "tokens.db")
    _, expires_in = store.issue("client-a", name="laptop")
    assert expires_in == TokenStore.NAMED_TOKEN_TTL == 3600 * 24 * 30


def test_named_ttl_zero_means_no_expiry(tmp_path: Path) -> None:
    db = tmp_path / "tokens.db"
    store = TokenStore(db_path=db, named_token_ttl=0)
    token, expires_in = store.issue("client-a", name="forever")
    assert expires_in == 0
    assert store.validate(token) == "client-a"
    # Internal session bearers are unaffected by the named TTL.
    _, session_ttl = store.issue("client-a")
    assert session_ttl == TokenStore.TOKEN_TTL

    # The infinite expiry must survive the SQLite round-trip.
    reborn = TokenStore(db_path=db, named_token_ttl=0)
    assert reborn.validate(token) == "client-a"
    # And revocation must still kill it.
    assert reborn.revoke(token) is True
    final = TokenStore(db_path=db, named_token_ttl=0)
    assert final.validate(token) is None


def test_unwritable_db_degrades_to_memory_only(tmp_path: Path) -> None:
    target = tmp_path / "blocked"
    target.write_text("not a directory")
    store = TokenStore(db_path=target / "tokens.db")
    assert store._db is None
    # The store keeps working in-memory.
    token, _ = store.issue("client-c", name="laptop")
    assert store.validate(token) == "client-c"


def test_revoke_is_seen_by_an_already_running_peer(tmp_path: Path):
    db = tmp_path / "tokens.db"
    writer = TokenStore(db)
    token, _ = writer.issue("client", name="fixture")
    oauth = writer.issue_oauth("client", refresh=True)
    peer = TokenStore(db)
    internal, _ = peer.issue("client")
    assert writer.revoke_named(token[:12], "client")
    assert writer.revoke(oauth.access_token)
    assert peer.validate(token) is None
    assert peer.count_named("client") == 0
    assert peer.validate(oauth.access_token) is None
    assert peer.family_of(oauth.refresh_token) is None
    assert peer.validate(internal) == "client"


def test_named_token_cap_applies_across_stores(tmp_path: Path):
    db = tmp_path / "tokens.db"
    writer = TokenStore(db)
    peer = TokenStore(db)
    for index in range(writer.NAMED_TOKEN_CAP):
        writer.issue("client", name=f"fixture-{index}")
    with pytest.raises(TokenCapExceeded):
        peer.issue("client", name="extra")
    assert len(TokenStore(db).list_named("client")) == writer.NAMED_TOKEN_CAP


def test_rotation_does_not_fork_an_already_rotated_family(tmp_path: Path):
    from beaconmcp.auth import RefreshTokenError

    db = tmp_path / "tokens.db"
    writer = TokenStore(db)
    first = writer.issue_oauth("client", refresh=True)
    peer = TokenStore(db)
    rotated = writer.refresh(first.refresh_token, "client")
    with pytest.raises(RefreshTokenError, match="reused"):
        peer.refresh(first.refresh_token, "client")
    assert writer.validate(rotated.access_token) is None
    with pytest.raises(RefreshTokenError):
        writer.refresh(first.refresh_token, "client")
    assert TokenStore(db).family_of(rotated.refresh_token) is None


def test_failed_rotation_keeps_the_previous_pair_and_no_partial_rows(tmp_path: Path):
    db = tmp_path / "tokens.db"
    store = TokenStore(db)
    first = store.issue_oauth("client", refresh=True)
    assert store._db is not None
    store._db.execute("""
        CREATE TEMP TRIGGER fail_rotation BEFORE INSERT ON refresh_tokens
        WHEN NEW.used = 0 BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END
    """)
    with pytest.raises(OSError):
        store.refresh(first.refresh_token, "client")
    store._db.execute("DROP TRIGGER fail_rotation")
    assert store._db.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone() == (1,)
    assert store._db.execute("SELECT used FROM refresh_tokens").fetchall() == [(0,)]
    assert not store._db.in_transaction
    retry = store.refresh(first.refresh_token, "client")
    assert TokenStore(db).validate(retry.access_token) == "client"


def test_failed_named_revocation_is_reported_and_retryable(tmp_path: Path):
    import sqlite3

    db = tmp_path / "tokens.db"
    store = TokenStore(db)
    named, _ = store.issue("client", name="fixture")
    assert store._db is not None
    store._db.execute("PRAGMA busy_timeout=0")
    with sqlite3.connect(db) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(OSError):
            store.revoke_named(named[:12], "client")
        with pytest.raises(OSError):
            store.issue("client", name="extra")
    assert store.count_named("client") == 1
    assert store.revoke_named(named[:12], "client")
    assert TokenStore(db).validate(named) is None


def test_peer_activity_preserves_local_retry_grace(tmp_path: Path):
    db = tmp_path / "tokens.db"
    store = TokenStore(db)
    first = store.issue_oauth("client", refresh=True)
    rotated = store.refresh(first.refresh_token, "client")
    TokenStore(db).issue("other", name="fixture")
    assert store.refresh(first.refresh_token, "client") == rotated


def test_http_startup_refuses_missing_token_storage(tmp_path, monkeypatch):
    from test_mcp_http_stack import _build_stack
    (tmp_path / "tokens.db").mkdir()
    with pytest.raises(OSError, match="token storage"):
        _build_stack(tmp_path, monkeypatch)


async def test_failed_storage_does_not_confirm_dashboard_or_oauth(tmp_path, monkeypatch):
    import sqlite3

    import pyotp

    from beaconmcp import auth
    from test_oidc import _browser
    from test_sso_identity import _build

    owner, secret, seed = auth.ClientStore(tmp_path / "clients.json").create("owner")
    app, _ = _build(tmp_path, monkeypatch)
    store = auth._active_token_store
    named, _ = store.issue(owner, name="named")
    oauth = store.issue_oauth(owner, refresh=True)
    assert store._db is not None
    store._db.execute("PRAGMA busy_timeout=0")
    async with _browser(app) as browser:
        await browser.get("/app/login")
        response = await browser.post("/app/login", data={
            "client_id": owner, "client_secret": secret,
            "csrf_token": browser.cookies["beaconmcp_csrf_token"],
            "totp": pyotp.TOTP(seed).now(),
        })
        assert response.status_code == 303
        data = {
            "csrf_token": browser.cookies["beaconmcp_csrf_token"], "token_prefix": named[:12],
        }
        with sqlite3.connect(tmp_path / "tokens.db") as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            revoke = await browser.post("/app/tokens/revoke", data=data)
            refresh = await browser.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": owner, "client_secret": secret,
                "refresh_token": oauth.refresh_token,
            })
            for failure in (revoke, refresh):
                assert failure.status_code == 503
                assert failure.json() == {"error": "temporarily_unavailable"}
                assert failure.headers["cache-control"] == "no-store"
        assert store.validate(named) == owner
        assert (await browser.post("/app/tokens/revoke", data=data)).status_code == 303
        assert TokenStore(tmp_path / "tokens.db").validate(named) is None


def test_named_credentials_are_not_in_records_or_the_sqlite_file(tmp_path):
    path = tmp_path / "tokens.db"
    store = TokenStore(path, require_persistence=True)
    issued, _ = store.issue("operator", name="workstation")
    listed, = store.list_named("operator")
    assert listed.token == issued[:12]
    assert issued not in repr(listed)
    assert issued.encode() not in path.read_bytes()
    assert store.validate_for_request(listed.token) is None
    listed.client_id = "unrelated"
    assert store.validate_for_request(issued) == "operator"
    restored = TokenStore(path, require_persistence=True)
    assert restored.validate_for_request(issued) == "operator"
    assert restored.validate_for_request(restored.list_named("operator")[0].token) is None
    assert restored.revoke_named(issued, "operator")
    assert store.validate_for_request(issued) is None


def test_named_legacy_upgrade_keeps_the_credential_and_discards_the_cleartext(tmp_path):
    import secrets
    import sqlite3

    path = tmp_path / "tokens.db"
    issued = secrets.token_hex(32)
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE named_tokens(token TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
            "name TEXT NOT NULL, expires_at REAL NOT NULL, created_at REAL NOT NULL)"
        )
        db.execute("INSERT INTO named_tokens VALUES (?,?,?,?,?)",
                   (issued, "operator", "workstation", 1e15, 123.0))
    store = TokenStore(path, require_persistence=True)
    assert store.validate_for_request(issued) == "operator"
    assert issued.encode() not in path.read_bytes()
    restored = TokenStore(path, require_persistence=True)
    assert restored.validate_for_request(issued) == "operator"
    assert restored.list_named("operator")[0].created_at == 123.0
    assert all(restored.validate_for_request(value) is None for value in
               restored._db.execute("SELECT token_hash, prefix FROM named_tokens").fetchone())
    assert restored.revoke_named(issued[:12], "operator")
    assert store.validate_for_request(issued) is None


def test_prefix_collisions_refuse_ambiguous_revocation(tmp_path, monkeypatch):
    import secrets

    values = iter(("a" * 64, "a" * 12 + "b" * 52))
    monkeypatch.setattr(secrets, "token_hex", lambda _: next(values))
    store = TokenStore(tmp_path / "tokens.db", require_persistence=True)
    first, _ = store.issue("owner", name="first")
    second, _ = store.issue("owner", name="second")
    assert not store.revoke_named(first[:12], "owner")
    assert store.revoke_named(first, "owner")
    assert store.validate_for_request(second) == "owner"


def test_token_db_refuses_hardlinks_before_changing_a_file(tmp_path):
    target = tmp_path / "other"
    target.touch()
    target.chmod(0o640)
    path = tmp_path / "tokens.db"
    path.hardlink_to(target)
    with pytest.raises(OSError):
        TokenStore(path, require_persistence=True)
    assert not target.read_bytes()
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


def test_invalid_legacy_upgrade_keeps_the_original_table(tmp_path):
    import sqlite3

    path = tmp_path / "tokens.db"
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE named_tokens(token TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
            "name TEXT NOT NULL, expires_at REAL NOT NULL, created_at REAL NOT NULL)"
        )
        db.execute("INSERT INTO named_tokens VALUES (NULL,'owner','broken',1e15,1)")
    with pytest.raises(OSError):
        TokenStore(path, require_persistence=True)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT token,name FROM named_tokens").fetchall() == [(None, "broken")]
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='legacy_named_tokens'").fetchone()


def test_memory_session_can_still_be_revoked_while_named_storage_is_busy(tmp_path):
    import sqlite3

    path = tmp_path / "tokens.db"
    store = TokenStore(path, require_persistence=True)
    session, _ = store.issue("operator")
    store._db.execute("PRAGMA busy_timeout=0")
    with sqlite3.connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        assert store.revoke(session)
        assert not store.validate_for_request(session)
