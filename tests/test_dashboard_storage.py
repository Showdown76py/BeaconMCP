from __future__ import annotations

import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from beaconmcp.dashboard.db import Database, _migrate
from beaconmcp.dashboard.session import SessionStore


def _session(store, name="alice"):
    return store.create(
        client_id=name, client_secret=f"{name}-secret", mcp_bearer=f"{name}-bearer",
        bearer_ttl_seconds=900, user_agent="fixture",
    )


def test_stored_values_are_not_reusable_credentials(tmp_path):
    db = Database(tmp_path / "dashboard.db")
    key = os.urandom(32)
    store = SessionStore(db, key)
    session = _session(store)
    row = db.conn().execute("SELECT * FROM sessions").fetchone()
    assert isinstance(row["mcp_bearer"], bytes)
    assert b"alice-bearer" not in row["mcp_bearer"]
    assert session.cookie and session.cookie not in tuple(row)
    assert store.id_from_cookie(session.cookie) == session.session_id
    assert store.load(store.id_from_cookie(row["session_id"])) is None
    other = SessionStore(Database(tmp_path / "dashboard.db"), key)
    restored = other.load(other.id_from_cookie(session.cookie))
    assert restored.mcp_bearer == "alice-bearer"
    assert not restored.cookie
    assert "alice-bearer" not in repr(session) and session.cookie not in repr(session)
    assert SessionStore(db, os.urandom(32)).load(session.session_id) is None


def test_secrets_and_bearers_are_bound_to_field_session_and_owner(tmp_path):
    db = Database(tmp_path / "dashboard.db")
    store = SessionStore(db, os.urandom(32))
    alice = _session(store)
    second = _session(store)
    bob = _session(store, "bob")
    conn = db.conn()
    row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (alice.session_id,)).fetchone()
    for target in (second, bob):
        conn.execute(
            "UPDATE sessions SET client_secret_enc=?, mcp_bearer=? WHERE session_id=?",
            (row["client_secret_enc"], row["mcp_bearer"], target.session_id),
        )
        assert store.get_client_secret(target.session_id) is None
        assert store.load(target.session_id) is None
        assert not store.update_bearer(
            target.session_id, mcp_bearer="replacement", bearer_ttl_seconds=500,
        )
        assert store.delete(target.session_id) is None
    conn.execute("UPDATE sessions SET mcp_bearer=client_secret_enc")
    assert store.load(alice.session_id) is None


def test_refresh_winner_is_encrypted_and_retired_exactly_once(tmp_path):
    path = tmp_path / "dashboard.db"
    key = os.urandom(32)
    store = SessionStore(Database(path), key)
    session = _session(store)

    def update(index):
        other = SessionStore(Database(path), key)
        return other.update_bearer(
            session.session_id, mcp_bearer=f"rotated-{index}", bearer_ttl_seconds=3600,
            expected_bearer=session.mcp_bearer,
        )

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(update, range(8)))
    assert results.count(True) == 1
    bearer = f"rotated-{results.index(True)}"
    row = store._db.conn().execute("SELECT mcp_bearer FROM sessions").fetchone()
    assert isinstance(row[0], bytes) and bearer.encode() not in row[0]
    assert store.delete_all_for_client("alice") == [bearer]
    assert not store.retire(session.session_id)


def test_v7_upgrade_retires_legacy_sessions_once_and_keeps_history(tmp_path):
    path = tmp_path / "dashboard.db"
    db = Database(path)
    conn = db.conn()
    conn.execute(
        "INSERT INTO sessions(session_id,client_id,client_secret_enc,mcp_bearer,"
        "created_at,last_seen_at,expires_at) VALUES('legacy','alice',?,'temporary',1,1,1e15)",
        (b"legacy-secret",),
    )
    conn.execute(
        "INSERT INTO conversations(id,client_id,title,created_at,updated_at) "
        "VALUES ('prior','alice','Important',1,1)"
    )
    conn.execute("PRAGMA user_version=7")
    upgraded = Database(path)
    assert upgraded.conn().execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    assert upgraded.conn().execute("SELECT title FROM conversations").fetchone()[0] == "Important"
    key = os.urandom(32)
    fresh = _session(SessionStore(upgraded, key))
    assert SessionStore(Database(path), key).load(fresh.session_id)


def test_failed_schema_upgrade_does_not_commit_earlier_steps():
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("CREATE TABLE conversations(id TEXT PRIMARY KEY, client_id TEXT, updated_at REAL)")
    with pytest.raises(sqlite3.OperationalError, match="model"):
        _migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sessions'").fetchone()
    assert not conn.in_transaction


def test_future_schema_refused_without_changes(tmp_path):
    path = tmp_path / "dashboard.db"
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA user_version=1000")
    with pytest.raises(RuntimeError, match="newer"):
        Database(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1000


def test_existing_database_is_private_before_sqlite_opens_it(tmp_path, monkeypatch):
    path = tmp_path / "dashboard.db"
    path.touch()
    path.chmod(0o644)
    connect = sqlite3.connect

    def checked(*args, **kwargs):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        return connect(*args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", checked)
    db = Database(path)
    db.conn()
    for part in tmp_path.glob("dashboard.db*"):
        assert stat.S_IMODE(part.stat().st_mode) == 0o600


def test_does_not_change_permissions_through_a_link(tmp_path):
    target = tmp_path / "other"
    target.touch()
    target.chmod(0o640)
    path = tmp_path / "dashboard.db"
    path.symlink_to(target)
    with pytest.raises(OSError):
        Database(path)
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert not target.read_bytes()
