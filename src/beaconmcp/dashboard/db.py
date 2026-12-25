"""SQLite connection helper and schema migrations for the dashboard.

One database holds everything dashboard-related: sessions, conversations,
messages. WAL mode for concurrent reads while a chat stream writes.
"""

from __future__ import annotations

import os
import sqlite3
import stat
import threading
from pathlib import Path

DEFAULT_DB_PATH = Path("/opt/beaconmcp/dashboard.db")


def db_path() -> Path:
    override = os.environ.get("BEACONMCP_DASHBOARD_DB")
    return Path(override) if override else DEFAULT_DB_PATH


_LATEST_VERSION = 8


def _apply_schema(conn: sqlite3.Connection, script: str) -> None:
    # executescript would commit the first half of a failed migration
    sql = ""
    for line in script.splitlines(keepends=True):
        sql += line
        if sqlite3.complete_statement(sql):
            conn.execute(sql)
            sql = ""
    if sql.strip():
        raise ValueError("incomplete dashboard schema")


def _migrate(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        _upgrade(conn)


def _upgrade(conn: sqlite3.Connection) -> None:
    cur = conn.execute("PRAGMA user_version")
    version = cur.fetchone()[0]
    if version > _LATEST_VERSION:
        raise RuntimeError("Dashboard database is newer than this BeaconMCP version")
    if version == _LATEST_VERSION:
        return

    if version < 1:
        _apply_schema(conn,
            """
            CREATE TABLE IF NOT EXISTS sessions (
              session_id            TEXT PRIMARY KEY,
              client_id             TEXT NOT NULL,
              client_secret_enc     BLOB NOT NULL,
              mcp_bearer            BLOB,
              mcp_bearer_expires_at REAL,
              created_at            REAL NOT NULL,
              last_seen_at          REAL NOT NULL,
              expires_at            REAL NOT NULL,
              user_agent            TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_client
              ON sessions(client_id);

            CREATE TABLE IF NOT EXISTS conversations (
              id              TEXT PRIMARY KEY,
              client_id       TEXT NOT NULL,
              title           TEXT,
              model           TEXT NOT NULL DEFAULT 'gemini-3.6-flash',
              thinking_effort TEXT NOT NULL DEFAULT 'low',
              created_at      REAL NOT NULL,
              updated_at      REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_conv_client
              ON conversations(client_id, updated_at DESC);

            CREATE TABLE IF NOT EXISTS messages (
              id               TEXT PRIMARY KEY,
              conversation_id  TEXT NOT NULL
                                 REFERENCES conversations(id) ON DELETE CASCADE,
              role             TEXT NOT NULL,
              content          TEXT,
              tool_calls       TEXT,
              thinking_summary TEXT,
              model            TEXT,
              effort           TEXT,
              created_at       REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_msg_conv
              ON messages(conversation_id, created_at);
            """
        )

    if version < 2:
        # Google's real Gemini 3 model IDs are suffixed `-preview` at the
        # time of writing. The initial schema shipped without the suffix;
        # migrate existing rows so stored conversations/messages keep
        # resolving to a real model the API accepts.
        conn.execute(
            "UPDATE conversations SET model = 'gemini-3-flash-preview' "
            "WHERE model = 'gemini-3-flash'"
        )
        conn.execute(
            "UPDATE conversations SET model = 'gemini-3.1-pro-preview' "
            "WHERE model = 'gemini-3.1-pro'"
        )
        conn.execute(
            "UPDATE messages SET model = 'gemini-3-flash-preview' "
            "WHERE model = 'gemini-3-flash'"
        )
        conn.execute(
            "UPDATE messages SET model = 'gemini-3.1-pro-preview' "
            "WHERE model = 'gemini-3.1-pro'"
        )

    if version < 3:
        # Usage accounting: a per-turn ledger + a materialized 5h session
        # row per client. The ledger is the source of truth (used for the
        # rolling 7-day window); the session row avoids a GROUP BY scan
        # on every pre-turn budget check.
        _apply_schema(conn,
            """
            CREATE TABLE IF NOT EXISTS usage_events (
              id               TEXT PRIMARY KEY,
              client_id        TEXT NOT NULL,
              conversation_id  TEXT,
              message_id       TEXT,
              ts               REAL NOT NULL,
              model            TEXT NOT NULL,
              prompt_tokens    INTEGER NOT NULL DEFAULT 0,
              cached_tokens    INTEGER NOT NULL DEFAULT 0,
              output_tokens    INTEGER NOT NULL DEFAULT 0,
              cost_usd         REAL NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_usage_client_ts
              ON usage_events(client_id, ts DESC);

            CREATE TABLE IF NOT EXISTS usage_5h_sessions (
              client_id      TEXT PRIMARY KEY,
              started_at     REAL NOT NULL,
              last_event_at  REAL NOT NULL,
              cost_usd       REAL NOT NULL DEFAULT 0
            );
            """
        )

    if version < 4:
        # OAuth Dynamic Client Registration bootstrap slugs: one row per
        # single-use URL minted from the dashboard for a client that needs
        # DCR (e.g. ChatGPT). See ``dashboard.dyn_reg`` for the lifecycle.
        _apply_schema(conn,
            """
            CREATE TABLE IF NOT EXISTS oauth_dynamic_slugs (
              slug                 TEXT PRIMARY KEY,
              label                TEXT NOT NULL,
              owner_client_id      TEXT NOT NULL,
              created_at           REAL NOT NULL,
              expires_at           REAL NOT NULL,
              used_at              REAL,
              resulting_client_id  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_slugs_owner
              ON oauth_dynamic_slugs(owner_client_id, created_at DESC);
            """
        )

    if version < 5:
        # WebAuthn credentials, one row per registered passkey. The public
        # key and signature counter are all we need to verify assertions;
        # nothing here is secret (a public key is public), but the table
        # still lives in the 0600 dashboard database because knowing which
        # credentials a client owns is useful to an attacker.
        _apply_schema(conn,
            """
            CREATE TABLE IF NOT EXISTS passkeys (
              credential_id  TEXT PRIMARY KEY,
              client_id      TEXT NOT NULL,
              public_key     BLOB NOT NULL,
              sign_count     INTEGER NOT NULL DEFAULT 0,
              transports     TEXT,
              label          TEXT NOT NULL,
              created_at     REAL NOT NULL,
              last_used_at   REAL,
              backed_up      INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_passkeys_client
              ON passkeys(client_id, created_at DESC);
            """
        )

    if version < 6:
        # Gemini 2.5 and gemini-3-flash-preview left the model picker when
        # 3.6 Flash and 3.5 Flash-Lite went GA. ``conversations.model`` is
        # the model the *next* turn will use, so a conversation left on a
        # retired id would fail validation and silently fall back; move it
        # to the closest current model instead.
        #
        # ``messages.model`` is deliberately NOT rewritten: it records
        # which model actually produced a reply, and that is history, not
        # configuration. Migration 2 rewrote it because those were renames
        # of the same model; these are substitutions.
        for old, new in (
            ("gemini-2.5-flash", "gemini-3.6-flash"),
            ("gemini-3-flash-preview", "gemini-3.6-flash"),
            ("gemini-2.5-pro", "gemini-3.1-pro-preview"),
        ):
            conn.execute(
                "UPDATE conversations SET model = ? WHERE model = ?",
                (new, old),
            )

    if version < 7:
        # when the IdP last really authenticated an sso user (id_token
        # auth_time). drives the dashboard step-up, see app._sso_step_up_error
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        if cols and "auth_time" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN auth_time REAL")

    if version < 8 and conn.execute("PRAGMA table_info(sessions)").fetchone():
        # v7 used the primary key as a browser credential
        conn.execute("DELETE FROM sessions")

    conn.execute(f"PRAGMA user_version = {_LATEST_VERSION}")


class Database:
    """Thread-safe SQLite wrapper.

    sqlite3 connections are not safe to share across threads by default. We
    cache one connection per thread; Starlette runs handlers in a thread pool
    by default, so this matches the access pattern.
    """

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or db_path()
        self._path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self._local = threading.local()
        conn = self._connect()
        try:
            _migrate(conn)
        finally:
            conn.close()

    def _restrict_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = self._path.with_name(self._path.name + suffix)
            # closing a second descriptor could release sqlite's process locks
            try:
                info = path.lstat()
            except FileNotFoundError:
                if suffix:
                    continue
                try:
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                except FileExistsError:
                    info = path.lstat()
                else:
                    os.close(fd)
                    continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("dashboard files must be private regular files")
            if stat.S_IMODE(info.st_mode) != 0o600:
                try:
                    os.chmod(path, 0o600, follow_symlinks=False)
                except FileNotFoundError:
                    if not suffix:
                        raise

    def _connect(self) -> sqlite3.Connection:
        self._restrict_permissions()
        conn = sqlite3.connect(
            str(self._path),
            isolation_level=None,  # autocommit; we manage transactions explicitly
            check_same_thread=False,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA foreign_keys = ON")
            return conn
        except BaseException:
            conn.close()
            raise

    def conn(self) -> sqlite3.Connection:
        existing = getattr(self._local, "conn", None)
        if existing is None:
            existing = self._connect()
            self._local.conn = existing
        return existing
