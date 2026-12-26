"""Browser cookies are random secrets. Only their digests belong in SQLite."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..utils import valid_timestamp
from .db import Database


SESSION_TTL_SECONDS = 90 * 24 * 3600  # 90 days
_UNSET = object()


def load_session_key(configured: str | None = None) -> bytes:
    """Load the AES master key from the env, returning 32 raw bytes.

    Raises ``RuntimeError`` if the env var is missing or malformed. We
    refuse to start with no key rather than auto-generate a fresh one,
    because that would silently invalidate every existing session.
    """
    raw = os.environ.get("BEACONMCP_SESSION_KEY", configured or "").strip()
    if not raw:
        raise RuntimeError(
            "BEACONMCP_SESSION_KEY is required to enable the dashboard. "
            "Run `openssl rand -base64 32` and set it in /opt/beaconmcp/.env."
        )
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            f"BEACONMCP_SESSION_KEY is not valid base64: {e}"
        ) from e
    if len(key) != 32:
        raise RuntimeError(
            f"BEACONMCP_SESSION_KEY must decode to 32 bytes, got {len(key)}."
        )
    return key


@dataclass
class Session:
    session_id: str
    client_id: str
    mcp_bearer: Optional[str] = field(repr=False)
    mcp_bearer_expires_at: Optional[float]
    created_at: float
    last_seen_at: float
    expires_at: float
    auth_time: Optional[float] = None
    cookie: str = field(default="", repr=False)

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at

    def bearer_valid(self, now: float | None = None) -> bool:
        if not self.mcp_bearer or not self.mcp_bearer_expires_at:
            return False
        return (time.time() if now is None else now) < self.mcp_bearer_expires_at


class SessionStore:

    def __init__(self, db: Database, key: bytes | None = None) -> None:
        self._db = db
        self._key = key if key is not None else load_session_key()
        if len(self._key) != 32:
            raise ValueError("session key must be 32 bytes")
        self._aes = AESGCM(self._key)

    @staticmethod
    def id_from_cookie(cookie: str | None) -> str:
        if not cookie or len(cookie) != 43 or not cookie.isascii():
            return ""
        return hashlib.sha256(cookie.encode("ascii")).hexdigest()

    def _encrypt(self, value: str, kind: str, session_id: str, client_id: str) -> bytes:
        nonce = os.urandom(12)
        aad = f"{kind}:{session_id}:{client_id}".encode()
        return nonce + self._aes.encrypt(nonce, value.encode(), aad)

    def _decrypt(self, row: sqlite3.Row, kind: str) -> str | None:
        blob = row[kind]
        if not isinstance(blob, bytes) or len(blob) < 28:
            return None
        aad = f"{kind}:{row['session_id']}:{row['client_id']}".encode()
        try:
            return self._aes.decrypt(blob[:12], blob[12:], aad).decode()
        except (InvalidTag, UnicodeDecodeError):
            return None

    def create(
        self,
        *,
        client_id: str,
        client_secret: str,
        mcp_bearer: str,
        bearer_ttl_seconds: int,
        user_agent: str | None,
        auth_time: float | None = None,
    ) -> Session:
        """Create and persist a new session, returning it."""
        cookie = secrets.token_urlsafe(32)
        session_id = self.id_from_cookie(cookie)
        now = time.time()
        bearer_expires = now + bearer_ttl_seconds
        expires = now + SESSION_TTL_SECONDS
        enc = self._encrypt(client_secret, "client_secret_enc", session_id, client_id)
        bearer = self._encrypt(mcp_bearer, "mcp_bearer", session_id, client_id)

        self._db.conn().execute(
            """
            INSERT INTO sessions (
              session_id, client_id, client_secret_enc,
              mcp_bearer, mcp_bearer_expires_at,
              created_at, last_seen_at, expires_at, user_agent, auth_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                client_id,
                enc,
                bearer,
                bearer_expires,
                now,
                now,
                expires,
                user_agent,
                auth_time,
            ),
        )

        return Session(
            session_id=session_id,
            cookie=cookie,
            client_id=client_id,
            mcp_bearer=mcp_bearer,
            mcp_bearer_expires_at=bearer_expires,
            created_at=now,
            last_seen_at=now,
            expires_at=expires,
            auth_time=auth_time,
        )

    def load(self, session_id: str, *, include_expired: bool = False) -> Session | None:
        if not session_id:
            return None
        row = self._db.conn().execute(
            """
            SELECT session_id, client_id, mcp_bearer, mcp_bearer_expires_at,
                   created_at, last_seen_at, expires_at, auth_time
              FROM sessions WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        if row is None or not valid_timestamp(row["expires_at"]):
            return None
        if not include_expired and row["expires_at"] <= time.time():
            self.delete(session_id)
            return None
        return self._session(row)

    def _session(self, row: sqlite3.Row) -> Session | None:
        if not all(valid_timestamp(row[key]) for key in ("created_at", "last_seen_at", "expires_at")):
            return None
        for key in ("auth_time", "mcp_bearer_expires_at"):
            if row[key] is not None and not valid_timestamp(row[key]):
                return None
        bearer = self._decrypt(row, "mcp_bearer")
        if bearer is None:
            return None
        return Session(
            session_id=row["session_id"],
            client_id=row["client_id"],
            mcp_bearer=bearer,
            mcp_bearer_expires_at=row["mcp_bearer_expires_at"],
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            expires_at=row["expires_at"],
            auth_time=row["auth_time"],
        )

    def get_client_secret(self, session_id: str) -> str | None:
        row = self._db.conn().execute(
            "SELECT session_id, client_id, client_secret_enc, expires_at FROM sessions "
            "WHERE session_id = ? AND expires_at > ?",
            (session_id, time.time()),
        ).fetchone()
        if row is None or not valid_timestamp(row["expires_at"]):
            return None
        return self._decrypt(row, "client_secret_enc")

    def update_bearer(
        self, session_id: str, *, mcp_bearer: str, bearer_ttl_seconds: int,
        expected_bearer: object = _UNSET,
    ) -> bool:
        conn = self._db.conn()
        row = conn.execute(
            "SELECT session_id, client_id, mcp_bearer, expires_at FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None or not valid_timestamp(row["expires_at"]):
            return False
        previous = self._decrypt(row, "mcp_bearer")
        if previous is None or (expected_bearer is not _UNSET and previous != expected_bearer):
            return False
        bearer = self._encrypt(mcp_bearer, "mcp_bearer", session_id, row["client_id"])
        now = time.time()
        changed = conn.execute(
            """
            UPDATE sessions
               SET mcp_bearer = ?, mcp_bearer_expires_at = ?, last_seen_at = ?
             WHERE session_id = ? AND expires_at > ? AND expires_at = ? AND mcp_bearer = ? AND client_id = ?
            """,
            (bearer, now + bearer_ttl_seconds, now, session_id, now,
             row["expires_at"], row["mcp_bearer"], row["client_id"]),
        )
        return changed.rowcount == 1

    def touch(self, session_id: str) -> None:
        self._db.conn().execute(
            "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?",
            (time.time(), session_id),
        )

    def retire(self, session_id: str) -> tuple[str, str | None] | None:
        # read and delete under one writer lock so a concurrent refresh cannot be lost
        with self._db.conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT session_id, client_id, mcp_bearer FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            return row["client_id"], self._decrypt(row, "mcp_bearer")

    def delete(self, session_id: str) -> str | None:
        retired = self.retire(session_id)
        return retired[1] if retired else None

    def delete_all_for_client(self, client_id: str) -> list[str]:
        """Delete every session for a client_id. Returns the revoked bearers."""
        with self._db.conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT session_id, client_id, mcp_bearer FROM sessions WHERE client_id = ?",
                (client_id,),
            ).fetchall()
            conn.execute("DELETE FROM sessions WHERE client_id = ?", (client_id,))
            return [value for row in rows if (value := self._decrypt(row, "mcp_bearer"))]

    def list_for_client(self, client_id: str) -> list[Session]:
        rows = self._db.conn().execute(
            """
            SELECT session_id, client_id, mcp_bearer, mcp_bearer_expires_at,
                   created_at, last_seen_at, expires_at, auth_time
              FROM sessions WHERE client_id = ? AND expires_at > ?
              ORDER BY last_seen_at DESC
            """,
            (client_id, time.time()),
        ).fetchall()
        return [session for row in rows if (session := self._session(row)) is not None]

    def cleanup_expired(self) -> int:
        cur = self._db.conn().execute(
            "DELETE FROM sessions WHERE expires_at <= ?", (time.time(),)
        )
        return cur.rowcount or 0
