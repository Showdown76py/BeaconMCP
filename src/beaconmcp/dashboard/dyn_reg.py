"""Bootstrap slugs for OAuth Dynamic Client Registration.

ChatGPT (and other MCP clients that hard-wire RFC 7591 DCR) cannot accept
a pre-shared bearer or client_id. This module mints short-lived, single-
use "connector slugs": the dashboard hands the human a one-off URL of the
shape ``https://<host>/mcp/c/<slug>``; when the MCP client discovers the
OAuth metadata under that path, it is pointed at a slug-scoped register
endpoint that consumes the slug atomically and provisions a dynamic
client bound to the human who minted the slug.

The slug itself carries no authority — stealing one only lets an attacker
register a dynamic client, which they still cannot authorize without the
owner's TOTP. The slug's single-use + short-TTL contract is enforced by a
single ``UPDATE ... WHERE used_at IS NULL`` in SQLite so concurrent claims
deterministically have one winner.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .db import Database


SLUG_TTL_SECONDS = 15 * 60  # 15 min - long enough to copy-paste + DCR, short enough to rot fast.


@dataclass
class DynamicSlug:
    slug: str
    label: str
    owner_client_id: str
    created_at: float
    expires_at: float
    used_at: float | None
    resulting_client_id: str | None

    @property
    def cancel_id(self) -> str:
        # only the initial response should contain the bootstrap secret
        return hashlib.sha256(self.slug.encode()).hexdigest()


class PendingLimitReached(Exception):
    pass


class SlugAlreadyConsumed(Exception):
    """Raised when a slug is re-used or expired at claim time."""


class DynamicSlugStore:
    """Thin wrapper around the ``oauth_dynamic_slugs`` table."""

    TTL_SECONDS = SLUG_TTL_SECONDS
    MAX_PENDING = 50

    def __init__(self, database: "Database") -> None:
        self._db = database

    # --- mint / list / revoke (dashboard side) ---------------------------

    def mint(self, *, owner_client_id: str, label: str) -> DynamicSlug:
        slug = secrets.token_urlsafe(24)
        now = time.time()
        row = DynamicSlug(
            slug=slug,
            label=label,
            owner_client_id=owner_client_id,
            created_at=now,
            expires_at=now + self.TTL_SECONDS,
            used_at=None,
            resulting_client_id=None,
        )
        result = self._db.conn().execute(
            "INSERT INTO oauth_dynamic_slugs "
            "(slug, label, owner_client_id, created_at, expires_at, "
            " used_at, resulting_client_id) "
            "SELECT ?, ?, ?, ?, ?, NULL, NULL "
            "WHERE (SELECT count(*) FROM oauth_dynamic_slugs "
            "WHERE owner_client_id = ? AND used_at IS NULL AND expires_at > ?) < ?",
            (
                row.slug, row.label, row.owner_client_id, row.created_at, row.expires_at,
                owner_client_id, now, self.MAX_PENDING,
            ),
        )
        if result.rowcount != 1:
            raise PendingLimitReached
        return row

    def list_for_owner(self, owner_client_id: str) -> list[DynamicSlug]:
        cur = self._db.conn().execute(
            "SELECT slug, label, owner_client_id, created_at, expires_at, "
            "       used_at, resulting_client_id "
            "FROM oauth_dynamic_slugs "
            "WHERE owner_client_id = ? "
            "ORDER BY created_at DESC "
            "LIMIT 50",
            (owner_client_id,),
        )
        return [DynamicSlug(**dict(r)) for r in cur.fetchall()]

    def pending_for_owner(self, owner_client_id: str) -> list[DynamicSlug]:
        cur = self._db.conn().execute(
            "SELECT slug, label, owner_client_id, created_at, expires_at, "
            "       used_at, resulting_client_id "
            "FROM oauth_dynamic_slugs "
            "WHERE owner_client_id = ? AND used_at IS NULL AND expires_at > ? "
            "ORDER BY created_at DESC",
            (owner_client_id, time.time()),
        )
        return [DynamicSlug(**dict(r)) for r in cur.fetchall()]

    def delete_unused(self, slug: str, owner_client_id: str) -> bool:
        """Remove a slug that was never consumed (user gave up). Returns True
        on success. Consumed slugs survive as an audit trail; revoke the
        derived client instead if you want to break access."""
        cur = self._db.conn().execute(
            "DELETE FROM oauth_dynamic_slugs "
            "WHERE slug = ? AND owner_client_id = ? AND used_at IS NULL",
            (slug, owner_client_id),
        )
        return cur.rowcount > 0

    def prune_expired(self) -> int:
        """Drop unused, expired rows. Returns the number removed."""
        cur = self._db.conn().execute(
            "DELETE FROM oauth_dynamic_slugs "
            "WHERE used_at IS NULL AND expires_at <= ?",
            (time.time(),),
        )
        return cur.rowcount

    # --- DCR path (OAuth side) -------------------------------------------

    def load(self, slug: str) -> DynamicSlug | None:
        cur = self._db.conn().execute(
            "SELECT slug, label, owner_client_id, created_at, expires_at, "
            "       used_at, resulting_client_id "
            "FROM oauth_dynamic_slugs WHERE slug = ?",
            (slug,),
        )
        row = cur.fetchone()
        return DynamicSlug(**dict(row)) if row else None

    def consume(self, slug: str, resulting_client_id: str) -> DynamicSlug:
        """Atomically claim a slug and bind it to a freshly-registered client.

        Uses ``UPDATE ... WHERE used_at IS NULL AND expires_at > now``
        so exactly one concurrent caller wins. Raises
        :class:`SlugAlreadyConsumed` if the row is missing, expired, or
        already claimed.
        """
        with self._db.conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # the slug may have expired while waiting for another writer
            now = time.time()
            cur = conn.execute(
                "UPDATE oauth_dynamic_slugs "
                "SET used_at = ?, resulting_client_id = ? "
                "WHERE slug = ? AND used_at IS NULL AND expires_at > ?",
                (now, resulting_client_id, slug, now),
            )
            if cur.rowcount != 1:
                raise SlugAlreadyConsumed()
            loaded = self.load(slug)
            if loaded is None:
                raise SlugAlreadyConsumed()
            return loaded

    # --- lookup by resulting client (for /mcp/c/<slug> path rewrite) ------

    def find_by_client(self, client_id: str) -> DynamicSlug | None:
        cur = self._db.conn().execute(
            "SELECT slug, label, owner_client_id, created_at, expires_at, "
            "       used_at, resulting_client_id "
            "FROM oauth_dynamic_slugs WHERE resulting_client_id = ?",
            (client_id,),
        )
        row = cur.fetchone()
        return DynamicSlug(**dict(row)) if row else None
