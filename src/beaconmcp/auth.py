"""OAuth 2.1 client & token management for BeaconMCP HTTP mode.

Supports two grants on top of a pre-provisioned client store:
- ``client_credentials`` for non-interactive clients (scripts, server-to-server)
- ``authorization_code`` with mandatory PKCE (S256) for browser-based clients
  such as Assistant Web / mobile connectors

Dynamic client registration (RFC 7591) is available through a narrow,
opt-in path: the dashboard mints a single-use bootstrap URL that lets a
client (typically ChatGPT) self-register a derived OAuth client bound to
its human owner. The derived client has no independent TOTP seed — 2FA at
``/oauth/authorize`` is verified against the owner's seed so the second
factor never leaves the owner's phone.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import stat
import threading
import tempfile
import time
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit

import pyotp

from .access import ROLES, Consent
from .sqlite_state import prepare_database
from .utils import load_json_object, valid_timestamp

try:
    import fcntl
except ImportError:  # non-POSIX: do not fall back to unsafe writes
    fcntl = None  # type: ignore[assignment]

_logger = logging.getLogger("beaconmcp.auth")


class TotpResult(Enum):
    """Outcome of :meth:`ClientStore.check_totp`."""

    OK = "ok"
    #: Wrong, malformed, or expired code -- a real failed auth attempt.
    INVALID = "invalid"
    #: Correct code, but already spent in this 30 s step. Not an attack:
    #: the operator hit a second 2FA prompt before the code rolled over.
    REPLAY = "replay"


#: Shown to the operator when a correct-but-already-used code is submitted.
#: The distinction matters -- "invalid code" sends people hunting for a clock
#: skew problem they don't have.
TOTP_REPLAY_MESSAGE = (
    "That 2FA code was already used. Wait for your authenticator to show the "
    "next one, then try again."
)


# Populated by the HTTP auth middleware at the start of each request and
# cleared at the end. Lets MCP tools discover which bearer token they are
# executing under, so a tool like ``security_end_session`` can revoke it.
current_bearer_token: ContextVar[str | None] = ContextVar(
    "current_bearer_token", default=None
)

# Registered by the HTTP layer so MCP tools (instantiated via FastMCP, which
# runs before ``_run_http``) can reach the running TokenStore without an
# import cycle.
_active_token_store: "TokenStore | None" = None


def register_token_store(store: "TokenStore") -> None:
    global _active_token_store
    _active_token_store = store


def revoke_current_token() -> bool:
    """Revoke the bearer token associated with the in-flight request.

    Returns True if a token was found and revoked. Safe no-op if called
    outside an HTTP request context.
    """
    token = current_bearer_token.get()
    if not token or _active_token_store is None:
        return False
    return _active_token_store.revoke(token)


def current_client_id() -> str | None:
    """Resolve the client_id behind the in-flight request's bearer token.

    Returns ``None`` outside an HTTP request context (e.g. CLI use) or when
    no token store is registered. Used by the audit log to attribute MCP
    tool calls to the client that made them.
    """
    token = current_bearer_token.get()
    if not token or _active_token_store is None:
        return None
    return _active_token_store.validate(token)


CLIENTS_FILE = Path("/opt/beaconmcp/clients.json")


# OS-level custom URI schemes used by desktop clients. Not CORS origins, so
# they cannot be modeled via ``server.allowed_origins``. Prefix-matched: the
# scheme itself is the authority (only the registering app can claim it).
TRUSTED_CUSTOM_SCHEME_PREFIXES: tuple[str, ...] = (
    "vscode://",
    "vscode-insiders://",
    "cursor://",
)

# Loopback callback hosts for CLI / terminal clients (RFC 8252 style).
# Matched against the *parsed* hostname, never by string prefix: a prefix
# test on "http://localhost:" also accepts
# ``http://localhost:1@attacker.example/cb``, whose real host is
# attacker.example -- a straight authorization-code exfiltration path.
TRUSTED_LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "::1"}
)

# Kept for backwards compatibility with anything importing the old name.
TRUSTED_NON_ORIGIN_REDIRECT_PREFIXES: tuple[str, ...] = (
    TRUSTED_CUSTOM_SCHEME_PREFIXES
    + (
        "http://localhost:",
        "http://localhost/",
        "http://127.0.0.1:",
        "http://127.0.0.1/",
        "http://[::1]:",
        "http://[::1]/",
    )
)


def is_trusted_redirect_uri(
    redirect_uri: str,
    allowed_origins: Iterable[str] | None = None,
    *,
    allow_custom_scheme: bool = True,
) -> bool:
    """Return True iff ``redirect_uri`` is trusted for OAuth redirects.

    Web origins are sourced from ``allowed_origins`` (typically
    ``config.server.allowed_origins``), so redirect trust follows the same
    operator-controlled allowlist as CORS. Non-origin redirect forms are
    covered by :data:`TRUSTED_CUSTOM_SCHEME_PREFIXES` (desktop schemes) and
    :data:`TRUSTED_LOOPBACK_HOSTS` (RFC 8252 loopback callbacks). The HTTP
    authorization server disables desktop schemes at registration and consent.
    """
    if (
        not isinstance(redirect_uri, str) or not redirect_uri.isascii()
        or "#" in redirect_uri or "\\" in redirect_uri
        or any(ord(char) <= 32 or ord(char) == 127 for char in redirect_uri)
    ):
        return False
    try:
        parsed = urlparse(redirect_uri)
        if (
            not parsed.hostname or parsed.username is not None
            or parsed.port == 0 or parsed.netloc.endswith(":")
        ):
            return False
    except ValueError:
        return False
    if parsed.scheme == "http":
        return _loopback_redirect_key(redirect_uri) is not None
    if parsed.scheme != "https":
        return allow_custom_scheme and redirect_uri.startswith(TRUSTED_CUSTOM_SCHEME_PREFIXES)
    if allowed_origins:
        for origin in allowed_origins:
            if not isinstance(origin, str) or not origin:
                continue
            origin = origin.strip()
            if not origin:
                continue
            prefix = origin if origin.endswith("/") else origin + "/"
            if redirect_uri.startswith(prefix):
                return True
    return False



def _loopback_redirect_key(uri: str) -> tuple[str, str, str] | None:
    """The raw scheme, host and suffix of a valid HTTP loopback callback.

    Compare these verbatim, omitting only the port.  In particular, retain
    path parameters, percent encoding, and the presence/order of query
    arguments instead of comparing normalized, parsed paths.
    """
    if not isinstance(uri, str) or "#" in uri or any(ord(c) <= 32 or ord(c) == 127 for c in uri):
        return None
    try:
        parsed = urlsplit(uri)
        port = parsed.port
    except ValueError:
        return None
    if (parsed.scheme != "http" or parsed.hostname not in TRUSTED_LOOPBACK_HOSTS
            or parsed.username is not None or parsed.password is not None):
        return None
    if port == 0 or parsed.netloc.endswith(":"):
        return None
    scheme, sep, remainder = uri.partition("://")
    if not sep or not remainder.startswith(parsed.netloc):
        return None
    raw_host = parsed.netloc.rsplit(":", 1)[0] if port is not None else parsed.netloc
    if raw_host.lower() not in {"localhost", "127.0.0.1", "[::1]"}:
        return None
    suffix = remainder[len(parsed.netloc):]
    return scheme, raw_host, suffix


def redirect_uri_registered(uri: str, registered: Iterable[str]) -> bool:
    """Exact registration match except a loopback HTTP port (RFC 8252 §7.3).

    This is only the registration check. The trusted-origin allowlist and
    the exact redirect URI binding of each issued authorization code still
    apply independently.
    """
    registered = tuple(registered)
    if uri in registered:
        return True
    key = _loopback_redirect_key(uri)
    return key is not None and any(_loopback_redirect_key(candidate) == key for candidate in registered)


@dataclass
class Client:
    client_id: str
    client_secret_hash: str
    name: str
    created_at: float
    # base32-encoded TOTP seed; plaintext on purpose. Empty string for
    # dynamically-registered clients, which delegate TOTP verification to
    # their owner.
    totp_secret: str
    # For clients born of an OAuth DCR bootstrap (e.g. ChatGPT), points at
    # the human client whose TOTP seed guards /oauth/authorize for this
    # client. ``None`` for CLI-provisioned clients (the common case).
    owner_client_id: str | None = None
    # Free-form tag describing how this client was created. ``None`` for
    # CLI-provisioned clients; ``"chatgpt:<slug>"`` for DCR-created ones.
    # Used by the dashboard to group and revoke derived clients.
    registration_source: str | None = None
    # RFC 7591 metadata a DCR client may send; display only
    logo_uri: str | None = None
    client_uri: str | None = None
    # "<issuer>#<sub>" for the hidden client of an sso user (see
    # ClientStore.ensure_sso_user). no secret anyone knows, no totp seed
    sso_subject: str | None = None
    redirect_uris: tuple[str, ...] | None = None
    last_totp_step: int | None = None

    @property
    def is_sso_user(self) -> bool:
        return bool(self.sso_subject)

    @property
    def is_open_dcr(self) -> bool:
        return self.registration_source == OPEN_DCR_SOURCE

    @property
    def is_connector(self) -> bool:
        return self.owner_client_id is not None or self.is_open_dcr


# registration_source of clients created by the open POST /oauth/register
OPEN_DCR_SOURCE = "dcr"
# an open dcr client nobody authorized within this is dropped
OPEN_DCR_UNBOUND_TTL = 24 * 3600
# cap on open dcr clients nobody authorized yet: registration is anonymous
OPEN_DCR_UNBOUND_MAX = 200


class ClientRegistryUnavailable(OSError):
    """The registry cannot be read or changed safely."""


class OpenDcrFull(Exception):
    """too many unowned open dcr clients pending; registration refused."""


@dataclass
class AccessToken:
    token: str
    client_id: str
    expires_at: float
    # Optional human label for tokens minted from the dashboard "API
    # tokens" page. ``None`` means it's an internal dashboard-session
    # bearer, which is not counted against the per-client cap and is
    # not listed in the external-tokens UI.
    name: str | None = None
    created_at: float = 0.0
    # Refresh-token family the token was minted in (OAuth
    # ``authorization_code`` grant only). Lets reuse detection and
    # end-of-session revoke every bearer of the family at once.
    family_id: str | None = None
    revoked: bool = False
    prefix: str = ""
    consent: Consent | None = None


@dataclass
class RefreshToken:
    # SHA-256 of the raw token: only the client ever holds the raw value.
    token_hash: str
    client_id: str
    family_id: str
    expires_at: float
    created_at: float
    # Absolute end of the sign-in this token belongs to: the
    # ``authorization_code`` exchange plus ``TokenStore.SESSION_LIFETIME``.
    # Shared by every token of the family and never pushed back by a
    # refresh, so a connector goes back through TOTP once a day.
    family_expires_at: float
    consent: Consent
    # Rotated out. Kept until the family ends so a replay can be recognised
    # as reuse (and the family revoked) instead of a plain unknown token.
    used: bool = False
    # When it was rotated out, and the pair that rotation minted. Memory
    # only, never persisted: they let a client that timed out and resent
    # the very same refresh call get the pair it missed (see
    # ``TokenStore.REFRESH_REUSE_GRACE``) instead of tripping reuse
    # detection. Cleared once the grace window is over.
    used_at: float = 0.0
    replay: OAuthGrant | None = None


@dataclass
class OAuthGrant:
    """Result of an OAuth token issuance or refresh."""

    access_token: str
    expires_in: int
    refresh_token: str | None = None


class RefreshTokenError(Exception):
    """A refresh token was rejected.

    ``reason`` is one of ``invalid`` (unknown, rotated-out-and-purged or
    owned by another client), ``expired`` or ``reused`` (an already-rotated
    token was replayed: its whole family has been revoked).
    """

    def __init__(self, reason: str, *, family_id: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.family_id = family_id


@dataclass
class AuthCode:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    expires_at: float
    consent: Consent | None = None


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def valid_pkce_challenge(challenge: str) -> bool:
    return isinstance(challenge, str) and re.fullmatch(r"[a-zA-Z0-9_-]{43}", challenge) is not None


def verify_pkce(code_verifier: str, code_challenge: str, method: str) -> bool:
    """Verify a PKCE code_verifier against the stored code_challenge.

    OAuth 2.1 forbids the ``plain`` method; only S256 is accepted.
    """
    if method != "S256" or not valid_pkce_challenge(code_challenge):
        return False
    if not isinstance(code_verifier, str) or not re.fullmatch(r"[a-zA-Z0-9._~-]{43,128}", code_verifier):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)


class ClientStore:
    """Persistent client credential storage backed by a JSON file.

    The file is shared with the ``beaconmcp auth`` CLI, which runs in its
    own process while the server is up. Every public method first checks
    whether the file changed on disk and re-reads it if so, so an ``auth
    revoke`` cuts the client off at its next request instead of at the next
    restart, and a server-side save (DCR) can't overwrite a CLI change.
    """

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or CLIENTS_FILE
        self._clients: dict[str, Client] = {}
        # Guards ``_clients`` and the on-disk signature below: reads come
        # from the event loop and worker threads alike, and a reload swaps
        # the whole dict. Re-entrant because ``_load`` may call ``_save``.
        self._lock = threading.RLock()
        self._disk_sig: tuple[int, ...] | None = None
        # Called with the ids of the surviving clients after a reload that
        # dropped at least one client. The server hooks
        # ``TokenStore.prune_unknown_clients`` here so the revoked client's
        # OAuth bearers and refresh tokens die with it.
        self.on_clients_removed: Callable[[set[str]], object] | None = None
        self._load()

    @contextmanager
    def _transaction(self):
        """Serialize read-modify-write across the CLI and server processes."""
        if fcntl is None:
            raise RuntimeError("ClientStore writes require a POSIX host (Linux, Docker or macOS)")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self._path.with_name(self._path.name + ".lock")
        callbacks = None
        try:
            with self._lock:
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ClientRegistryUnavailable("invalid registry lock")
                    os.fchmod(fd, 0o600)
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    before = set(self._clients)
                    # If a previously loaded registry disappears, neither
                    # clearing it nor restoring a potentially stale snapshot
                    # is safe. Continue reads, but fail closed on writes.
                    if not self._load() and (self._disk_sig is not None or self._clients):
                        raise ClientRegistryUnavailable(
                            "Client registry disappeared; restore it before changing clients"
                        )
                    if before - set(self._clients):
                        callbacks = self.on_clients_removed
                    # Copy entries too: name/owner updates mutate a Client in place.
                    snapshot = deepcopy(self._clients)
                    snapshot_sig = self._disk_sig
                    try:
                        yield
                    except BaseException:
                        # A save can fail after os.replace, so prefer the
                        # durable state if it is readable, otherwise restore
                        # the pre-mutation snapshot (including first use).
                        try:
                            loaded = self._load()
                        except Exception:
                            _logger.exception("could not reload client registry after failed mutation")
                            loaded = False
                        if not loaded:
                            self._clients = snapshot
                            self._disk_sig = snapshot_sig
                        raise
                finally:
                    os.close(fd)
        finally:
            if callbacks is not None:
                # An external revocation observed on reload still applies
                # even if this process's subsequent mutation failed.
                callbacks(set(self._clients))

    def _stat_sig(self, *, strict: bool = False) -> tuple[int, ...] | None:
        # permission changes and restores can preserve both size and mtime
        try:
            st = self._path.stat()
        except FileNotFoundError:
            return None
        except OSError:
            if strict:
                raise
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, st.st_mode)

    def _maybe_reload(self, *, require_current: bool = False) -> None:
        sig = self._stat_sig()
        if not require_current and (sig is None or sig == self._disk_sig):
            return
        with self._lock:
            if not require_current and sig == self._disk_sig:
                return
            before = set(self._clients)
            try:
                if not self._load() and require_current:
                    raise ClientRegistryUnavailable("client registry missing")
            except OSError as exc:
                if require_current:
                    raise ClientRegistryUnavailable("client registry unavailable") from exc
                # never mark a failed read current or a transient error hides revocations
                return
            removed = before - set(self._clients)
            callback = self.on_clients_removed if removed else None
        if removed:
            _logger.info(
                "%s changed on disk: %d client(s) removed (%s)",
                self._path, len(removed), ", ".join(sorted(removed)),
            )
        if callback is not None:
            callback(set(self._clients))

    def read_current(self) -> None:
        """Require a readable registry before issuing fresh credentials."""
        self._maybe_reload(require_current=True)

    def known_client_ids(self) -> set[str] | None:
        """A missing file at startup must not be mistaken for an empty registry."""
        self._maybe_reload()
        return set(self._clients) if self._disk_sig is not None else None

    def _load(self) -> bool:
        sig = self._stat_sig(strict=True)
        if sig is None:
            # Missing is not an authoritative empty registry. Preserve the
            # in-memory clients and last observed disk signature.
            return False
        try:
            data = load_json_object(self._path.read_text(encoding="utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ClientRegistryUnavailable("invalid registry JSON") from exc
        if not isinstance(data.get("clients"), list):
            raise ClientRegistryUnavailable("invalid registry format")

        # Clients missing totp_secret predate the 2FA migration and are
        # implicitly revoked UNLESS they have an owner_client_id (a derived
        # DCR client delegates TOTP to its owner and legitimately has an
        # empty seed). We log legacy-pre-2FA rows and drop them; we keep
        # dynamic rows.
        revoked: list[str] = []
        clients: dict[str, Client] = {}
        seen: set[str] = set()
        subjects: set[str] = set()
        for c in data["clients"]:
            if not isinstance(c, dict):
                raise ClientRegistryUnavailable("invalid client record")
            client_id = c.get("client_id")
            if not isinstance(client_id, str) or not client_id or client_id in seen:
                raise ClientRegistryUnavailable("missing or duplicate client id")
            seen.add(client_id)
            for key in ("owner_client_id", "totp_secret", "sso_subject", "registration_source",
                        "logo_uri", "client_uri"):
                if c.get(key) is not None and not isinstance(c[key], str):
                    raise ClientRegistryUnavailable(f"invalid client {key}")
            has_secret = bool(c.get("totp_secret"))
            has_owner = bool(c.get("owner_client_id"))
            if subject := c.get("sso_subject"):
                if (
                    subject in subjects or has_secret or c.get("owner_client_id") is not None
                    or c.get("registration_source") == OPEN_DCR_SOURCE
                ):
                    raise ClientRegistryUnavailable("ambiguous SSO identity")
                subjects.add(subject)
            if has_secret:
                try:
                    pyotp.TOTP(c["totp_secret"]).byte_secret()
                except ValueError as exc:
                    raise ClientRegistryUnavailable("invalid TOTP seed") from exc
            # sso users and open dcr clients never had a seed, that's not pre-2FA
            no_seed_by_design = bool(c.get("sso_subject")) or (
                c.get("registration_source") == OPEN_DCR_SOURCE
            )
            if not has_secret and not has_owner and not no_seed_by_design:
                revoked.append(f"{c.get('client_id', '?')} ({c.get('name', '?')})")
                continue
            created = c.get("created_at")
            redirects = c.get("redirect_uris")
            counter = c.get("last_totp_step")
            digest = c.get("client_secret_hash")
            if (
                not isinstance(c.get("name"), str)
                or not isinstance(digest, str) or not digest.isascii()
                or type(created) not in (int, float)
                or (isinstance(created, float) and not math.isfinite(created))
                or (counter is not None and (type(counter) is not int or counter < 0))
                or (redirects is not None and (
                    not isinstance(redirects, list)
                    or not all(isinstance(uri, str) for uri in redirects)
                ))
            ):
                raise ClientRegistryUnavailable("invalid client record")
            clients[client_id] = Client(
                client_id=client_id,
                client_secret_hash=digest,
                name=c["name"],
                created_at=created,
                totp_secret=c.get("totp_secret") or "",
                owner_client_id=c.get("owner_client_id"),
                registration_source=c.get("registration_source"),
                logo_uri=c.get("logo_uri"),
                client_uri=c.get("client_uri"),
                sso_subject=c.get("sso_subject"),
                redirect_uris=tuple(redirects) if redirects is not None else None,
                last_totp_step=counter,
            )

        self._clients = clients
        self._disk_sig = sig
        if revoked:
            _logger.warning(
                "Revoked %d pre-2FA client(s) with no TOTP secret. "
                "Recreate them with `beaconmcp auth create`: %s",
                len(revoked), ", ".join(revoked),
            )
            # Invalid legacy entries are ignored; the next locked mutation
            # persists the sanitized store. Never rewrite during a read.
        return True

    def _save(self) -> None:
        """Write the file atomically, owner-only. Caller holds the lock."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "clients": [
                {
                    "client_id": c.client_id,
                    "client_secret_hash": c.client_secret_hash,
                    "name": c.name,
                    "created_at": c.created_at,
                    "totp_secret": c.totp_secret,
                    "owner_client_id": c.owner_client_id,
                    "registration_source": c.registration_source,
                    **({"logo_uri": c.logo_uri} if c.logo_uri else {}),
                    **({"client_uri": c.client_uri} if c.client_uri else {}),
                    **({"sso_subject": c.sso_subject} if c.sso_subject else {}),
                    **({"redirect_uris": list(c.redirect_uris)} if c.redirect_uris is not None else {}),
                    **({"last_totp_step": c.last_totp_step} if c.last_totp_step is not None else {}),
                }
                for c in self._clients.values()
            ]
        }
        # Write atomically with restrictive permissions: the file holds secret
        # hashes and must not be world-readable.
        fd, tmp = tempfile.mkstemp(prefix=self._path.name + ".", dir=self._path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(data, file, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp, self._path)
            dir_fd = os.open(self._path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            Path(tmp).unlink(missing_ok=True)
        # Our own write is not a change worth reloading.
        self._disk_sig = self._stat_sig()

    def create(self, name: str) -> tuple[str, str, str]:
        """Create a new client.

        Returns ``(client_id, client_secret, totp_secret)``. The TOTP secret is
        base32-encoded and meant to be displayed once so the operator can
        register it in Google Authenticator / Authy / 1Password.
        """
        client_id = "beaconmcp_" + secrets.token_hex(8)
        client_secret = "sk_" + secrets.token_hex(32)
        totp_secret = pyotp.random_base32()

        with self._transaction():
            self._clients[client_id] = Client(
                client_id=client_id,
                client_secret_hash=_hash_secret(client_secret),
                name=name,
                created_at=time.time(),
                totp_secret=totp_secret,
            )
            self._save()
        return client_id, client_secret, totp_secret

    def verify(self, client_id: str, client_secret: str) -> bool:
        """Verify client credentials."""
        self._maybe_reload()
        client = self._clients.get(client_id)
        if not client:
            return False
        # Constant-time comparison to avoid leaking the hash via timing.
        return hmac.compare_digest(client.client_secret_hash, _hash_secret(client_secret))

    def exists(self, client_id: str) -> bool:
        self._maybe_reload()
        return client_id in self._clients

    def get_name(self, client_id: str) -> str | None:
        self._maybe_reload()
        client = self._clients.get(client_id)
        return client.name if client else None

    def check_totp(self, client_id: str, code: str) -> TotpResult:
        """Validate a TOTP code for a given client.

        Uses a ±1 step (±30 s) window so a clock drift between the server and
        the authenticator app is tolerated.

        Dynamic clients (those with ``owner_client_id`` set) delegate
        verification to the owner's seed: the human typing the code is
        always the account owner, regardless of which client they are
        minting a token for. The delegation chain is single-hop — an
        owner whose own ``owner_client_id`` is set would be a bug.

        Replay protection: each 6-digit code stays valid for its whole 30 s
        step (plus drift), so without bookkeeping the same code could be
        spent twice. We record the last accepted timestep per SEED OWNER and
        reject any code whose matched step is not strictly newer. Keying on
        the owner (not the client) ensures two clients sharing one owner's
        seed cannot each replay the same code.

        ``REPLAY`` is reported separately from ``INVALID`` because the two
        need different handling: a genuinely wrong code is a failed auth
        attempt and must count towards the lockout, whereas re-submitting a
        code the operator already spent (a second 2FA prompt inside the same
        30 s step, a browser POST replay) is an honest mistake. Counting it
        as a failure would lock a legitimate operator out for 5 minutes.
        """
        self._maybe_reload()
        client = self._clients.get(client_id)
        if not client:
            return TotpResult.INVALID
        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
            return TotpResult.INVALID

        if client.owner_client_id is not None:
            owner = self._clients.get(client.owner_client_id)
            if owner is None or not owner.totp_secret:
                return TotpResult.INVALID
            seed = owner.totp_secret
            replay_key = client.owner_client_id
        else:
            if not client.totp_secret:
                return TotpResult.INVALID
            seed = client.totp_secret
            replay_key = client_id

        # Find which 30s timestep the code matches (within the ±1 window).
        totp = pyotp.TOTP(seed)
        now = time.time()
        current_step = int(now // totp.interval)
        matched_step: int | None = None
        for offset in (-1, 0, 1):
            at_time = now + offset * totp.interval
            if totp.verify(code, for_time=at_time):
                matched_step = current_step + offset
                break
        if matched_step is None:
            return TotpResult.INVALID

        # the CLI or another worker can change the owner while we verify
        try:
            with self._transaction():
                current = self._clients.get(client_id)
                owner = self._clients.get(replay_key)
                if (
                    current is None or current.owner_client_id != client.owner_client_id
                    or owner is None or owner.totp_secret != seed
                    or abs(int(time.time() // totp.interval) - matched_step) > 1
                ):
                    return TotpResult.INVALID
                if owner.last_totp_step is not None:
                    if type(owner.last_totp_step) is not int or owner.last_totp_step < 0:
                        raise ClientRegistryUnavailable("invalid TOTP counter")
                    if matched_step <= owner.last_totp_step:
                        return TotpResult.REPLAY
                owner.last_totp_step = matched_step
                self._save()
        except (OSError, ValueError) as exc:
            raise ClientRegistryUnavailable("could not save TOTP verification") from exc
        return TotpResult.OK

    def verify_totp(self, client_id: str, code: str) -> bool:
        """Boolean form of :meth:`check_totp` for callers that don't need to
        tell a replay apart from a wrong code."""
        return self.check_totp(client_id, code) is TotpResult.OK

    def list_clients(self) -> list[dict[str, Any]]:
        """List all registered clients (without secrets)."""
        self._maybe_reload()
        return [
            {
                "client_id": c.client_id,
                "name": c.name,
                "created_at": c.created_at,
                "owner_client_id": c.owner_client_id,
                "registration_source": c.registration_source,
                "sso_subject": c.sso_subject,
            }
            for c in self._clients.values()
        ]

    def list_derived(self, owner_client_id: str) -> list[Client]:
        """Return every dynamic client delegating TOTP to this owner."""
        self._maybe_reload()
        return [
            c for c in self._clients.values()
            if c.owner_client_id == owner_client_id
        ]

    def revoke(self, client_id: str) -> bool:
        """Revoke a client. Returns True if found and removed.

        Revoking an owner cascades: every derived client is dropped with
        it (a derived client can't authenticate without the owner's TOTP
        seed anyway — leaving orphaned rows around is pure clutter).
        """
        with self._transaction():
            client = self._clients.get(client_id)
            if client is None:
                return False
            del self._clients[client_id]
            # Cascade to derived clients when the deleted row was an owner.
            if client.owner_client_id is None:
                derived = [
                    c.client_id for c in self._clients.values()
                    if c.owner_client_id == client_id
                ]
                for cid in derived:
                    del self._clients[cid]
            self._save()
        return True

    def create_dynamic(
        self,
        *,
        owner_client_id: str,
        name: str,
        registration_source: str,
        logo_uri: str | None = None,
        client_uri: str | None = None,
        redirect_uris: tuple[str, ...] | None = None,
    ) -> tuple[str, str]:
        """Provision a derived OAuth client for DCR.

        Returns ``(client_id, client_secret)``. The client has no TOTP
        seed of its own; ``verify_totp`` for this client delegates to
        ``owner_client_id``'s seed. The owner MUST already exist.
        """
        with self._transaction():
            owner = self._clients.get(owner_client_id)
            if owner is None or owner.is_connector:
                raise ValueError(f"unknown owner_client_id: {owner_client_id!r}")
            client_id = "beaconmcp_" + secrets.token_hex(8)
            client_secret = "sk_" + secrets.token_hex(32)
            self._clients[client_id] = Client(
                client_id=client_id,
                client_secret_hash=_hash_secret(client_secret),
                name=name,
                created_at=time.time(),
                totp_secret="",
                owner_client_id=owner_client_id,
                registration_source=registration_source,
                logo_uri=logo_uri,
                client_uri=client_uri,
                redirect_uris=redirect_uris,
            )
            self._save()
        return client_id, client_secret

    def get(self, client_id: str) -> Client | None:
        self._maybe_reload()
        return self._clients.get(client_id)

    def identity_for(self, client_id: str, *, require_current: bool = False) -> str | None:
        """Resolve the policy owner without merging connector sessions."""
        # a concurrent bind can still roll back until the save finishes
        with self._lock:
            if require_current:
                try:
                    sig = self._stat_sig(strict=True)
                except OSError as exc:
                    raise ClientRegistryUnavailable("client registry unavailable") from exc
                if sig is None:
                    raise ClientRegistryUnavailable("client registry missing")
                if sig != self._disk_sig:
                    self.read_current()
            else:
                self._maybe_reload()
            client = self._clients.get(client_id)
            if client is None:
                return None
            if not client.is_connector:
                return client_id
            if not client.owner_client_id:
                return None
            owner = self._clients.get(client.owner_client_id)
            if owner is None or owner.is_connector or (client.is_open_dcr and not owner.is_sso_user):
                return None
            return owner.client_id

    def ensure_sso_user(self, subject: str, name: str) -> str:
        """hidden client of the sso account ``subject`` ("<issuer>#<sub>"),
        created on first sign-in. returns its client_id."""
        with self._transaction():
            for c in self._clients.values():
                if c.sso_subject == subject:
                    if name and c.name != name:
                        c.name = name[:120]
                        self._save()
                    return c.client_id
            client_id = "beaconmcp_" + secrets.token_hex(8)
            self._clients[client_id] = Client(
                client_id=client_id,
                # random and thrown away: an sso user has no usable secret
                client_secret_hash=_hash_secret(secrets.token_hex(32)),
                name=(name or subject)[:120],
                created_at=time.time(),
                totp_secret="",
                registration_source="sso",
                sso_subject=subject,
            )
            self._save()
        return client_id

    def create_open_dcr(
        self,
        *,
        name: str,
        logo_uri: str | None = None,
        client_uri: str | None = None,
        redirect_uris: tuple[str, ...] | None = None,
    ) -> tuple[str, str]:
        """client from the open ``POST /oauth/register``. unowned until the
        first sso user authorizes it (see ``bind_owner``). returns (id, secret)."""
        now = time.time()
        with self._transaction():
            # a registration grants nothing, but nobody should fill the file
            stale = [
                c.client_id for c in self._clients.values()
                if c.is_open_dcr and c.owner_client_id is None
                and now >= c.created_at + OPEN_DCR_UNBOUND_TTL
            ]
            for cid in stale:
                del self._clients[cid]
            unbound = sum(
                1 for c in self._clients.values()
                if c.is_open_dcr and c.owner_client_id is None
            )
            if unbound >= OPEN_DCR_UNBOUND_MAX:
                if stale:
                    self._save()
                raise OpenDcrFull()
            client_id = "beaconmcp_" + secrets.token_hex(8)
            client_secret = "sk_" + secrets.token_hex(32)
            self._clients[client_id] = Client(
                client_id=client_id,
                client_secret_hash=_hash_secret(client_secret),
                name=name[:120],
                created_at=now,
                totp_secret="",
                registration_source=OPEN_DCR_SOURCE,
                logo_uri=logo_uri,
                client_uri=client_uri,
                redirect_uris=redirect_uris,
            )
            self._save()
        return client_id, client_secret

    def bind_owner(
        self, client_id: str, owner_client_id: str, *, expires_at: float | None = None,
    ) -> bool:
        """give an unowned open dcr client to an sso user. true when it is
        (now or already) owned by ``owner_client_id``."""
        with self._transaction():
            client = self._clients.get(client_id)
            owner = self._clients.get(owner_client_id)
            if (
                client is None or not client.is_open_dcr or owner is None
                or owner.is_connector or not owner.is_sso_user
                or (expires_at is not None and time.time() >= expires_at)
            ):
                return False
            if client.owner_client_id is None:
                if time.time() >= client.created_at + OPEN_DCR_UNBOUND_TTL:
                    return False
                client.owner_client_id = owner_client_id
                self._save()
                return True
            return client.owner_client_id == owner_client_id


class TokenCapExceeded(Exception):
    """Raised when a client already has the maximum number of named tokens."""


class TokenStoreUnavailable(OSError):
    """The token database could not confirm the requested operation."""


class TokenStore:
    """Access token store with expiration and optional persistence.

    Dashboard-session bearers (``issue`` without a name) live only in
    memory -- a re-login or restart is expected to drop them. Everything a
    remote client holds is persisted to a small SQLite file when
    ``db_path`` is given, so a ``systemctl restart`` / redeploy no longer
    silently invalidates it:

    * named tokens, stored as SHA-256 digests with a public display prefix,
    * OAuth access tokens and refresh tokens (``issue_oauth`` / ``refresh``),
      stored as SHA-256 hashes and kept in memory keyed by that hash.
    """

    TOKEN_TTL = 3600 * 24  # 24 hours -- internal/session bearers
    # Default lifetime for *named* tokens. They survive restarts (see the
    # persistence block), so a 24 h cap defeats the point of a token pasted
    # into an external client -- 30 days is the sensible default. Overridable
    # per-deployment via ``named_token_ttl`` (server.named_token_ttl / env).
    NAMED_TOKEN_TTL = 3600 * 24 * 30  # 30 days
    # Absolute lifetime of an OAuth sign-in (``authorization_code`` grant).
    # Every access and refresh token of a family expires at the exchange
    # time plus this, whatever ``refresh_token_ttl`` says: a refresh can
    # carry the client up to that point but never past it, so a connector
    # goes back through the TOTP page once a day. This server can run shell
    # on the hypervisors; a sign-in that never ends is not an option.
    SESSION_LIFETIME = 3600 * 24  # 24 hours
    # Idle lifetime of an OAuth refresh token: a refresh rotates it and
    # restarts this clock, within the session lifetime above. Overridable
    # via ``refresh_token_ttl`` (server.refresh_token_ttl / env), capped at
    # ``SESSION_LIFETIME``; ``0`` (never expires) is not accepted.
    REFRESH_TOKEN_TTL = SESSION_LIFETIME
    # A refresh token presented again this soon after it was rotated out
    # is treated as a retry of the same call (client timed out, resent)
    # and gets the pair the first call minted, instead of being counted as
    # reuse and killing the family -- which forced a TOTP re-login on a
    # plain network retry. Strict RFC 9700 behaviour resumes after it.
    REFRESH_REUSE_GRACE = 60.0
    # Cap on named tokens (the ones listed in the dashboard's API
    # tokens page). Internal dashboard-session bearers are unlimited
    # because a re-login always revokes the prior one.
    NAMED_TOKEN_CAP = 3

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        named_token_ttl: int | None = None,
        refresh_token_ttl: int | None = None,
        require_persistence: bool = False,
    ) -> None:
        self._tokens: dict[str, AccessToken] = {}
        # OAuth bearers and refresh tokens, keyed by SHA-256 of the raw token.
        self._oauth_tokens: dict[str, AccessToken] = {}
        self._refresh_tokens: dict[str, RefreshToken] = {}
        self._db: sqlite3.Connection | None = None
        self._data_version: int | None = None
        self._unpruned_clients: set[str] = set()
        # refresh -> revoke_family shares a transaction
        self._lock = threading.RLock()
        # Effective named-token lifetime: explicit value wins, else default.
        # ``0`` is a deliberate setting (tokens never expire, revoke-only),
        # so only ``None`` falls back to the 30-day default.
        self.named_token_ttl = (
            named_token_ttl if named_token_ttl is not None else self.NAMED_TOKEN_TTL
        )
        if refresh_token_ttl is None:
            refresh_token_ttl = self.REFRESH_TOKEN_TTL
        if not 0 < refresh_token_ttl <= self.SESSION_LIFETIME:
            raise ValueError(
                "refresh_token_ttl must be between 1 and "
                f"{self.SESSION_LIFETIME} seconds (a sign-in never outlives 24 h)"
            )
        self.refresh_token_ttl = refresh_token_ttl
        if db_path is not None:
            self._init_db(Path(db_path))
        if require_persistence and self._db is None:
            raise TokenStoreUnavailable("token storage unavailable at startup")

    # --- persistence -----------------------------------------------------

    def _init_db(self, path: Path) -> None:
        conn = None
        try:
            prepare_database(path)
            conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("BEGIN IMMEDIATE")
            self._upgrade_named_tokens(conn)
            # OAuth material is stored hashed: a leaked tokens.db must not
            # hand out working bearers or refresh tokens.
            conn.execute(
                "CREATE TABLE IF NOT EXISTS oauth_tokens ("
                " token_hash TEXT PRIMARY KEY,"
                " client_id TEXT NOT NULL,"
                " family_id TEXT,"
                " expires_at REAL NOT NULL,"
                " created_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS refresh_tokens ("
                " token_hash TEXT PRIMARY KEY,"
                " client_id TEXT NOT NULL,"
                " family_id TEXT NOT NULL,"
                " expires_at REAL NOT NULL,"
                " created_at REAL NOT NULL,"
                " used INTEGER NOT NULL DEFAULT 0,"
                " family_expires_at REAL)"
            )
            with conn:
                self._upgrade_consent(conn)
                self._bound_legacy_sessions(conn)
                now = time.time()
                for table in ("named_tokens", "oauth_tokens", "refresh_tokens"):
                    conn.execute(f"DELETE FROM {table} WHERE expires_at <= ?", (now,))
                self._reload_tokens(conn)
            conn.execute("PRAGMA busy_timeout = 250")
            self._db = conn
        except (OSError, sqlite3.Error):
            if conn is not None:
                conn.close()
            self._tokens.clear()
            self._oauth_tokens.clear()
            self._refresh_tokens.clear()
            _logger.exception("token persistence disabled (db init failed)")

    @staticmethod
    def _upgrade_consent(db: sqlite3.Connection) -> None:
        for table in ("oauth_tokens", "refresh_tokens"):
            columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
            if ("owner_id" in columns) != ("consent_role" in columns):
                raise sqlite3.DatabaseError("incomplete OAuth consent schema")
            if "owner_id" not in columns:
                db.execute(f"ALTER TABLE {table} ADD COLUMN owner_id TEXT")
                db.execute(f"ALTER TABLE {table} ADD COLUMN consent_role TEXT")

    @staticmethod
    def _saved_consent(client: str, owner: str | None, role: str | None) -> Consent:
        # pre-role grants had full access but can't establish a connector's owner
        if owner is None and role is None:
            return Consent.direct(client)
        if not isinstance(owner, str) or not owner or not isinstance(role, str) or role not in ROLES:
            raise sqlite3.DatabaseError("invalid OAuth consent")
        return Consent(owner, role)

    @staticmethod
    def _upgrade_named_tokens(conn: sqlite3.Connection) -> None:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(named_tokens)")}
        if "token_hash" in columns:
            return
        if columns:
            conn.execute("ALTER TABLE named_tokens RENAME TO legacy_named_tokens")
        conn.execute(
            "CREATE TABLE named_tokens ("
            " token_hash TEXT PRIMARY KEY NOT NULL, prefix TEXT NOT NULL,"
            " client_id TEXT NOT NULL, name TEXT NOT NULL,"
            " expires_at REAL NOT NULL, created_at REAL NOT NULL)"
        )
        if columns:
            for raw, owner, name, expires, created in conn.execute(
                "SELECT token, client_id, name, expires_at, created_at FROM legacy_named_tokens"
            ):
                if not isinstance(raw, str) or not raw:
                    raise sqlite3.DatabaseError("invalid legacy named token")
                digest = _hash_secret(raw)
                # very old short values cannot double as their display prefix
                prefix = raw[:12] if len(raw) >= 44 else digest[:12]
                conn.execute("INSERT INTO named_tokens VALUES (?,?,?,?,?,?)",
                             (digest, prefix, owner, name, expires, created))
            conn.execute("DROP TABLE legacy_named_tokens")

    def _reload_tokens(self, db: sqlite3.Connection) -> None:
        # data_version changes only on commits from another connection
        version = db.execute("PRAGMA data_version").fetchone()[0]
        if version == self._data_version:
            return

        now = time.time()
        tokens = {
            key: token for key, token in self._tokens.items()
            if token.name is None or token.revoked
        }
        oauth = {key: token for key, token in self._oauth_tokens.items() if token.revoked}
        refresh = {}
        for key, prefix, client, name, expires, created in db.execute(
            "SELECT token_hash, prefix, client_id, name, expires_at, created_at "
            "FROM named_tokens WHERE expires_at > ?", (now,),
        ):
            if client in self._unpruned_clients:
                continue
            if not valid_timestamp(created) or not (valid_timestamp(expires) or expires == math.inf):
                raise sqlite3.DatabaseError("invalid named token lifetime")
            tokens[key] = AccessToken(key, client, expires, name=name, prefix=prefix, created_at=created)
        for key, client, family, expires, created, owner, role in db.execute(
            "SELECT token_hash, client_id, family_id, expires_at, created_at, owner_id, consent_role "
            "FROM oauth_tokens WHERE expires_at > ?", (now,),
        ):
            if client in self._unpruned_clients:
                continue
            if not valid_timestamp(created) or not valid_timestamp(expires):
                raise sqlite3.DatabaseError("invalid OAuth token lifetime")
            oauth[key] = AccessToken(
                key, client, expires, created_at=created, family_id=family,
                consent=self._saved_consent(client, owner, role),
            )
        for key, client, family, expires, created, used, end, owner, role in db.execute(
            "SELECT token_hash, client_id, family_id, expires_at, created_at, used, "
            "family_expires_at, owner_id, consent_role FROM refresh_tokens WHERE expires_at > ?", (now,),
        ):
            if client in self._unpruned_clients:
                continue
            if (
                not all(valid_timestamp(value) for value in (created, expires, end))
                or expires > end or type(used) is not int or used not in (0, 1)
            ):
                raise sqlite3.DatabaseError("invalid refresh token state")
            item = RefreshToken(
                key, client, family, expires, created, end,
                consent=self._saved_consent(client, owner, role), used=bool(used),
            )
            old = self._refresh_tokens.get(key)
            if (
                used and old and old.used and old.family_id == family and old.client_id == client
                and old.consent == item.consent
            ):
                item.used_at, item.replay = old.used_at, old.replay
            refresh[key] = item

        self._tokens = tokens
        self._oauth_tokens = oauth
        self._refresh_tokens = refresh
        self._data_version = version

    @contextmanager
    def _guard(self, *, write: bool = False):
        with self._lock:
            db = self._db
            try:
                if db is None or db.in_transaction:
                    yield
                elif write:
                    try:
                        with db:
                            db.execute("BEGIN IMMEDIATE")
                            self._reload_tokens(db)
                            yield
                    except BaseException:
                        self._data_version = None
                        raise
                else:
                    self._reload_tokens(db)
                    yield
            except sqlite3.Error as exc:
                # discard any uncommitted changes before the next lookup
                self._data_version = None
                raise TokenStoreUnavailable("token storage unavailable") from exc

    def _bound_legacy_sessions(self, conn: sqlite3.Connection) -> None:
        """Give rows written before ``family_expires_at`` existed a session end.

        Those builds let a family live as long as it kept refreshing. Each
        family is bounded from its first token (the rotated-out rows are
        kept, so that row is still there), and every access or refresh
        token of the family is capped at that end.
        """
        if "family_expires_at" not in {row[1] for row in conn.execute("PRAGMA table_info(refresh_tokens)")}:
            conn.execute("ALTER TABLE refresh_tokens ADD COLUMN family_expires_at REAL")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_refresh_family_expiry "
            "ON refresh_tokens(family_id, family_expires_at)"
        )
        conn.execute(
            "UPDATE refresh_tokens SET family_expires_at = ? + ("
            " SELECT MIN(created_at) FROM refresh_tokens AS first"
            " WHERE first.family_id = refresh_tokens.family_id)"
            " WHERE family_expires_at IS NULL",
            (self.SESSION_LIFETIME,),
        )
        conn.execute(
            "UPDATE refresh_tokens SET expires_at = family_expires_at WHERE expires_at > family_expires_at"
        )
        conn.execute(
            "UPDATE oauth_tokens SET expires_at = MIN(expires_at, COALESCE("
            " (SELECT MIN(family_expires_at) FROM refresh_tokens"
            "  WHERE refresh_tokens.family_id = oauth_tokens.family_id), expires_at))"
            " WHERE family_id IS NOT NULL"
        )

    def _persist(self, at: AccessToken) -> None:
        if at.name is not None:
            self._db_write(
                "INSERT OR REPLACE INTO named_tokens "
                "(token_hash, prefix, client_id, name, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (at.token, at.prefix, at.client_id, at.name, at.expires_at, at.created_at),
            )

    def _unpersist(self, token: str) -> None:
        self._db_write("DELETE FROM named_tokens WHERE token_hash = ?", (token,))

    def _db_write(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        if self._db is not None:
            self._db.execute(sql, params)

    def _persist_oauth(self, at: AccessToken) -> None:
        assert at.consent is not None
        self._db_write(
            "INSERT OR REPLACE INTO oauth_tokens "
            "(token_hash, client_id, family_id, expires_at, created_at, owner_id, consent_role) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (at.token, at.client_id, at.family_id, at.expires_at, at.created_at,
             at.consent.owner_id, at.consent.role),
        )

    def _persist_refresh(self, rt: RefreshToken) -> None:
        self._db_write(
            "INSERT OR REPLACE INTO refresh_tokens "
            "(token_hash, client_id, family_id, expires_at, created_at, used, "
            "family_expires_at, owner_id, consent_role) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (rt.token_hash, rt.client_id, rt.family_id, rt.expires_at,
             rt.created_at, int(rt.used), rt.family_expires_at, rt.consent.owner_id, rt.consent.role),
        )

    def issue(
        self, client_id: str, *, name: str | None = None,
    ) -> tuple[str, int]:
        """Issue an access token. Returns ``(token, expires_in)``.

        If ``name`` is provided the token counts against the per-client
        named-token cap. Raises :class:`TokenCapExceeded` if the cap is
        already met.
        """
        with self._guard(write=name is not None):
            if name is not None:
                if self.count_named(client_id) >= self.NAMED_TOKEN_CAP:
                    raise TokenCapExceeded(
                        f"client {client_id} already has "
                        f"{self.NAMED_TOKEN_CAP} named tokens"
                    )
            # Named tokens get the (longer, configurable) named lifetime; internal
            # session bearers keep the short 24 h TTL. A named TTL of 0 means
            # "never expires": the token lives until explicitly revoked.
            ttl = self.named_token_ttl if name is not None else self.TOKEN_TTL
            token = secrets.token_hex(32)
            now = time.time()
            expires_at = float("inf") if (name is not None and ttl == 0) else now + ttl
            at = AccessToken(
                token=_hash_secret(token),
                prefix=token[:12] if name is not None else "",
                client_id=client_id,
                expires_at=expires_at,
                name=name,
                created_at=now,
            )
            self._tokens[at.token] = at
            if name is not None:
                self._persist(at)
            self._cleanup()
            return token, ttl

    # --- OAuth grants --------------------------------------------------------

    def _mint_oauth(
        self, client_id: str, family_id: str | None, family_expires_at: float, consent: Consent,
    ) -> OAuthGrant:
        """Mint a persisted OAuth bearer, plus a refresh token when
        ``family_id`` is given. Neither outlives ``family_expires_at``, the
        absolute end of the sign-in. Caller holds the lock."""
        now = time.time()
        access = secrets.token_hex(32)
        access_expires_at = min(now + self.TOKEN_TTL, family_expires_at)
        # ``round``, not ``int``: the family end was stamped a few µs before
        # ``now`` on a fresh sign-in, and 86399.9999 must read as 24 h.
        expires_in = min(self.TOKEN_TTL, max(0, round(family_expires_at - now)))
        at = AccessToken(
            token=_hash_secret(access),
            client_id=client_id,
            expires_at=access_expires_at,
            created_at=now,
            family_id=family_id,
            consent=consent,
        )
        self._oauth_tokens[at.token] = at
        self._persist_oauth(at)
        refresh: str | None = None
        if family_id is not None:
            refresh = secrets.token_hex(32)
            rt = RefreshToken(
                token_hash=_hash_secret(refresh),
                client_id=client_id,
                family_id=family_id,
                expires_at=min(now + self.refresh_token_ttl, family_expires_at),
                created_at=now,
                family_expires_at=family_expires_at,
                consent=consent,
            )
            self._refresh_tokens[rt.token_hash] = rt
            self._persist_refresh(rt)
        return OAuthGrant(
            access_token=access, expires_in=expires_in, refresh_token=refresh,
        )

    def issue_oauth(
        self, client_id: str, *, refresh: bool = False, consent: Consent | None = None,
    ) -> OAuthGrant:
        """Issue a persisted OAuth access token for ``client_id``.

        With ``refresh=True`` (``authorization_code`` grant) a refresh token
        opening a new rotation family is issued alongside it. The family,
        and every token it will ever mint, ends ``SESSION_LIFETIME`` from now.
        """
        if consent is not None and (not consent.owner_id or consent.role not in ROLES):
            raise ValueError("invalid OAuth consent")
        with self._guard(write=True):
            family_id = secrets.token_hex(16) if refresh else None
            grant = self._mint_oauth(
                client_id, family_id, time.time() + self.SESSION_LIFETIME,
                consent or Consent.direct(client_id),
            )
            self._cleanup()
            return grant

    def refresh(
        self, refresh_token: str, client_id: str, *, current: Consent | None = None,
    ) -> OAuthGrant:
        """Exchange a refresh token for a new access + refresh token pair.

        The presented token is rotated out. Replaying a rotated-out token
        revokes its whole family (OAuth 2.1 / RFC 9700 reuse detection):
        either the legitimate client or an attacker holds a stolen copy,
        and there is no telling which. The new pair stops at the family's
        ``family_expires_at``, however recent the rotation: once the sign-in
        is 24 h old the client goes back through ``/oauth/authorize``.
        Raises :class:`RefreshTokenError`.
        """
        with self._lock:
            if client_id in self._unpruned_clients:
                raise RefreshTokenError("invalid")
        with self._guard(write=True):
            now = time.time()
            rt = self._refresh_tokens.get(_hash_secret(refresh_token))
            if (
                rt is None or rt.client_id != client_id
                or not rt.consent.permits(current or Consent.direct(client_id))
            ):
                raise RefreshTokenError("invalid")
            # Reuse is checked before the token's own idle expiry: a
            # rotated-out token replayed after its idle TTL is still a
            # stolen copy, and must still take the family down.
            if rt.used and now < rt.family_expires_at:
                if (
                    rt.replay is not None
                    and now - rt.used_at <= self.REFRESH_REUSE_GRACE
                ):
                    return rt.replay
                self.revoke_family(rt.family_id)
                failure = RefreshTokenError("reused", family_id=rt.family_id)
            elif now >= rt.expires_at or now >= rt.family_expires_at:
                if now >= rt.family_expires_at:
                    self.revoke_family(rt.family_id)
                else:
                    self._drop_refresh(rt.token_hash)
                failure = RefreshTokenError("expired", family_id=rt.family_id)
            else:
                rt.used = True
                rt.used_at = now
                # detect reuse past the idle timeout until the family ends
                rt.expires_at = rt.family_expires_at
                self._persist_refresh(rt)
                grant = self._mint_oauth(client_id, rt.family_id, rt.family_expires_at, rt.consent)
                rt.replay = grant
                self._cleanup()
                return grant
        # commit the revocation before reporting the rejected refresh
        raise failure

    def family_of(self, refresh_token: str) -> str | None:
        """Family id of a refresh token, for audit attribution."""
        with self._guard():
            rt = self._refresh_tokens.get(_hash_secret(refresh_token))
            return rt.family_id if rt is not None else None

    def _drop_refresh(self, token_hash: str) -> None:
        self._refresh_tokens.pop(token_hash, None)
        self._db_write("DELETE FROM refresh_tokens WHERE token_hash = ?", (token_hash,))

    def _drop_oauth(self, token_hash: str) -> None:
        self._oauth_tokens.pop(token_hash, None)
        self._db_write("DELETE FROM oauth_tokens WHERE token_hash = ?", (token_hash,))

    def revoke_family(self, family_id: str) -> None:
        """Immediately drop every access and refresh token of a family."""
        with self._guard(write=True):
            for h in [h for h, rt in self._refresh_tokens.items()
                      if rt.family_id == family_id]:
                del self._refresh_tokens[h]
            for h in [h for h, at in self._oauth_tokens.items()
                      if at.family_id == family_id]:
                del self._oauth_tokens[h]
            self._db_write("DELETE FROM refresh_tokens WHERE family_id = ?", (family_id,))
            self._db_write("DELETE FROM oauth_tokens WHERE family_id = ?", (family_id,))

    def revoke_client(self, client_id: str) -> int:
        """Drop all access and refresh tokens held by a deleted client."""
        with self._lock:
            hashes = [h for h, at in self._oauth_tokens.items() if at.client_id == client_id]
            tokens = [h for h, at in self._tokens.items() if at.client_id == client_id]
            for h in hashes:
                del self._oauth_tokens[h]
            for h in tokens:
                del self._tokens[h]
            for h in [h for h, rt in self._refresh_tokens.items() if rt.client_id == client_id]:
                del self._refresh_tokens[h]
            # The client is already removed from the authoritative registry.
            # A locked/failed SQLite store must not undo in-memory revocation
            # or abort a client-store reload/dashboard audit. Delete all three
            # tables atomically when possible and log persistence failures.
            if self._db is not None:
                try:
                    with self._db:
                        self._db.execute("BEGIN IMMEDIATE")
                        for table in ("named_tokens", "oauth_tokens", "refresh_tokens"):
                            self._db.execute(f"DELETE FROM {table} WHERE client_id = ?", (client_id,))
                    self._unpruned_clients.discard(client_id)
                except sqlite3.Error:
                    self._unpruned_clients.add(client_id)
                    _logger.exception("failed to delete persisted credentials for revoked client")
            return len(hashes) + len(tokens)

    def prune_unknown_clients(self, known_client_ids: set[str]) -> int:
        """Drop tokens held by clients that no longer exist."""
        with self._lock:
            if self._db is not None:
                try:
                    self._reload_tokens(self._db)
                except sqlite3.Error:
                    # still retire cached credentials while storage is unavailable
                    self._data_version = None
                    _logger.error("token refresh unavailable during registry cleanup")
            owners = {at.client_id for at in self._oauth_tokens.values()}
            owners |= {at.client_id for at in self._tokens.values()}
            owners |= {rt.client_id for rt in self._refresh_tokens.values()}
            stale = (owners - known_client_ids) | self._unpruned_clients
            for cid in stale:
                self.revoke_client(cid)
            return len(stale)

    def list_named(self, client_id: str) -> list[AccessToken]:
        """Return named tokens for ``client_id`` (newest first)."""
        with self._guard():
            self._cleanup()
            out = [
                replace(t, token=t.prefix) for t in self._tokens.values()
                if t.client_id == client_id and t.name is not None and not t.revoked
            ]
        out.sort(key=lambda t: t.created_at, reverse=True)
        return out

    def count_named(self, client_id: str) -> int:
        with self._guard():
            self._cleanup()
            return sum(
                1 for t in self._tokens.values()
                if t.client_id == client_id and t.name is not None and not t.revoked
            )

    def revoke_named(self, token_prefix: str, client_id: str) -> bool:
        """Revoke a named token owned by ``client_id``, identified by prefix.

        The prefix must match exactly one of the client's named tokens.
        Returns ``True`` on successful revocation, ``False`` otherwise.
        """
        if not 6 <= len(token_prefix) <= 64:
            return False
        digest = _hash_secret(token_prefix)
        with self._guard(write=True):
            matches = [
                t for t in self._tokens.values()
                if t.client_id == client_id
                and (t.prefix.startswith(token_prefix) or t.token == digest)
                and t.name is not None
                and not t.revoked
                and t.expires_at > time.time()
            ]
            if len(matches) != 1:
                return False
            return self._revoke_digest(matches[0].token)

    def validate_for_request(self, token: str) -> str | None:
        return self.validate(token, allow_grace=False)

    def validate(self, token: str, *, allow_grace: bool = True) -> str | None:
        """In-flight calls retain their identity briefly for audit attribution."""
        identity = self.authorization(token, allow_grace=allow_grace)
        return identity[0] if identity else None

    def authorization(
        self, token: str, *, allow_grace: bool = False,
    ) -> tuple[str, Consent | None] | None:
        with self._guard():
            token_hash = _hash_secret(token)
            access_token = self._tokens.get(token_hash)
            if not access_token:
                access_token = self._oauth_tokens.get(token_hash)
                if access_token is None:
                    return None
                if time.time() >= access_token.expires_at:
                    self._drop_oauth(token_hash)
                    return None
            elif time.time() >= access_token.expires_at:
                if access_token.name is not None:
                    self._unpersist(token_hash)
                del self._tokens[token_hash]
                return None
            if access_token.revoked and not allow_grace:
                return None
            if access_token.name is not None:
                return access_token.client_id, Consent.direct(access_token.client_id)
            return access_token.client_id, access_token.consent

    REVOKE_GRACE_SECONDS = 8.0

    def revoke(self, token: str) -> bool:
        """Reject new requests immediately and let the current response finish."""
        digest = _hash_secret(token)
        with self._lock:
            current = self._tokens.get(digest)
            if current is not None and current.name is None:
                return self._revoke_digest(digest)
        with self._guard(write=True):
            return self._revoke_digest(digest)

    def _revoke_digest(self, token_hash: str) -> bool:
        access_token = self._tokens.get(token_hash)
        if access_token is None:
            access_token = self._oauth_tokens.get(token_hash)
            if access_token is None:
                return False
            if access_token.family_id is not None:
                self.revoke_family(access_token.family_id)
                self._oauth_tokens[token_hash] = access_token
            else:
                self._db_write("DELETE FROM oauth_tokens WHERE token_hash = ?", (token_hash,))
        elif access_token.name is not None:
            self._unpersist(token_hash)
        access_token.revoked = True
        access_token.expires_at = min(access_token.expires_at, time.time() + self.REVOKE_GRACE_SECONDS)
        return True

    def _cleanup(self) -> None:
        with self._lock:
            now = time.time()
            expired = [t for t, at in self._tokens.items() if now >= at.expires_at]
            for t in expired:
                if self._tokens[t].name is not None:
                    self._unpersist(t)
                del self._tokens[t]
            for h in [h for h, at in self._oauth_tokens.items()
                      if now >= at.expires_at]:
                self._drop_oauth(h)
            for h in [h for h, rt in self._refresh_tokens.items()
                      if now >= rt.expires_at]:
                self._drop_refresh(h)
            # Raw pairs held for the retry grace are dropped once it's over.
            for rt in self._refresh_tokens.values():
                if rt.replay is not None and now - rt.used_at > self.REFRESH_REUSE_GRACE:
                    rt.replay = None


class CodeStore:
    """In-memory single-use authorization-code store with PKCE binding."""

    CODE_TTL = 60  # OAuth 2.1 recommends very short codes (<= 60s).

    def __init__(self) -> None:
        self._codes: dict[str, AuthCode] = {}

    def issue(
        self,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        *,
        consent: Consent | None = None,
    ) -> str:
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthCode(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=time.time() + self.CODE_TTL,
            consent=consent,
        )
        self._cleanup()
        return code

    def consume(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        *,
        consent: Consent | None = None,
    ) -> bool:
        """Validate and one-time consume a code.

        The code is popped unconditionally so a replay attempt cannot retry.
        """
        auth_code = self._codes.pop(code, None)
        if not auth_code:
            return False
        if time.time() >= auth_code.expires_at:
            return False
        if auth_code.client_id != client_id or auth_code.consent != consent:
            return False
        if auth_code.redirect_uri != redirect_uri:
            return False
        return verify_pkce(code_verifier, auth_code.code_challenge, auth_code.code_challenge_method)

    def _cleanup(self) -> None:
        now = time.time()
        expired = [c for c, ac in self._codes.items() if now >= ac.expires_at]
        for c in expired:
            del self._codes[c]
