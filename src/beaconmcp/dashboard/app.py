"""Starlette routes for the BeaconMCP dashboard.

Builds the route list and dependencies. Mounted under ``/app/*`` from
``__main__._run_http``. The MCP routes (``/mcp``, ``/oauth/*``,
``/.well-known/*``) are untouched.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from .. import __version__, audit, confirm
from ..access import AccessPolicy, allows
from ..auth import TOTP_REPLAY_MESSAGE, ClientRegistryUnavailable, TotpResult
from ..oidc import CLOCK_LEEWAY
from ..ratelimit import forwarded_host, forwarded_scheme
from . import csrf as csrf
from . import confirmations as approval_policy
from ..outcomes import tool_outcome
from .brand import brand_asset
from .console import ConsoleConfig
from .chat import (
    ChatEngine,
    ErrorEvent,
    TextDelta,
    ThinkingDelta,
    ToolCallEnd,
    ToolCallStart,
    ToolConfirmRequired,
    TurnInput,
    UsageAccumulated,
)
from .confirmations import ConfirmationStore
from .conversations import (
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    VALID_EFFORTS,
    VALID_MODELS,
    ConversationStore,
)
from .db import Database
from .dyn_reg import DynamicSlugStore, PendingLimitReached
from .passkeys import MAX_PASSKEYS_PER_CLIENT, PasskeyError, PasskeyService, is_secure_context
from .session import SESSION_TTL_SECONDS, Session, SessionStore
from .setup_guides import GUIDES, config_example, lifetime, public_endpoint
from .usage import UsageMeter, UsageStore


SESSION_COOKIE = "beaconmcp_session"

# 24h, matches the MCP TokenStore.TOKEN_TTL.
BEARER_TTL_SECONDS = 24 * 3600


_DASHBOARD_DIR = Path(__file__).parent
_TEMPLATES = Jinja2Templates(directory=_DASHBOARD_DIR / "templates")


@dataclass
class DashboardDeps:
    """Dependencies injected from ``__main__._run_http``."""

    database: Database
    session_store: SessionStore
    client_store: object  # beaconmcp.auth.ClientStore -- avoid import cycle
    token_store: object  # beaconmcp.auth.TokenStore
    # TOTP lockout, keyed on (client_id, source IP): see ratelimit.TotpLockout.
    totp_locked: Callable[[str, str], bool]
    totp_record_failure: Callable[[str, str], None]
    totp_record_success: Callable[[str, str], None]
    conversations: ConversationStore | None = None
    engine: ChatEngine | None = None
    confirmations: ConfirmationStore | None = None
    # Optional usage accounting + per-client budget. When unset, the
    # dashboard runs without any cost tracking or quota enforcement.
    usage: UsageStore | None = None
    # Public URL used by Gemini's backend to call this MCP server in
    # "remote" mode. Falls back to the request's Host header at call time
    # when unset. Ignored in "local" mode.
    mcp_public_url: str | None = None
    # "local": dashboard holds an MCP ClientSession (default; works on
    # any API key). "remote": pass an McpServer to Gemini with a public
    # URL so Google's backend calls MCP directly (Gemini 3 native).
    mcp_mode: str = "local"
    mcp_local_url: str | None = None
    # Slug store for OAuth DCR bootstrap URLs (ChatGPT). When unset, the
    # /app/connectors page is hidden and the slug-scoped OAuth endpoints
    # are not mounted.
    dyn_reg: DynamicSlugStore | None = None
    # Per-IP limiter guarding /app/login against brute-force. Optional so
    # tests/embedding paths can skip the limiter entirely.
    login_limiter: object | None = None
    trusted_proxies: tuple[str, ...] = ()
    # WebAuthn ceremonies for the passkey login/registration flow. When
    # unset (or reporting ``available is False``), the login page hides
    # every passkey affordance and the TOTP path is the only way in.
    passkeys: PasskeyService | None = None
    # Update notifications. ``updates_enabled`` gates the check (and with
    # it any network egress); ``allow_self_update`` gates the "Update now"
    # button. ``config_path`` is the YAML the update flow re-validates
    # against freshly pulled code.
    updates_enabled: bool = True
    allow_self_update: bool = True
    config_path: Path | None = None
    # sso identity (server.auth_mode both/sso). ``sso_label`` set = the login
    # page offers "Continue with <label>"; ``sso_hooks["dashboard"]`` is
    # registered here and called by the oidc callback in __main__
    sso_hooks: dict[str, Any] | None = None
    sso_label: str | None = None
    # false in auth_mode sso: no client secret / totp / passkey login
    builtin_login: bool = True
    console: ConsoleConfig = ConsoleConfig()
    access: AccessPolicy | None = None


# ?sso_error=<code> on /app/login, set by the oidc callback. fixed strings:
# the IdP's own error text is never echoed
_SSO_ERRORS = {
    "cancelled": "SSO sign-in was cancelled or refused.",
    "failed": "SSO sign-in failed. Try again.",
    "not_allowed": "Your SSO account isn't allowed to use this server.",
    "unreachable": "The SSO provider can't be reached right now.",
    "rate": "Too many attempts. Wait a moment and retry.",
}


# a step-up action (new token, connector url, self-update) by an sso user
# needs a sign-in this recent, in place of a totp code
SSO_STEP_UP_WINDOW = 600.0


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _is_secure(request: Request, trusted_proxies: tuple[str, ...]) -> bool:
    # Drives the Secure flag on the session and CSRF cookies, from the same
    # scheme the OAuth issuer and the passkey origin use. A direct plain-HTTP
    # request still gets a non-Secure cookie on that connection; what the
    # trust model rules out is an undeclared internet peer dressing a plain
    # connection up as https (see ratelimit.forwarded_scheme).
    return forwarded_scheme(request, trusted_proxies) == "https"


def _set_session_cookie(
    response: Response, session_id: str, secure: bool, *, lax: bool = False,
) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=secure,
        # lax with sso, like most panels: the IdP sends the browser back
        # through a cross-site redirect and a strict cookie would not ride
        # it. state changes are still guarded by the csrf token
        samesite="lax" if lax else "strict",
        path="/app",
    )


def _set_csrf_cookie(
    response: Response, secure: bool, token: str | None = None,
) -> str:
    """Issue (or re-issue) the double-submit CSRF cookie.

    ``token`` lets a caller mint the value first so it can also hand it to
    the client out-of-band -- the JSON login does that, because rotating
    the cookie without telling the page would leave its in-DOM token stale
    and every follow-up fetch would 403.
    """
    token = token or csrf.issue_token()
    response.set_cookie(
        csrf.CSRF_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=False,  # JS reads it for the X-CSRF-Token header
        secure=secure,
        samesite="strict",
        path="/app",
    )
    return token


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/app")
    response.delete_cookie(csrf.CSRF_COOKIE, path="/app")


def _render(
    template: str,
    request: Request,
    deps: DashboardDeps,
    *,
    status_code: int = 200,
    csrf_token: str | None = None,
    secure: bool | None = None,
    **context,
) -> HTMLResponse:
    """Render a Jinja2 template, ensuring a CSRF cookie is in place.

    ``deps`` is required so the CSRF cookie's Secure flag follows the same
    proxy trust as the session cookie, instead of a default that would
    silently trust every peer.
    """
    if secure is None:
        secure = _is_secure(request, deps.trusted_proxies)
    token = csrf_token or csrf.cookie_token(request)
    if not token:
        token = csrf.issue_token()
    context["csrf_token"] = token
    context["asset_v"] = ASSET_VERSION
    context.setdefault("sso_label", deps.sso_label)
    context.setdefault("builtin_login", deps.builtin_login)
    context.setdefault("chat_enabled", deps.engine is not None)
    context.setdefault("connectors_enabled", deps.dyn_reg is not None)
    context.setdefault("console", deps.console)
    response = _TEMPLATES.TemplateResponse(
        request, template, context, status_code=status_code
    )
    if csrf.cookie_token(request) != token:
        # Need to (re-)issue the cookie carrying the value we just rendered.
        response.set_cookie(
            csrf.CSRF_COOKIE,
            token,
            max_age=SESSION_TTL_SECONDS,
            httponly=False,
            secure=secure,
            samesite="strict",
            path="/app",
        )
    _apply_security_headers(response)
    return response


def _apply_security_headers(response: Response) -> None:
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    # Panel pages and API replies are per-session and must not be reused --
    # by a shared cache, or by the back button after a sign-out. It also
    # keeps the asset fingerprints these pages embed from going stale.
    # setdefault, so the SSE stream keeps its own directives.
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault(
        "Referrer-Policy", "strict-origin-when-cross-origin"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "script-src 'self'; "
        "object-src 'none'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'",
    )


def _revoke_session_bearer(deps: DashboardDeps, client_id: str, bearer: str | None) -> None:
    if bearer and deps.token_store.validate(bearer) == client_id:  # type: ignore[attr-defined]
        deps.token_store.revoke(bearer)  # type: ignore[attr-defined]


def _retire_session(deps: DashboardDeps, session_id: str) -> None:
    retired = deps.session_store.retire(session_id)
    if retired:
        _revoke_session_bearer(deps, *retired)


def _load_session(request: Request, deps: DashboardDeps) -> Session | None:
    session_id = deps.session_store.id_from_cookie(request.cookies.get(SESSION_COOKIE))
    if not session_id:
        return None
    session = deps.session_store.load(session_id, include_expired=True)
    if session:
        exists = getattr(deps.client_store, "exists", None)
        if session.is_expired() or (callable(exists) and not exists(session.client_id)):
            _retire_session(deps, session_id)
            return None
        client = deps.client_store.get(session.client_id)  # type: ignore[attr-defined]
        sso_session = bool(client and client.sso_subject)
        stale_kind = (
            (client is not None and client.is_connector)
            or (not deps.builtin_login and not sso_session)
            or (sso_session and not deps.sso_label)
        )
    if session and stale_kind:
        # auth_mode sso: a session opened with a client secret before the
        # switch would keep its totp powers (refresh, step-up). sso turned
        # off: an sso user's session has no way to renew. drop either
        _retire_session(deps, session_id)
        return None
    if session:
        deps.session_store.touch(session.session_id)
    return session


def _bearer_live(deps: DashboardDeps, session: Session) -> bool:
    """Timestamp says the bearer is valid AND TokenStore still knows it.

    The TokenStore is in-memory; a systemctl restart wipes every token
    while the SQLite-backed session keeps them. Without the second
    check, redirects like /app/refresh -> /app/chat -> stream ->
    session_expired -> /app/refresh loop forever because each step
    trusts ``session.bearer_valid()`` in isolation.
    """
    if not session.bearer_valid():
        return False
    validator = getattr(deps.token_store, "validate_for_request", None) or deps.token_store.validate
    return validator(session.mcp_bearer) == session.client_id


def _source_ip(request: Request, deps: DashboardDeps) -> str:
    """Client IP used to key the TOTP lockout (honours trusted proxies)."""
    from ..ratelimit import client_ip  # local import: avoid cycle at module load
    return client_ip(request, deps.trusted_proxies)


def _is_sso_user(deps: DashboardDeps, client_id: str) -> bool:
    client = deps.client_store.get(client_id)  # type: ignore[attr-defined]
    return bool(client is not None and client.sso_subject)


def _builtin_credentials(deps: DashboardDeps, client_id: str, secret: str) -> bool:
    client = deps.client_store.get(client_id)  # type: ignore[attr-defined]
    if client is not None and (client.is_connector or client.is_sso_user):
        return False
    return deps.client_store.verify(client_id, secret)  # type: ignore[attr-defined]


def _sso_step_up_error(session: Session) -> str | None:
    """None when the IdP authenticated this sso user recently enough.

    only the id_token auth_time counts (OIDC core 2), never when the
    BeaconMCP session started: an IdP can sign someone in silently from an
    old session. no auth_time = no step-up (fails closed)."""
    now = time.time()
    if type(session.auth_time) in (int, float) and (
        now - SSO_STEP_UP_WINDOW < session.auth_time <= now + CLOCK_LEEWAY
    ):
        return None
    return "To confirm your identity, sign in again with SSO and retry."


async def _check_totp(
    deps: DashboardDeps, client_id: str, code: str, request: Request,
) -> TotpResult:
    """Check a 2FA code, recording a lockout strike only for a wrong one.

    The dashboard prompts for 2FA on several actions (login, minting a token,
    adding a connector). Doing two of them inside the same 30 s step means the
    authenticator still shows the code the operator just spent, so a replay is
    an ordinary mistake -- counting it towards the 5-strike lockout would lock
    a legitimate operator out of their own panel.
    """
    result = await asyncio.to_thread(deps.client_store.check_totp, client_id, code)  # type: ignore[attr-defined]
    if result is TotpResult.INVALID:
        deps.totp_record_failure(client_id, _source_ip(request, deps))
    return result


def _totp_error(result: TotpResult, invalid_message: str) -> str:
    return TOTP_REPLAY_MESSAGE if result is TotpResult.REPLAY else invalid_message


async def _step_up_error(
    deps: DashboardDeps, session: Session, totp: str, request: Request,
) -> tuple[str | None, int]:
    """second check before a sensitive action (new token, connector url,
    self-update): a fresh IdP authentication for an sso user, a TOTP code
    otherwise. returns ``(None, 200)`` when it passes, else the message and
    the http status a json caller should use."""
    if _is_sso_user(deps, session.client_id):
        error = _sso_step_up_error(session)
        return (error, 401) if error else (None, 200)
    ip = _source_ip(request, deps)
    if not totp:
        return "2FA code is required.", 400
    if deps.totp_locked(session.client_id, ip):
        return "Too many 2FA attempts; try again in 5 minutes.", 429
    result = await _check_totp(deps, session.client_id, totp, request)
    if result is not TotpResult.OK:
        return _totp_error(result, "Invalid 2FA code."), 401
    current = _load_session(request, deps)
    if current is None or current.session_id != session.session_id or not _bearer_live(deps, current):
        return "Your session expired. Sign in again.", 401
    deps.totp_record_success(session.client_id, ip)
    return None, 200


def _compute_asset_version() -> str:
    # packaged files may share a timestamp across builds
    bundle = hashlib.sha256()
    try:
        for path in sorted((_DASHBOARD_DIR / "static").iterdir()):
            if path.is_file():
                bundle.update(path.name.encode())
                bundle.update(str(path.stat().st_mtime_ns).encode())
                bundle.update(hashlib.sha256(path.read_bytes()).digest())
    except OSError:
        return "0"
    return bundle.hexdigest()[:16]


#: Computed once per process: a restart is exactly when the bundle can change.
ASSET_VERSION = _compute_asset_version()


class _ImmutableStaticFiles(StaticFiles):
    """StaticFiles for URLs that carry a content fingerprint.

    Safe to cache hard *because* the query string changes whenever the
    bytes do. Requests without a version (a hand-typed URL, an old cached
    page) fall back to revalidate-every-time so they can never pin stale
    code.
    """

    def file_response(self, full_path, stat_result, scope, *args, **kwargs) -> Response:
        response = super().file_response(
            full_path, stat_result, scope, *args, **kwargs
        )
        query = scope.get("query_string") or b""
        versioned = ASSET_VERSION != "0" and query == f"v={ASSET_VERSION}".encode()
        response.headers.setdefault(
            "Cache-Control",
            "public, max-age=31536000, immutable" if versioned else "no-cache",
        )
        return response


def _wants_json(request: Request) -> bool:
    return request.headers.get("x-beaconmcp-mode", "") == "json"


def _expired_form(request: Request, *, logout: bool = False) -> Response:
    if _wants_json(request) or "text/html" not in request.headers.get("accept", ""):
        return _json({"error": "csrf"}, status=403)
    # a stale form must not replace a newer session's cookies
    response = _TEMPLATES.TemplateResponse(
        request, "login.html", {
            "asset_v": ASSET_VERSION, "expired": True, "logout": logout,
            "builtin_login": False,
        }, status_code=403,
    )
    _apply_security_headers(response)
    return response


def _passkeys_ready(deps: DashboardDeps) -> bool:
    return deps.passkeys is not None and deps.passkeys.available


# ---------------------------------------------------------------------------
# Route factories
# ---------------------------------------------------------------------------

def build_dashboard_routes(deps: DashboardDeps) -> list[Route | Mount]:
    """Return Starlette routes for the dashboard, ready to mount."""

    def _default_landing() -> str:
        """Post-login destination: chat if Gemini is configured, else tokens."""
        return "/app/chat" if deps.engine is not None else "/app/tokens"

    async def index(request: Request) -> Response:
        session = _load_session(request, deps)
        if session and _bearer_live(deps, session):
            return RedirectResponse(_default_landing(), status_code=302)
        if session:
            return RedirectResponse("/app/refresh", status_code=302)
        return RedirectResponse("/app/login", status_code=302)

    async def login_get(request: Request) -> Response:
        sso_error = _SSO_ERRORS.get(request.query_params.get("sso_error", ""))
        session = _load_session(request, deps)
        # an sso error is always shown: bouncing to /app/refresh would send an
        # sso user straight back to the IdP that just failed (loop)
        if session and sso_error is None:
            # If a valid session already exists, send to the default landing.
            if _bearer_live(deps, session):
                return RedirectResponse(_default_landing(), status_code=302)
            # Session valid but bearer stale -> refresh page is the right one.
            return RedirectResponse("/app/refresh", status_code=302)

        return _render(
            "login.html",
            request,
            deps,
            client_id="",
            next=request.query_params.get("next", ""),
            banner=sso_error,
            locked=False,
            passkeys_enabled=_passkeys_ready(deps),
            secure_context=is_secure_context(request, deps.trusted_proxies),
        )

    def _login_success_payload(
        request: Request, session: Session, *, next_url: str, bearer_ttl: int,
    ) -> dict[str, Any]:
        """Data the post-2FA screen renders: expiry + passkey affordances."""
        return {
            "ok": True,
            "next": next_url,
            "client_id": session.client_id,
            "client_name": (
                deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
                or session.client_id
            ),
            # Two different clocks, and users care about both: the MCP bearer
            # is what actually stops working (a 2FA re-prompt at /app/refresh),
            # while the signed-in cookie is what saves them the full login.
            "bearer_expires_at": time.time() + bearer_ttl,
            "session_expires_at": session.expires_at,
            "passkeys_enabled": _passkeys_ready(deps),
            "secure_context": is_secure_context(request, deps.trusted_proxies),
            "passkey_count": (
                deps.passkeys.store.count_for_client(session.client_id)
                if _passkeys_ready(deps) else 0
            ),
        }

    def _start_session(
        request: Request,
        *,
        client_id: str,
        client_secret: str,
        next_url: str,
        as_json: bool | None = None,
        auth_time: float | None = None,
        replaces: str | None = None,
    ) -> Response:
        """Mint the MCP bearer + session row and attach the cookies.

        Shared by the TOTP login and the passkey login so the two paths
        cannot drift on cookie flags or bearer lifetime.
        """
        previous = replaces or deps.session_store.id_from_cookie(request.cookies.get(SESSION_COOKIE))
        if previous:
            _retire_session(deps, previous)
        bearer, ttl = deps.token_store.issue(client_id)  # type: ignore[attr-defined]
        ua = request.headers.get("user-agent", "")[:200]
        try:
            session = deps.session_store.create(
                client_id=client_id,
                client_secret=client_secret,
                mcp_bearer=bearer,
                bearer_ttl_seconds=ttl,
                user_agent=ua,
                auth_time=auth_time,
            )
        except sqlite3.Error:
            deps.token_store.revoke(bearer)  # type: ignore[attr-defined]
            audit.emit("dashboard.login.fail", client_id=client_id, reason="session_unavailable")
            return _json({"ok": False, "error": "Session storage unavailable."}, status=503)
        secure = _is_secure(request, deps.trusted_proxies)
        new_csrf = csrf.issue_token()
        if as_json if as_json is not None else _wants_json(request):
            payload = _login_success_payload(
                request, session, next_url=next_url, bearer_ttl=ttl,
            )
            payload["csrf_token"] = new_csrf
            response: Response = JSONResponse(payload)
        else:
            response = RedirectResponse(next_url, status_code=303)
        _set_session_cookie(
            response, session.cookie, secure, lax=bool(deps.sso_label),
        )
        _set_csrf_cookie(response, secure, new_csrf)
        _apply_security_headers(response)
        return response

    async def login_post(request: Request) -> Response:
        if not await csrf.verify(request):
            return _expired_form(request)
        if not deps.builtin_login:
            return _json(
                {"ok": False, "error": "Sign in with SSO.", "locked": False},
                status=403,
            )

        # Per-IP rate limit. Comes before CSRF was fine too, but putting it
        # after CSRF keeps the error ordering consistent with /oauth/token.
        limiter = deps.login_limiter
        if limiter is not None:
            from ..ratelimit import client_ip as _client_ip  # local import: avoid cycle at module load
            ip = _client_ip(request, deps.trusted_proxies)
            if not limiter.check(ip):  # type: ignore[attr-defined]
                retry = limiter.retry_after(ip)  # type: ignore[attr-defined]
                message = (
                    f"Too many attempts from this address. Retry in {retry}s."
                )
                if _wants_json(request):
                    return _json(
                        {"ok": False, "error": message, "locked": True}, status=429,
                    )
                return _render(
                    "login.html",
                    request,
                    deps,
                    client_id="",
                    next="",
                    banner=message,
                    locked=True,
                    status_code=429,
                    passkeys_enabled=_passkeys_ready(deps),
                    secure_context=is_secure_context(request, deps.trusted_proxies),
                )

        form = await request.form()

        def _v(name: str) -> str:
            v = form.get(name, "")
            return v if isinstance(v, str) else ""

        client_id = _v("client_id").strip()
        client_secret = _v("client_secret")
        totp = _v("totp").strip()
        next_url = _v("next").strip() or _default_landing()
        if not next_url.startswith("/app/"):
            next_url = _default_landing()

        def _fail(message: str, *, status: int = 400, locked: bool = False) -> Response:
            if _wants_json(request):
                return _json(
                    {"ok": False, "error": message, "locked": locked, "code_locked": locked},
                    status=status,
                )
            return _render(
                "login.html",
                request,
                deps,
                client_id=client_id,
                next=next_url if next_url != _default_landing() else "",
                banner="Too many attempts. Reload in 5 minutes to use a code." if locked else message,
                locked=False, code_locked=locked,
                status_code=status,
                passkeys_enabled=_passkeys_ready(deps),
                secure_context=is_secure_context(request, deps.trusted_proxies),
            )

        if not client_id or not client_secret or not totp:
            return _fail("All fields are required.")

        if not _builtin_credentials(deps, client_id, client_secret):
            return _fail("Invalid credentials.", status=401)

        if deps.totp_locked(client_id, _source_ip(request, deps)):
            return _fail(
                "Too many attempts. Try again in 5 minutes.",
                status=429,
                locked=True,
            )

        totp_result = await _check_totp(deps, client_id, totp, request)
        if totp_result is not TotpResult.OK:
            audit.emit(
                "dashboard.login.fail", client_id=client_id,
                reason=f"totp:{totp_result.value}",
            )
            return _fail(
                _totp_error(
                    totp_result,
                    "Invalid 2FA code. Check that your device clock is in sync.",
                ),
                status=401,
                locked=deps.totp_locked(client_id, _source_ip(request, deps)),
            )

        deps.totp_record_success(client_id, _source_ip(request, deps))
        response = _start_session(
            request,
            client_id=client_id,
            client_secret=client_secret,
            next_url=next_url,
        )
        if response.status_code < 400:
            audit.emit("dashboard.login.ok", client_id=client_id)
        return response

    async def sso_start(request: Request) -> Response:
        """``/app/sso``: dashboard sign-in through the IdP. a plain GET link,
        like most "sign in with" buttons; it only starts the round trip.

        lives under /app so it sees the session cookie (path=/app) and can
        hand the old session to the callback, which replaces it.
        ``?reauth=1`` asks the IdP to authenticate again (max_age=0): the
        step-up path. a stale bearer renews without it."""
        start = (deps.sso_hooks or {}).get("start")
        if not deps.sso_label or start is None:
            return RedirectResponse("/app/login", status_code=302)
        next_url = request.query_params.get("next", "").strip()
        if not next_url.startswith("/app/"):
            next_url = ""
        return await start(
            request,
            next_url=next_url,
            reauth=request.query_params.get("reauth") == "1",
            replaces=deps.session_store.id_from_cookie(request.cookies.get(SESSION_COOKIE)),
        )

    def _sso_finish(
        request: Request, client_id: str, next_url: str,
        auth_time: float | None, replaces: str,
    ) -> Response:
        """called by the oidc callback once the sso account is allowed in.
        ``replaces``: session id of the browser that started the sign-in."""
        if not next_url.startswith("/app/"):
            next_url = _default_landing()
        return _start_session(
            request, client_id=client_id, client_secret="",
            next_url=next_url, as_json=False, auth_time=auth_time, replaces=replaces,
        )

    if deps.sso_hooks is not None and deps.sso_label:
        deps.sso_hooks["dashboard"] = _sso_finish

    def _sso_renew_redirect(next_url: str) -> Response:
        """stale bearer of an sso user: straight back through the IdP, which
        usually renews silently. a failure lands on /app/login with the
        error shown, never back here."""
        if not next_url.startswith("/app/"):
            next_url = ""
        query = f"?next={quote(next_url, safe='/')}" if next_url else ""
        return RedirectResponse(f"/app/sso{query}", status_code=302)

    async def refresh_get(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if _bearer_live(deps, session):
            return RedirectResponse(_default_landing(), status_code=302)
        if _is_sso_user(deps, session.client_id):
            return _sso_renew_redirect(request.query_params.get("next", ""))

        client_name = (
            deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
            or session.client_id
        )
        return _render(
            "totp_refresh.html",
            request,
            deps,
            client_id=session.client_id,
            client_name=client_name,
            next=request.query_params.get("next", ""),
            banner=None,
            locked=deps.totp_locked(session.client_id, _source_ip(request, deps)),
        )

    async def refresh_post(request: Request) -> Response:
        if not await csrf.verify(request):
            return _expired_form(request)

        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if _is_sso_user(deps, session.client_id):
            return _sso_renew_redirect("")

        form = await request.form()
        totp_value = form.get("totp", "")
        totp = totp_value.strip() if isinstance(totp_value, str) else ""
        next_value = form.get("next", "")
        next_url = next_value.strip() if isinstance(next_value, str) else ""
        if not (next_url.startswith("/app/")):
            next_url = _default_landing()

        client_name = (
            deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
            or session.client_id
        )

        def _fail(message: str, *, status: int = 400, locked: bool = False) -> Response:
            return _render(
                "totp_refresh.html",
                request,
                deps,
                client_id=session.client_id,
                client_name=client_name,
                next=next_url if next_url != _default_landing() else "",
                banner=message,
                locked=locked,
                status_code=status,
            )

        if not totp:
            return _fail("2FA code is required.")

        if deps.totp_locked(session.client_id, _source_ip(request, deps)):
            return _fail(
                "Too many attempts. Try again in 5 minutes.",
                status=429, locked=True,
            )

        totp_result = await _check_totp(deps, session.client_id, totp, request)
        if totp_result is not TotpResult.OK:
            return _fail(
                _totp_error(totp_result, "Invalid 2FA code."),
                status=401,
                locked=deps.totp_locked(session.client_id, _source_ip(request, deps)),
            )

        deps.totp_record_success(session.client_id, _source_ip(request, deps))

        # Re-issue MCP bearer using the stored client_secret.
        secret = deps.session_store.get_client_secret(session.session_id)
        if not secret or not deps.client_store.verify(session.client_id, secret):  # type: ignore[attr-defined]
            # Stored credentials no longer valid (admin revoked client, key rotated).
            _retire_session(deps, session.session_id)
            response = RedirectResponse("/app/login", status_code=302)
            _clear_session_cookies(response)
            _apply_security_headers(response)
            return response

        bearer, ttl = deps.token_store.issue(session.client_id)  # type: ignore[attr-defined]
        try:
            renewed = deps.session_store.update_bearer(
                session.session_id, mcp_bearer=bearer, bearer_ttl_seconds=ttl,
                expected_bearer=session.mcp_bearer,
            )
        except sqlite3.Error:
            deps.token_store.revoke(bearer)  # type: ignore[attr-defined]
            return _json({"error": "Session storage unavailable."}, status=503)
        if not renewed:
            deps.token_store.revoke(bearer)  # type: ignore[attr-defined]
            return RedirectResponse("/app/login", status_code=302)
        _revoke_session_bearer(deps, session.client_id, session.mcp_bearer)

        response = RedirectResponse(next_url, status_code=303)
        _apply_security_headers(response)
        return response

    async def logout(request: Request) -> Response:
        if not await csrf.verify(request):
            return _expired_form(request, logout=True)
        session_id = deps.session_store.id_from_cookie(request.cookies.get(SESSION_COOKIE))
        if session_id:
            _retire_session(deps, session_id)
        response = RedirectResponse("/app/login", status_code=303)
        _clear_session_cookies(response)
        _apply_security_headers(response)
        return response

    def _role(session: Session) -> str:
        # dashboard sessions only belong to root identities
        return deps.access.role(session.client_id) if deps.access else "admin"

    def _role_denied(session: Session, tool: str) -> Response:
        audit.emit("dashboard.role_denied", client_id=session.client_id, role=_role(session), tool=tool)
        return _json({"error": "role_required"}, status=403)

    async def console_page(request: Request) -> Response:
        page = request.url.path.rsplit("/", 1)[-1]
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse(f"/app/refresh?next=/app/{page}", status_code=302)
        return _render(
            "usage_cost.html" if page == "usage" else f"{page}.html",
            request, deps,
            client_name=deps.client_store.get_name(session.client_id) or "Unknown",
            console_view=page,
            role=_role(session),
            can_list_sessions=allows(_role(session), "ssh_list_sessions"),
            version=__version__,
            confirmation_tools=sorted(t for t in confirm.active_tools() if allows(_role(session), t)),
            remote_mode=deps.mcp_mode == "remote",
            tracking=deps.usage is not None,
            updates_enabled=deps.updates_enabled,
            update_allowed=deps.allow_self_update,
            bearer_expires=_human_time(session.mcp_bearer_expires_at),
            session_expires=_human_time(session.expires_at),
        )

    async def inspect_read(request: Request) -> Response:
        from . import mcp_bridge

        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        target = deps.console.read_call(await _read_json(request))
        if not target:
            return _json({"error": "invalid_request"}, status=400)
        name, args = target
        if not allows(_role(session), name, args):
            return _role_denied(session, name)
        if confirm.requires_confirmation(name, args):
            return _json({"error": "confirmation_required"}, status=403)
        snapshot = None
        try:
            async with asyncio.timeout(35), mcp_bridge.open_session(
                _local_mcp_url(deps), session.mcp_bearer or "",
            ) as mcp_session:
                result = await mcp_session.call_tool(name, args)
                if not result.is_error:
                    snapshot = deps.console.snapshot(name, result.structured_content, device=args.get("device_id"))
        except Exception:
            snapshot = None
        audit.emit(
            "dashboard.inspect", tool=name, client_id=session.client_id,
            status="error" if snapshot is None else "ok",
        )
        if snapshot is None or "error" in snapshot:
            return _json(snapshot or {"error": "read_unavailable"}, status=502)
        return _json(snapshot)

    async def tokens_get(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse("/app/refresh?next=/app/tokens", status_code=302)
        return _render_tokens_page(
            request, session, deps, guide=request.query_params.get("client"),
        )

    async def tokens_create(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse("/app/refresh?next=/app/tokens", status_code=302)
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)

        form = await request.form()
        guide = form.get("client")
        guide = guide if isinstance(guide, str) else None
        name_raw = form.get("name", "")
        name = (name_raw if isinstance(name_raw, str) else "").strip()
        totp_raw = form.get("totp", "")
        totp = (totp_raw if isinstance(totp_raw, str) else "").strip()

        if not name:
            return _render_tokens_page(
                request, session, deps, guide=guide,
                form_error="Name is required.",
                form_name=name,
            )
        if len(name) > 60:
            return _render_tokens_page(
                request, session, deps, guide=guide,
                form_error="Name cannot exceed 60 characters.",
                form_name=name,
            )
        step_up, _ = await _step_up_error(deps, session, totp, request)
        if step_up is not None:
            return _render_tokens_page(
                request, session, deps, guide=guide, form_error=step_up, form_name=name,
            )

        try:
            token, ttl = deps.token_store.issue(  # type: ignore[attr-defined]
                session.client_id, name=name,
            )
        except Exception as exc:  # noqa: BLE001
            # TokenCapExceeded lives in beaconmcp.auth; catch broadly so
            # we don't take on a circular import just for this check.
            if type(exc).__name__ == "TokenCapExceeded":
                return _render_tokens_page(
                    request, session, deps, guide=guide,
                    form_error=(
                        "Limit reached: 3 active tokens maximum. "
                        "Revoke one before creating a new one."
                    ),
                    form_name=name,
                )
            raise

        return _render_tokens_page(
            request, session, deps, guide=guide,
            just_created={"name": name, "token": token, "ttl": ttl},
        )

    # --- ChatGPT connectors (OAuth DCR) ----------------------------------

    def _connectors_enabled() -> bool:
        return deps.dyn_reg is not None

    def _render_connectors_page(
        request: Request,
        session: Session,
        *,
        form_error: str | None = None,
        form_label: str = "",
        just_created: dict[str, Any] | None = None,
    ) -> Response:
        store = deps.dyn_reg
        assert store is not None  # checked by caller
        pending = [
            {
                "pending_id": row.cancel_id,
                "label": row.label,
                "expires": _human_time(row.expires_at),
            }
            for row in store.pending_for_owner(session.client_id)
        ]
        derived = deps.client_store.list_derived(session.client_id)  # type: ignore[attr-defined]
        derived_rows = [
            {
                "client_id": c.client_id,
                "name": c.name,
                "created_at_human": _human_time(c.created_at),
            }
            for c in derived
        ]
        return _render(
            "connectors.html",
            request,
            deps,
            client_id=session.client_id,
            client_name=(
                deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
                or session.client_id
            ),
            pending_slugs=pending,
            derived_clients=derived_rows,
            slug_lifetime=lifetime(store.TTL_SECONDS),
            pending_limit=store.MAX_PENDING,
            mcp_url=_client_endpoint(request, deps),
            sso_fresh=_sso_step_up_error(session) is None,
            form_error=form_error,
            form_label=form_label,
            just_created=just_created,
            sso_user=_is_sso_user(deps, session.client_id),
            locked=deps.totp_locked(session.client_id, _source_ip(request, deps)),
        )

    async def connectors_get(request: Request) -> Response:
        if not _connectors_enabled():
            return RedirectResponse("/app/tokens", status_code=302)
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse(
                "/app/refresh?next=/app/connectors", status_code=302,
            )
        return _render_connectors_page(request, session)

    async def connectors_mint(request: Request) -> Response:
        if not _connectors_enabled():
            return RedirectResponse("/app/tokens", status_code=302)
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse(
                "/app/refresh?next=/app/connectors", status_code=302,
            )
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)

        form = await request.form()
        label_raw = form.get("label", "")
        label = (label_raw if isinstance(label_raw, str) else "").strip()
        totp_raw = form.get("totp", "")
        totp_code = (totp_raw if isinstance(totp_raw, str) else "").strip()

        if not label:
            return _render_connectors_page(
                request, session, form_error="Label is required.", form_label=label,
            )
        if len(label) > 60:
            return _render_connectors_page(
                request, session,
                form_error="Label cannot exceed 60 characters.",
                form_label=label,
            )
        endpoint = _client_endpoint(request, deps)
        if not endpoint:
            return _render_connectors_page(request, session, form_label=label)
        step_up, _ = await _step_up_error(deps, session, totp_code, request)
        if step_up is not None:
            return _render_connectors_page(
                request, session, form_error=step_up, form_label=label,
            )

        store = deps.dyn_reg
        assert store is not None
        store.prune_expired()
        try:
            row = store.mint(owner_client_id=session.client_id, label=label)
        except PendingLimitReached:
            return _render_connectors_page(
                request, session, form_label=label,
                form_error="Too many pending links. Cancel an unused link or wait for it to expire.",
            )
        return _render_connectors_page(
            request, session,
            just_created={
                "url": f"{endpoint}/c/{row.slug}",
                "label": label,
                "expires": _human_time(row.expires_at),
            },
        )

    async def connectors_slug_delete(request: Request) -> Response:
        if not _connectors_enabled():
            return RedirectResponse("/app/tokens", status_code=302)
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse(
                "/app/refresh?next=/app/connectors", status_code=302,
            )
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)
        form = await request.form()
        slug_raw = form.get("slug", "")
        slug = (slug_raw if isinstance(slug_raw, str) else "").strip()
        pending_id = form.get("pending_id")
        store = deps.dyn_reg
        assert store is not None
        if pending_id:
            slug = next((
                item.slug for item in store.pending_for_owner(session.client_id)
                if item.cancel_id == pending_id
            ), "")
        if slug:
            store.delete_unused(slug, session.client_id)
        return RedirectResponse("/app/connectors", status_code=303)

    async def connectors_revoke(request: Request) -> Response:
        if not _connectors_enabled():
            return RedirectResponse("/app/tokens", status_code=302)
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse(
                "/app/refresh?next=/app/connectors", status_code=302,
            )
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)
        form = await request.form()
        client_id_raw = form.get("client_id", "")
        client_id = (client_id_raw if isinstance(client_id_raw, str) else "").strip()
        if client_id:
            target = deps.client_store.get(client_id)  # type: ignore[attr-defined]
            # Only allow revoking clients WE own.
            if target is not None and target.owner_client_id == session.client_id:
                try:
                    deps.client_store.revoke(client_id)  # type: ignore[attr-defined]
                except ClientRegistryUnavailable:
                    # Do not claim a revocation was made while the durable
                    # registry is unavailable.
                    return JSONResponse(
                        {"error": "temporarily_unavailable"},
                        status_code=503,
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
                    )
                # OAuth tokens are persisted now: kill them with the client.
                deps.token_store.revoke_client(client_id)  # type: ignore[attr-defined]
                audit.emit(
                    "auth.client.revoke", client_id=client_id,
                    owner_client_id=session.client_id, via="dashboard",
                )
        return RedirectResponse("/app/connectors", status_code=303)

    async def tokens_revoke(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse("/app/refresh?next=/app/tokens", status_code=302)
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)
        form = await request.form()
        prefix_raw = form.get("token_prefix", "")
        prefix = (prefix_raw if isinstance(prefix_raw, str) else "").strip()
        if prefix:
            deps.token_store.revoke_named(  # type: ignore[attr-defined]
                prefix, session.client_id,
            )
        return RedirectResponse("/app/tokens", status_code=303)

    # --- Passkeys (WebAuthn) ---------------------------------------------

    def _passkey_service() -> PasskeyService | Response:
        if not _passkeys_ready(deps):
            return _json({"error": "passkeys_unavailable"}, status=503)
        assert deps.passkeys is not None
        return deps.passkeys

    async def api_passkeys_list(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        return _json({
            "passkeys": [
                p.to_json() for p in service.store.list_for_client(session.client_id)
            ],
        })

    async def api_passkeys_register_options(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        if _is_sso_user(deps, session.client_id):
            return _json(
                {"error": "Passkeys are handled by your SSO provider."}, status=403,
            )
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        try:
            options, state = service.registration_options(
                request,
                client_id=session.client_id,
                client_name=(
                    deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
                    or session.client_id
                ),
                session_id=session.session_id,
            )
        except PasskeyError as exc:
            return _json({"error": str(exc)}, status=400)
        return _json({"options": options, "state": state})

    async def api_passkeys_register_verify(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        body = await _read_json(request)
        credential = body.get("credential")
        state = str(body.get("state") or "")
        if not isinstance(credential, dict) or not state:
            return _json({"error": "invalid_request"}, status=400)
        label_raw = body.get("label")
        try:
            record = service.verify_registration(
                request,
                state=state,
                credential=credential,
                label=label_raw if isinstance(label_raw, str) else None,
                session_id=session.session_id,
                expected_client_id=session.client_id,
            )
        except PasskeyError as exc:
            audit.emit(
                "dashboard.passkey.register.fail",
                client_id=session.client_id, reason=str(exc),
            )
            return _json({"error": str(exc)}, status=400)
        audit.emit(
            "dashboard.passkey.register.ok",
            client_id=session.client_id, label=record.label,
        )
        return _json({"ok": True, "passkey": record.to_json()}, status=201)

    async def api_passkeys_delete(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        body = await _read_json(request)
        credential_id = str(body.get("credential_id") or "").strip()
        if not credential_id:
            return _json({"error": "invalid_request"}, status=400)
        if not service.store.delete(credential_id, session.client_id):
            return _json({"error": "not_found"}, status=404)
        audit.emit("dashboard.passkey.revoke", client_id=session.client_id)
        return _json({"ok": True})

    async def passkeys_remove(request: Request) -> Response:
        """Form-POST twin of the JSON delete, for the tokens page.

        The tokens page is deliberately JS-free for destructive actions, so
        removing a passkey posts a plain form and lands back on the page.
        """
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse("/app/refresh?next=/app/tokens", status_code=302)
        if not await csrf.verify(request):
            return JSONResponse({"error": "csrf"}, status_code=403)
        if _passkeys_ready(deps):
            form = await request.form()
            raw = form.get("credential_id", "")
            credential_id = (raw if isinstance(raw, str) else "").strip()
            assert deps.passkeys is not None
            if credential_id and deps.passkeys.store.delete(
                credential_id, session.client_id,
            ):
                audit.emit("dashboard.passkey.revoke", client_id=session.client_id)
        return RedirectResponse("/app/tokens", status_code=303)

    def _passkey_login_rate_limited(request: Request) -> Response | None:
        """Apply the login limiter to the unauthenticated passkey endpoints.

        These take a client_id/client_secret pair, so they are just as much
        a credential-stuffing surface as /app/login itself.
        """
        limiter = deps.login_limiter
        if limiter is None:
            return None
        from ..ratelimit import client_ip as _client_ip  # local: avoid import cycle
        ip = _client_ip(request, deps.trusted_proxies)
        if limiter.check(ip):  # type: ignore[attr-defined]
            return None
        retry = limiter.retry_after(ip)  # type: ignore[attr-defined]
        return _json(
            {
                "ok": False,
                "error": f"Too many attempts from this address. Retry in {retry}s.",
            },
            status=429,
        )

    async def api_passkeys_auth_options(request: Request) -> Response:
        """Start a passkey sign-in. Requires the client credentials first.

        The passkey replaces the TOTP factor only: without a valid
        client_id/client_secret we will not even disclose whether a client
        has credentials registered.
        """
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        if not deps.builtin_login:
            return _json({"ok": False, "error": "Sign in with SSO."}, status=403)
        limited = _passkey_login_rate_limited(request)
        if limited is not None:
            return limited
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        body = await _read_json(request)
        client_id = str(body.get("client_id") or "").strip()
        client_secret = str(body.get("client_secret") or "")
        if not client_id or not client_secret:
            return _json({"ok": False, "error": "Missing credentials."}, status=400)
        if not _builtin_credentials(deps, client_id, client_secret):
            return _json({"ok": False, "error": "Invalid credentials."}, status=401)
        try:
            options, state = service.authentication_options(
                request, client_id=client_id,
            )
        except PasskeyError as exc:
            return _json({"ok": False, "error": str(exc)}, status=400)
        return _json({"ok": True, "options": options, "state": state})

    async def api_passkeys_auth_verify(request: Request) -> Response:
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        if not deps.builtin_login:
            return _json({"ok": False, "error": "Sign in with SSO."}, status=403)
        limited = _passkey_login_rate_limited(request)
        if limited is not None:
            return limited
        service = _passkey_service()
        if isinstance(service, Response):
            return service
        body = await _read_json(request)
        client_id = str(body.get("client_id") or "").strip()
        client_secret = str(body.get("client_secret") or "")
        state = str(body.get("state") or "")
        credential = body.get("credential")
        if not client_id or not client_secret or not state:
            return _json({"ok": False, "error": "Missing credentials."}, status=400)
        if not isinstance(credential, dict):
            return _json({"ok": False, "error": "Malformed passkey response."}, status=400)
        # Re-verify the secret: the options call proved it once, but the
        # state token alone must never be enough to mint a session.
        if not _builtin_credentials(deps, client_id, client_secret):
            return _json({"ok": False, "error": "Invalid credentials."}, status=401)

        try:
            record = service.verify_authentication(
                request, state=state, credential=credential,
            )
        except PasskeyError as exc:
            audit.emit(
                "dashboard.login.fail", client_id=client_id,
                reason=f"passkey:{exc}",
            )
            return _json({"ok": False, "error": str(exc)}, status=401)
        if record.client_id != client_id:
            return _json({"ok": False, "error": "Invalid credentials."}, status=401)

        next_url = str(body.get("next") or "").strip()
        if not next_url.startswith("/app/"):
            next_url = _default_landing()
        # A passkey sign-in is a clean second factor: clear any TOTP
        # lockout the same way a correct code would.
        deps.totp_record_success(client_id, _source_ip(request, deps))
        response = _start_session(
            request,
            client_id=client_id,
            client_secret=client_secret,
            next_url=next_url,
            as_json=True,
        )
        if response.status_code < 400:
            audit.emit("dashboard.login.ok", client_id=client_id, via="passkey")
        return response

    # --- Update notifications --------------------------------------------

    async def api_update_status(request: Request) -> Response:
        """Update status for the signed-in operator.

        Deliberately session-gated: an anonymous visitor learning the exact
        revision a server runs is free reconnaissance, and the banner is
        only ever rendered to someone already signed in.
        """
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if _role(session) != "admin":
            return _role_denied(session, "beaconmcp_check_update")
        if not deps.updates_enabled:
            return _json({"enabled": False, "available": False})

        from .. import updates as updates_mod

        force = request.query_params.get("force") == "1"
        # The check shells out to git (network); keep it off the event loop.
        info = await asyncio.to_thread(
            updates_mod.check_for_update, force=force, config_path=deps.config_path,
        )
        payload = info.to_json()
        payload["enabled"] = True
        payload["self_update_allowed"] = deps.allow_self_update
        # the banner asks sso users for no totp: a fresh sso sign-in is the step-up
        payload["sso_user"] = _is_sso_user(deps, session.client_id)
        if not deps.allow_self_update:
            payload["can_self_update"] = False
        return _json(payload)

    async def api_update_apply(request: Request) -> Response:
        """Apply an update from the dashboard, behind a fresh 2FA code.

        Pulling code and restarting the process is the most privileged
        thing this panel can do, so it is gated exactly like minting a
        token: a session is not enough, the operator re-proves the second
        factor at the moment of the action.
        """
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        if _role(session) != "admin":
            return _role_denied(session, "beaconmcp_self_update")
        if not (deps.updates_enabled and deps.allow_self_update):
            return _json(
                {
                    "ok": False,
                    "error": "Self-update is disabled on this server "
                             "(features.updates.allow_self_update).",
                },
                status=403,
            )

        body = await _read_json(request)
        totp = str(body.get("totp") or "").strip()
        step_up, status = await _step_up_error(deps, session, totp, request)
        if step_up is not None:
            return _json({"ok": False, "error": step_up}, status=status)

        from .. import updates as updates_mod

        expected_sha = body.get("expected_sha")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", expected_sha):
            return _json({"ok": False, "error": "Recheck the update before approving it."}, status=400)

        audit.emit("dashboard.update.start", client_id=session.client_id)
        result = await asyncio.to_thread(
            updates_mod.apply_update, config_path=deps.config_path, expected_sha=expected_sha,
        )
        audit.emit(
            "dashboard.update.finish", client_id=session.client_id,
            ok=result.ok, from_ref=result.from_ref, to_ref=result.to_ref,
            rolled_back=result.rolled_back,
        )
        updates_mod.invalidate_cache()
        return _json(result.to_json(), status=200 if result.ok else 500)

    async def chat_get(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return RedirectResponse("/app/login", status_code=302)
        if not _bearer_live(deps, session):
            return RedirectResponse("/app/refresh", status_code=302)
        # No Gemini key configured: the chat panel has nothing to drive,
        # but the Tokens page is still useful. Redirect there.
        if deps.engine is None:
            return RedirectResponse("/app/tokens", status_code=302)
        return _render(
            "chat.html",
            request,
            deps,
            client_id=session.client_id,
            client_name=(
                deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
                or session.client_id
            ),
            default_model=DEFAULT_MODEL,
            default_effort=DEFAULT_EFFORT,
            valid_models=list(VALID_MODELS),
            valid_efforts=list(VALID_EFFORTS),
        )

    # --- Conversations API ------------------------------------------------

    def _require_conversations() -> ConversationStore:
        if deps.conversations is None:
            raise RuntimeError("ConversationStore not wired")
        return deps.conversations

    async def api_conv_list(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        convs = _require_conversations().list_for_client(session.client_id)
        return _json({"conversations": [c.to_json() for c in convs]})

    async def api_conv_create(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        body = await _read_json(request)
        conv = _require_conversations().create(
            client_id=session.client_id,
            model=str(body.get("model") or "gemini-3-flash"),
            effort=str(body.get("effort") or "low"),
        )
        return _json({"conversation": conv.to_json()}, status=201)

    async def api_conv_detail(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        conv_id = request.path_params["conv_id"]
        store = _require_conversations()
        conv = store.get(conv_id, client_id=session.client_id)
        if conv is None:
            return _json({"error": "not_found"}, status=404)
        messages = store.list_messages(conv.id)
        return _json({
            "conversation": conv.to_json(),
            "messages": [m.to_json() for m in messages],
        })

    async def api_conv_patch(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        body = await _read_json(request)
        conv_id = request.path_params["conv_id"]
        store = _require_conversations()
        title = body.get("title")
        model = body.get("model")
        effort = body.get("effort")
        conv = store.patch(
            conv_id, client_id=session.client_id,
            title=title if isinstance(title, str) else None,
            model=model if isinstance(model, str) else None,
            effort=effort if isinstance(effort, str) else None,
        )
        if conv is None:
            return _json({"error": "not_found"}, status=404)
        return _json({"conversation": conv.to_json()})

    async def api_conv_delete(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        conv_id = request.path_params["conv_id"]
        if not _require_conversations().delete(conv_id, client_id=session.client_id):
            return _json({"error": "not_found"}, status=404)
        return Response(status_code=204)

    async def api_usage(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if deps.usage is None:
            # Return a disabled snapshot so the UI can render "usage
            # tracking off" without a 404/error path.
            return _json({
                "tracking": False,
                "usage": {
                    "spent_5h_usd": 0.0, "limit_5h_usd": 0.0,
                    "session_5h_started_at": None, "session_5h_reset_at": None,
                    "spent_week_usd": 0.0, "limit_week_usd": 0.0,
                },
            })
        return _json({
            "tracking": True,
            "usage": deps.usage.snapshot(session.client_id).to_json(),
        })

    async def api_chat_confirm(request: Request) -> Response:
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)
        if deps.confirmations is None:
            return _json({"error": "chat_disabled"}, status=503)
        body = await _read_json(request)
        call_id = body.get("call_id")
        if not isinstance(call_id, str) or not call_id or len(call_id) > 128:
            return _json({"error": "invalid_request"}, status=400)
        approved = body.get("approve")
        if type(approved) is not bool:
            return _json({"error": "invalid_request"}, status=400)
        ok = deps.confirmations.resolve(
            call_id=call_id,
            session_id=session.session_id,
            approved=approved,
        )
        if not ok:
            return _json({"error": "not_found"}, status=404)
        return _json({"ok": True, "approved": approved})

    async def api_chat_stream(request: Request) -> Response:
        session = _load_session(request, deps)
        if not session:
            return _json({"error": "unauthorized"}, status=401)
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)

        if deps.engine is None or deps.conversations is None:
            return _json({"error": "chat_disabled"}, status=503)

        body = await _read_json(request)
        conv_id = str(body.get("conversation_id") or "").strip()
        user_text = str(body.get("content") or "").strip()
        override_model = body.get("model")
        override_effort = body.get("effort")
        app_context = _sanitize_app_context(body.get("app_context"))
        if not conv_id or not user_text:
            return _json({"error": "invalid_request"}, status=400)

        store = deps.conversations
        conv = store.get(conv_id, client_id=session.client_id)
        if conv is None:
            return _json({"error": "not_found"}, status=404)

        model = override_model if override_model in VALID_MODELS else conv.model
        effort = override_effort if override_effort in VALID_EFFORTS else conv.thinking_effort
        if model != conv.model or effort != conv.thinking_effort:
            store.patch(
                conv.id, client_id=session.client_id,
                model=model if isinstance(model, str) else None,
                effort=effort if isinstance(effort, str) else None,
            )

        async def stream():
            if not _bearer_live(deps, session):
                yield _sse("session_expired", {})
                return

            # Budget pre-check. Refuse the turn BEFORE we hit Google so
            # we never burn tokens on a user who is already over-cap.
            if deps.usage is not None:
                block = deps.usage.check_budget(session.client_id)
                if block is not None:
                    yield _sse("error", {
                        "code": "quota_exceeded",
                        "message": _format_quota_message(block),
                    })
                    yield _sse("usage_update", deps.usage.snapshot(
                        session.client_id,
                    ).to_json())
                    return

            # History = everything prior to this turn. The engine appends
            # the user message itself via TurnInput.user_text.
            history = store.list_messages(conv.id)
            is_first_turn = not any(m.role == "user" for m in history)
            store.add_user_message(conv.id, user_text)

            collected: list[Any] = []
            usage_event: UsageAccumulated | None = None

            confirmations = deps.confirmations
            # Associate each emitted request object with its own immutable
            # argument snapshot and one server-generated approval token.
            # The provider's call ID is only for display/correlation.
            pending: dict[int, tuple[ToolConfirmRequired, str, str, float, asyncio.Future[bool]]] = {}
            issued_call_ids: list[str] = []

            def _confirmation_snapshot(req: ToolConfirmRequired) -> str:
                return json.dumps([req.name, req.args], sort_keys=True, allow_nan=False)

            async def _confirm(req: ToolConfirmRequired) -> bool:
                entry = pending.pop(id(req), None)
                if entry is None or confirmations is None:
                    return False
                original, approval_id, snapshot, deadline, fut = entry
                req.decision = "invalidated"
                try:
                    if original is not req or _confirmation_snapshot(req) != snapshot:
                        return False
                    answer = await asyncio.wait_for(fut, timeout=deadline - time.monotonic())
                    if time.monotonic() >= deadline:
                        req.decision = "expired"
                        return False
                    if answer is not True:
                        req.decision = "rejected"
                        return False
                    current = _load_session(request, deps)
                    if (
                        current is None
                        or current.client_id != session.client_id
                        or current.session_id != session.session_id
                        or current.mcp_bearer != session.mcp_bearer
                        or not _bearer_live(deps, current)
                        or _confirmation_snapshot(req) != snapshot
                    ):
                        return False
                    req.decision = "approved"
                    return True
                except TimeoutError:
                    req.decision = "expired"
                    return False
                finally:
                    confirmations.cancel(approval_id, session_id=session.session_id)

            turn = TurnInput(
                history=history,
                user_text=user_text,
                model=model,
                effort=effort,
                bearer=session.mcp_bearer or "",
                mcp_url=_resolve_mcp_url(request, deps),
                mcp_mode=deps.mcp_mode,
                confirm_tool=_confirm,
                app_context=app_context,
            )

            try:
                async for event in deps.engine.run(turn):  # type: ignore[union-attr]
                    collected.append(event)
                    if isinstance(event, TextDelta):
                        yield _sse("text_delta", {"text": event.text})
                    elif isinstance(event, ThinkingDelta):
                        yield _sse("thinking_delta", {"summary": event.summary})
                    elif isinstance(event, ToolCallStart):
                        yield _sse("tool_call", {
                            "id": event.id, "name": event.name, "args": event.args,
                        })
                    elif isinstance(event, ToolConfirmRequired):
                        approval_id = None
                        if confirmations is not None:
                            snapshot = _confirmation_snapshot(event)
                            deadline = time.monotonic() + approval_policy.APPROVAL_TTL
                            approval_id, fut = confirmations.create(session_id=session.session_id)
                            issued_call_ids.append(approval_id)
                            pending[id(event)] = (event, approval_id, snapshot, deadline, fut)
                        yield _sse("tool_confirm_required", {
                            "id": event.id, "approval_id": approval_id,
                            "expires_in": approval_policy.APPROVAL_TTL,
                            "question": confirm._message(event.name, event.args),
                            "name": event.name, "args": event.args,
                        })
                    elif isinstance(event, ToolCallEnd):
                        yield _sse("tool_result", {
                            "id": event.id, "status": event.status,
                            "preview": event.preview, "duration_ms": event.duration_ms,
                            # Present only for tools that ship an MCP Apps
                            # panel: {resourceUri, result}. The browser
                            # mounts the iframe and pushes ``result`` into
                            # it as ui/notifications/tool-result.
                            "ui": event.ui,
                        })
                    elif isinstance(event, UsageAccumulated):
                        # Engine-internal event: keep the last one the
                        # engine emitted (it always sends exactly one
                        # at end-of-turn) and skip SSE forwarding.
                        usage_event = event
                        continue
                    elif isinstance(event, ErrorEvent):
                        yield _sse("error", {
                            "code": event.code, "message": event.message,
                        })
                        break

                    if await request.is_disconnected():
                        yield _sse("aborted", {})
                        break
            except Exception:
                yield _sse("error", {
                    "code": "internal", "message": "The turn was interrupted. Verify any submitted operations.",
                })
            finally:
                # Free any confirmation futures left dangling (client
                # disconnected before approving, engine errored mid-loop).
                if confirmations is not None:
                    for cid in issued_call_ids:
                        confirmations.cancel(cid, session_id=session.session_id)

            from .chat import assemble_assistant_message  # local to avoid cycle
            content, tool_calls, thinking = assemble_assistant_message(collected)
            msg = store.add_assistant_message(
                conv.id,
                content=content,
                tool_calls=tool_calls,
                thinking_summary=thinking,
                model=model,
                effort=effort,
            )
            yield _sse("done", {"message_id": msg.id})

            # Bill the client now that the assistant message has an id.
            # Swallow DB failures here -- a billing blip shouldn't break
            # a turn the user has already seen complete.
            if deps.usage is not None and usage_event is not None:
                try:
                    cost = UsageMeter.cost_usd(
                        usage_event.model,
                        prompt_tokens=usage_event.prompt_tokens,
                        cached_tokens=usage_event.cached_tokens,
                        output_tokens=usage_event.output_tokens,
                    )
                    deps.usage.record_turn(
                        client_id=session.client_id,
                        conversation_id=conv.id,
                        message_id=msg.id,
                        model=usage_event.model,
                        prompt_tokens=usage_event.prompt_tokens,
                        cached_tokens=usage_event.cached_tokens,
                        output_tokens=usage_event.output_tokens,
                        cost_usd=cost,
                    )
                except Exception:  # noqa: BLE001
                    pass
                yield _sse(
                    "usage_update",
                    deps.usage.snapshot(session.client_id).to_json(),
                )

            if is_first_turn and deps.engine is not None:
                title = await deps.engine.title(model=model, user_text=user_text)
                if title:
                    store.patch(conv.id, client_id=session.client_id, title=title)
                    yield _sse("title_updated", {
                        "conversation_id": conv.id, "title": title,
                    })

        response = StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )
        _apply_security_headers(response)
        return response

    # ----- MCP Apps host ---------------------------------------------------
    #
    # The chat page is an MCP Apps host: a tool that carries
    # ``_meta.ui.resourceUri`` gets its ``ui://`` document rendered in a
    # sandboxed iframe instead of showing raw JSON. Two routes serve that
    # frame -- one hands it the document, one relays the tool calls its
    # buttons make. Both are same-origin and session-authenticated, which
    # the frame itself is not: it runs under ``sandbox="allow-scripts"``
    # with no ``allow-same-origin``, so its origin is opaque, it carries no
    # cookies, and it cannot read the CSRF token. postMessage to its parent
    # is the only way out, which is what makes the parent page the place
    # where policy is decided.

    async def api_mcp_panel(request: Request) -> Response:
        """Serve a ``ui://`` document for framing, under its own CSP."""
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        uri = (request.query_params.get("uri") or "").strip()
        if not uri.startswith("ui://"):
            return _json({"error": "invalid_uri"}, status=400)

        from . import mcp_bridge  # local: keeps the mcp import off test paths

        mcp_url = _local_mcp_url(deps)
        html = mcp_bridge.cache_get(mcp_url, uri)
        if html is None:
            try:
                async with mcp_bridge.open_session(
                    mcp_url, session.mcp_bearer or "",
                ) as mcp_session:
                    html = await mcp_bridge.read_ui_resource(mcp_session, uri)
            except mcp_bridge.UiResourceError:
                return _json(
                    {"error": "resource_unavailable"},
                    status=502,
                )
            except Exception:
                return _json(
                    {"error": "mcp_unavailable"},
                    status=502,
                )
            mcp_bridge.cache_put(mcp_url, uri, html)

        response = HTMLResponse(html)
        # Deliberately NOT _apply_security_headers: that sets
        # X-Frame-Options: DENY and a CSP whose script-src 'self' would
        # kill the panel's inline bridge. This document needs the opposite
        # of both -- framable by us, inline script allowed, and nothing
        # else. connect-src 'none' is the important line: a panel talks to
        # the cluster through its parent, never directly.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; "
            "img-src data:; "
            "font-src data:; "
            "connect-src 'none'; "
            "form-action 'none'; "
            "base-uri 'none'; "
            "frame-src 'none'; "
            "object-src 'none'; "
            "sandbox allow-scripts; "
            "frame-ancestors 'self'"
        )
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    async def api_mcp_call(request: Request) -> Response:
        """Relay a panel's ``tools/call`` to the MCP server."""
        session = _require_active_session(request, deps)
        if isinstance(session, Response):
            return session
        if not await csrf.verify(request):
            return _json({"error": "csrf"}, status=403)

        body = await _read_json(request)
        name = str(body.get("name") or "").strip()
        args = body.get("arguments")
        if not name or (args is not None and not isinstance(args, dict)):
            return _json({"error": "invalid_request"}, status=400)
        args = args or {}

        from .chat import panel_call_allowed

        if not allows(_role(session), name, args):
            return _role_denied(session, "panel")
        if not panel_call_allowed(name, args):
            # Not a modal, because there is no turn in flight to hang one
            # on. The panel's way through is ui/message: hand the request
            # to the model and let it meet the approval gate there.
            audit.emit(
                "dashboard.panel_call_refused",
                tool=name,
                client_id=session.client_id,
                args=audit.compact_args(args),
            )
            return _json(
                {
                    "error": "confirmation_required",
                    "message": (
                        f"{name} needs explicit approval and cannot be called "
                        "straight from a panel. Ask the assistant to run it."
                    ),
                },
                status=403,
            )

        from . import mcp_bridge

        start = time.monotonic()
        try:
            # The panel may never answer the server's confirmation form.
            async with mcp_bridge.open_session(
                _local_mcp_url(deps), session.mcp_bearer or "",
            ) as mcp_session:
                result = await mcp_session.call_tool(name, args)
        except Exception:
            audit.emit(
                "dashboard.panel_call",
                tool=name, status="error",
                client_id=session.client_id,
                args=audit.compact_args(args),
            )
            return _json(
                {"error": "tool_failed"}, status=502,
            )

        wire = mcp_bridge.call_result_to_wire(result)
        audit.emit(
            "dashboard.panel_call",
            tool=name,
            status="error" if wire.get("isError") else tool_outcome(wire.get("structuredContent")),
            duration_ms=round((time.monotonic() - start) * 1000, 1),
            client_id=session.client_id,
            args=audit.compact_args(args),
        )
        return _json({"result": wire})

    return [
        Route("/app/brand/{name}", brand_asset),
        Route("/app/login", login_get, methods=["GET"]),
        Route("/app/login", login_post, methods=["POST"]),
        Route("/app/sso", sso_start, methods=["GET"]),
        Route("/app/refresh", refresh_get, methods=["GET"]),
        Route("/app/refresh", refresh_post, methods=["POST"]),
        Route("/app/logout", logout, methods=["POST"]),
        Route("/app/chat", chat_get, methods=["GET"]),
        Route("/app/overview", console_page, methods=["GET"]),
        Route("/app/operations", console_page, methods=["GET"]),
        Route("/app/settings", console_page, methods=["GET"]),
        Route("/app/api/inspect", inspect_read, methods=["POST"]),
        Route("/app/usage", console_page, methods=["GET"]),
        Route("/app/tokens", tokens_get, methods=["GET"]),
        Route("/app/tokens", tokens_create, methods=["POST"]),
        Route("/app/tokens/revoke", tokens_revoke, methods=["POST"]),
        Route("/app/connectors", connectors_get, methods=["GET"]),
        Route("/app/connectors/slug", connectors_mint, methods=["POST"]),
        Route("/app/connectors/slug/delete", connectors_slug_delete, methods=["POST"]),
        Route("/app/connectors/revoke", connectors_revoke, methods=["POST"]),
        Route("/app/api/conversations", api_conv_list, methods=["GET"]),
        Route("/app/api/conversations", api_conv_create, methods=["POST"]),
        Route("/app/api/conversations/{conv_id}", api_conv_detail, methods=["GET"]),
        Route("/app/api/conversations/{conv_id}", api_conv_patch, methods=["PATCH"]),
        Route("/app/api/conversations/{conv_id}", api_conv_delete, methods=["DELETE"]),
        Route("/app/api/chat/stream", api_chat_stream, methods=["POST"]),
        Route("/app/api/chat/confirm", api_chat_confirm, methods=["POST"]),
        Route("/app/api/mcp/panel", api_mcp_panel, methods=["GET"]),
        Route("/app/api/mcp/call", api_mcp_call, methods=["POST"]),
        Route("/app/api/usage", api_usage, methods=["GET"]),
        Route("/app/api/passkeys", api_passkeys_list, methods=["GET"]),
        Route(
            "/app/api/passkeys/register/options",
            api_passkeys_register_options, methods=["POST"],
        ),
        Route(
            "/app/api/passkeys/register/verify",
            api_passkeys_register_verify, methods=["POST"],
        ),
        Route("/app/api/passkeys/delete", api_passkeys_delete, methods=["POST"]),
        Route("/app/passkeys/remove", passkeys_remove, methods=["POST"]),
        Route("/app/api/update", api_update_status, methods=["GET"]),
        Route("/app/api/update/apply", api_update_apply, methods=["POST"]),
        Route(
            "/app/api/passkeys/auth/options",
            api_passkeys_auth_options, methods=["POST"],
        ),
        Route(
            "/app/api/passkeys/auth/verify",
            api_passkeys_auth_verify, methods=["POST"],
        ),
        Route("/", index, methods=["GET"]),
        Mount(
            "/app/static",
            app=_ImmutableStaticFiles(directory=_DASHBOARD_DIR / "static"),
            name="dashboard-static",
        ),
    ]


# ---------------------------------------------------------------------------
# Helpers used by API routes
# ---------------------------------------------------------------------------

def _json(payload: Any, *, status: int = 200) -> Response:
    response = JSONResponse(payload, status_code=status)
    _apply_security_headers(response)
    return response


async def _read_json(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def _require_active_session(
    request: Request, deps: DashboardDeps,
) -> Session | Response:
    session = _load_session(request, deps)
    if not session:
        return _json({"error": "unauthorized"}, status=401)
    if not _bearer_live(deps, session):
        return _json({"error": "bearer_expired"}, status=401)
    return session


def _client_endpoint(request: Request, deps: DashboardDeps) -> str | None:
    origin = deps.mcp_public_url
    if not origin:
        scheme = forwarded_scheme(request, deps.trusted_proxies)
        host = forwarded_host(request, deps.trusted_proxies)
        origin = f"{scheme}://{host}"
    return public_endpoint(origin)


def _render_tokens_page(
    request: Request,
    session: Session,
    deps: DashboardDeps,
    *,
    guide: str | None = None,
    form_error: str | None = None,
    form_name: str = "",
    just_created: dict[str, Any] | None = None,
) -> Response:
    """Render the /app/tokens page (list + create form)."""
    tokens_raw = deps.token_store.list_named(session.client_id)  # type: ignore[attr-defined]
    tokens = [
        {
            "name": t.name,
            "prefix": t.token[:12],
            "created": _human_time(t.created_at),
            "expires_label": (
                "Until revoked" if math.isinf(t.expires_at) else _human_time(t.expires_at)
            ),
        }
        for t in tokens_raw
    ]
    count = len(tokens)
    cap = getattr(deps.token_store, "NAMED_TOKEN_CAP", 3)
    named_ttl_label = lifetime(getattr(deps.token_store, "named_token_ttl", 24 * 3600))
    client_name = (
        deps.client_store.get_name(session.client_id)  # type: ignore[attr-defined]
        or session.client_id
    )

    mcp_url = _client_endpoint(request, deps)
    selected = guide if guide and guide in GUIDES else "codex"
    preset = GUIDES[selected]
    sso_user = _is_sso_user(deps, session.client_id)
    passkeys_enabled = _passkeys_ready(deps) and not sso_user
    return _render(
        "tokens.html",
        request,
        deps,
        client_id=session.client_id,
        client_name=client_name,
        guides=GUIDES,
        selected=selected,
        guide=preset,
        example=config_example(selected, mcp_url) if preset.config and mcp_url else None,
        tokens=tokens,
        count=count,
        cap=cap,
        named_ttl_label=named_ttl_label,
        can_create=count < cap,
        form_error=form_error,
        form_name=form_name,
        just_created=just_created,
        mcp_url=mcp_url,
        locked=deps.totp_locked(session.client_id, _source_ip(request, deps)),
        chat_enabled=deps.engine is not None,
        dcr_enabled=deps.dyn_reg is not None,
        sso_user=sso_user,
        sso_fresh=_sso_step_up_error(session) is None,
        passkey_limit=MAX_PASSKEYS_PER_CLIENT,
        passkeys_enabled=passkeys_enabled,
        passkeys=(
            [
                {
                    "credential_id": p.credential_id,
                    "label": p.label,
                    "created_human": _human_time(p.created_at),
                    "last_used_human": (
                        _human_time(p.last_used_at) if p.last_used_at else None
                    ),
                }
                for p in deps.passkeys.store.list_for_client(session.client_id)
            ]
            if passkeys_enabled else []
        ),
    )


def _resolve_mcp_url(request: Request, deps: DashboardDeps) -> str:
    """Return the URL the chat engine should use for MCP.

    - In **local** mode the dashboard opens the session itself, so we
      ALWAYS use loopback. Going through a public URL means a round-trip
      via Cloudflare (or whatever reverse proxy) which can strip the
      Authorization header, deterministically producing a 401 on /mcp
      that then cascades into a malformed tools list and a 500 from
      Gemini. ``mcp_public_url`` is ignored here by design.
    - In **remote** mode Google's backend calls the URL directly, so we
      must return a publicly reachable address. Users can override via
      ``BEACONMCP_DASHBOARD_PUBLIC_URL``; otherwise we fall back to the
      reverse-proxy Host header.
    """
    if deps.mcp_mode == "remote":
        if deps.mcp_public_url:
            return deps.mcp_public_url.rstrip("/") + "/mcp"
        scheme = forwarded_scheme(request, deps.trusted_proxies)
        host = forwarded_host(request, deps.trusted_proxies)
        return f"{scheme}://{host}/mcp"
    return _local_mcp_url(deps)


def _local_mcp_url(deps: DashboardDeps) -> str:
    if deps.mcp_local_url is not None:
        return deps.mcp_local_url
    import os as _os
    port = _os.environ.get("BEACONMCP_PORT", "8420")
    return f"http://127.0.0.1:{port}/mcp"


_MAX_APP_CONTEXT_ENTRIES = 8


def _sanitize_app_context(raw: Any) -> list[dict[str, Any]]:
    """Normalise the ``app_context`` a chat page sends with a turn.

    These are ``ui/update-model-context`` payloads the panels pushed, held
    in the page and replayed with the next message. The page is trusted no
    more than any other client input here: we keep the shape, drop the
    rest, and cap how many rides along so an open dashboard cannot grow the
    prompt without bound.
    """
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[:_MAX_APP_CONTEXT_ENTRIES]:
        if not isinstance(item, dict):
            continue
        tool = str(item.get("tool") or "").strip()[:64]
        text = item.get("text")
        structured = item.get("structured")
        if not isinstance(text, str):
            text = None
        if text is None and structured is None:
            continue
        out.append({
            "tool": tool or "panel",
            "text": text,
            "structured": structured,
        })
    return out


def _sse(event: str, data: Any) -> bytes:
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event}\ndata: {payload}\n\n".encode("utf-8")


def _human_time(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def _format_quota_message(block: Any) -> str:
    """Build a French user-facing sentence for a :class:`BudgetBlock`.

    Kept here (rather than on ``BudgetBlock``) so the usage module stays
    locale-agnostic and UI-agnostic.
    """
    spent = f"${block.spent_usd:.2f}"
    limit = f"${block.limit_usd:.2f}"
    if block.window == "5h":
        reset_at = block.reset_at
        if reset_at:
            # Format in local time, HH:MM
            import datetime as _dt
            tail = _dt.datetime.fromtimestamp(reset_at).strftime("%H:%M")
            reset_txt = f"The session resets at {tail}."
        else:
            reset_txt = (
                "The session will reset after 5 h of inactivity."
            )
        return (
            f"Per-5h-session limit of {limit} reached "
            f"(spent {spent}). {reset_txt}"
        )
    # weekly
    return (
        f"Weekly limit of {limit} reached "
        f"(spent {spent} over the rolling 7-day window). "
        "Try again later."
    )
