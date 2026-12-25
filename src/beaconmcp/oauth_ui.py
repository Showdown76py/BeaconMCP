"""Standalone OAuth review. The dashboard routes can be disabled."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined

_PACKAGE = Path(__file__).parent
_DASHBOARD = _PACKAGE / "dashboard"


def _asset(name: str) -> str:
    return (_DASHBOARD / "static" / name).read_text(encoding="utf-8")


def _digest(content: str) -> str:
    digest = hashlib.sha256(content.encode()).digest()
    return f"'sha256-{base64.b64encode(digest).decode()}'"


def _image(name: str) -> str:
    data = (_PACKAGE / "assets" / name).read_bytes()
    return "data:image/svg+xml;base64," + base64.b64encode(data).decode()


_CSS = _asset("auth.css")
_THEME = _asset("theme.js")
_SCRIPT = _asset("webauthn.js") + "\n" + _asset("authorize.js")
_REVIEW = Environment(
    loader=FileSystemLoader(_DASHBOARD / "templates"),
    autoescape=True,
    undefined=StrictUndefined,
).get_template(
    "authorize.html",
    globals={
        "styles": _CSS,
        "theme": _THEME,
        "script": _SCRIPT,
        "icon": _image("favicon.svg"),
        "light": _image("wordmark-light.svg"),
        "dark": _image("wordmark-dark.svg"),
    },
)

SENSITIVE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
SECURITY_HEADERS = {
    **SENSITIVE_HEADERS,
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
        "img-src 'self' data:; connect-src 'self'; "
        f"style-src {_digest(_CSS)}; script-src {_digest(_THEME)} {_digest(_SCRIPT)}"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def capability_kinds(*, proxmox: bool, bmc: bool, ssh: bool) -> list[str]:
    return [k for k, on in (("Proxmox", proxmox), ("BMC", bmc), ("SSH", ssh)) if on]


def _visible(text: str) -> str:
    # bidi controls in display labels must not rearrange a callback hostname
    return re.sub(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", "�", text)


def _destination(uri: str) -> tuple[str, str, str]:
    parts = urlsplit(uri)
    host = parts.hostname or ""
    if not host or not parts.scheme:
        return "", uri, ""
    offset = uri.find("://") + 3 + parts.netloc.lower().rfind(host.lower())
    return uri[:offset], uri[offset : offset + len(host)], uri[offset + len(host) :]


def render_failure(message: str) -> str:
    return _REVIEW.render(failure=message, host="")


def permissions(
    role: str | None,
    kinds: list[str],
    strict: bool,
    power_confirmed: bool,
    self_updates: bool,
) -> list[str]:
    if role is None:
        return ["Verify your identity to review the permissions available to this client."]
    if role != "admin" and not ({"Proxmox", "BMC"} & set(kinds)):
        return ["End this session. No equipment readings are available to this role."]
    items = ["Read infrastructure status" if kinds else "Read service information"]
    if role == "operator" and "Proxmox" in kinds:
        items.append("Start, restart or gracefully stop individual guests")
    if role != "admin":
        return items
    if "Proxmox" in kinds:
        items.append("Manage VMs, containers, backups and files")
    targets = [name for kind, name in (("Proxmox", "guests"), ("SSH", "SSH hosts")) if kind in kinds]
    if targets:
        items.append("Run shell commands on " + " and ".join(targets))
    if "BMC" in kinds:
        power = "Power off or reset physical servers"
        if power_confirmed:
            power += ". " + (
                "Requires confirmation in a compatible client" if strict
                else "Confirmed in your client when it supports it"
            )
        items.append(power)
    if self_updates:
        items.append("Update and restart BeaconMCP")
    return items


def render_authorize_page(
    *,
    host: str,
    client_id: str,
    client_name: str,
    logo_url: str,
    redirect_uri: str,
    kinds: list[str],
    params: dict[str, str],
    banner: str,
    locked: bool,
    approved: bool,
    passkeys_on: bool,
    ticket: str,
    access_expiry: str,
    ticket_expiry: str,
    oidc_label: str | None = None,
    builtin_on: bool = True,
    via_oidc: bool = False,
    strict: bool = False,
    power_confirmed: bool = True,
    self_updates: bool = False,
    role: str | None = "admin",
) -> str:
    before, destination, after = _destination(_visible(redirect_uri))
    return _REVIEW.render(
        failure=None,
        host=_visible(host),
        client_name=_visible(client_name),
        client_id=_visible(client_id),
        role=role,
        permissions=permissions(role, kinds, strict, power_confirmed, self_updates),
        logo_url=logo_url if logo_url.startswith("/oauth/logo/") else "",
        before=before,
        destination=destination,
        after=after,
        kinds=kinds,
        params=params,
        banner=banner,
        locked=locked,
        approved=approved,
        ticket=ticket,
        access_expiry=access_expiry,
        ticket_expiry=ticket_expiry,
        oidc_label=oidc_label,
        builtin_on=builtin_on,
        via_oidc=via_oidc,
        passkeys_on=builtin_on and passkeys_on and not via_oidc,
    )
