"""Protocol and shared exceptions for BMC backends."""

from __future__ import annotations

import ssl
from ipaddress import IPv6Address
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit


@runtime_checkable
class BMCClient(Protocol):
    """Async interface implemented by every BMC backend.

    All action methods return a JSON-safe ``dict``. Backends signal
    per-operation failures with ``{"error": "..."}`` rather than raising,
    so downstream tool wrappers can forward the message verbatim. The two
    exceptions below are reserved for setup-time failures (unknown device
    id, broken SSH tunnel) and are caught by the tool wrappers.
    """

    id: str
    type: str

    async def server_info(self) -> dict[str, Any]: ...
    async def health(self) -> dict[str, Any]: ...
    async def power_status(self) -> dict[str, Any]: ...
    async def power_on(self) -> dict[str, Any]: ...
    async def power_off(self, force: bool = False) -> dict[str, Any]: ...
    async def power_reset(self) -> dict[str, Any]: ...
    async def event_log(self, limit: int = 50) -> dict[str, Any]: ...


class BMCNotConfiguredError(Exception):
    """Raised when a requested BMC device id is not in the registry."""


class BMCTunnelError(Exception):
    """Raised when the SSH jump tunnel to a BMC cannot be established."""


def controller_endpoint(address: str, default_port: int) -> tuple[str, int]:
    # a port on an IPv6 literal requires brackets
    if address.count(":") > 1 and not address.startswith("["):
        return str(IPv6Address(address)), default_port
    parsed = urlsplit("//" + address)
    if (
        not parsed.hostname or parsed.port == 0 or address.endswith(":")
        or parsed.username is not None or parsed.path or parsed.query or parsed.fragment
    ):
        raise ValueError("Invalid controller address.")
    return parsed.hostname, parsed.port or default_port


def connection_error_code(exc: Exception) -> str | None:
    # httpx and hpilo wrap TLS errors in generic connection exceptions
    error: BaseException | None = exc
    for _ in range(8):
        if error is None:
            break
        if isinstance(error, ssl.SSLError):
            return "tls"
        if isinstance(error, TimeoutError):
            return "timeout"
        error = error.__cause__ or error.__context__
    return None
