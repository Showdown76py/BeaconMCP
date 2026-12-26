"""HPE iLO 4/5 over HTTPS with an optional per-operation SSH tunnel."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import threading
from functools import wraps
from typing import Any

import asyncssh
import hpilo

from ..config import BMCDevice, Config
from ..ssh.client import _connect_to_host, host_key_policy
from ..utils import InactiveRequest, session_owner
from .base import BMCTunnelError, connection_error_code, controller_endpoint

_OPERATION_TIMEOUT = 30
_SOCKET_TIMEOUT = 10


class _IloTLS:
    def __init__(self, hostname: str, verify: bool) -> None:
        self._hostname = hostname
        self._verify = verify
        self._cancelled = threading.Event()
        self._socket: ssl.SSLSocket | None = None

    def wrap_socket(
        self, sock: socket.socket, *, server_hostname: str
    ) -> ssl.SSLSocket:
        if self._cancelled.is_set():
            sock.close()
            raise TimeoutError
        if self._verify:
            context = ssl.create_default_context()
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        # the tunnel address is never the controller identity
        wrapped = context.wrap_socket(sock, server_hostname=self._hostname)
        self._socket = wrapped
        if self._cancelled.is_set():
            wrapped.close()
            raise TimeoutError
        return wrapped

    def cancel(self) -> None:
        # cancelling the coroutine alone leaves the hpilo thread running
        self._cancelled.set()
        if self._socket is not None:
            with contextlib.suppress(OSError):
                self._socket.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        if self._socket is not None:
            self._socket.close()


def _failure(exc: Exception) -> dict[str, Any]:
    code = connection_error_code(exc)
    if code == "tls":
        message = "iLO TLS verification or negotiation failed."
    elif code == "timeout":
        message = "The iLO request timed out."
    elif isinstance(exc, hpilo.IloLoginFailed):
        code, message = "authentication", "iLO rejected the login."
    elif isinstance(exc, hpilo.IloPermissionError):
        code, message = "permission", "iLO denied access to the requested operation."
    elif isinstance(exc, (hpilo.IloCommunicationError, OSError)):
        code, message = "unreachable", "Unable to contact iLO."
    else:
        code, message = "invalid_response", "iLO returned an unexpected response."
    return {"error": message, "code": code}


def _session(*, power: bool = False):
    def decorate(method):
        @wraps(method)
        async def run(self: HPILOBackend, *args, **kwargs):
            if power and self._lock.locked():
                return {"error": "An iLO operation is in progress.", "code": "busy"}
            try:
                async with asyncio.timeout(_OPERATION_TIMEOUT), self._lock:
                    try:
                        return await method(self, *args, **kwargs)
                    finally:
                        await self._close_tunnel()
            except BMCTunnelError:
                raise
            except InactiveRequest as exc:
                return exc.as_error()
            except Exception as exc:
                result = _failure(exc)
                if power:
                    result["state"] = "unknown"
                return result

        return run

    return decorate


class HPILOBackend:
    type = "hp_ilo"

    def __init__(self, device: BMCDevice, config: Config) -> None:
        self.id = device.id
        self.verify_tls = device.verify_tls
        self._device = device
        self._host, self._port = controller_endpoint(device.host, 443)
        self._config = config
        self._tunnel: asyncssh.SSHClientConnection | None = None
        self._tunnel_listener: asyncssh.SSHListener | None = None
        self._lock = asyncio.Lock()

    async def _close_tunnel(self) -> None:
        resources = [r for r in (self._tunnel_listener, self._tunnel) if r is not None]
        self._tunnel_listener = self._tunnel = None
        for resource in resources:
            with contextlib.suppress(OSError, asyncssh.Error):
                resource.close()
        for resource in resources:
            with contextlib.suppress(OSError, asyncssh.Error, TimeoutError):
                async with asyncio.timeout(2):
                    await resource.wait_closed()

    async def _resolve_endpoint(self) -> tuple[str, int]:
        jump_host = self._device.jump_host
        if not jump_host:
            return self._host, self._port
        jump_spec = self._config.get_ssh_host(jump_host)
        if jump_spec is None:
            raise BMCTunnelError("The iLO jump host is missing from ssh.hosts.")
        try:
            if self._tunnel is None:
                self._tunnel = await _connect_to_host(
                    jump_spec, host_key_policy(self._config, jump_spec)
                )
                self._tunnel_listener = await self._tunnel.forward_local_port(
                    "127.0.0.1", 0, self._host, self._port
                )
            if self._tunnel.is_closed() or self._tunnel_listener is None:
                raise ConnectionError
            port = self._tunnel_listener.get_port()
            if not 1 <= port <= 65535:
                raise ConnectionError
            return "127.0.0.1", port
        except Exception as exc:
            raise BMCTunnelError(
                "The iLO SSH tunnel failed. Check SSH connectivity, host keys and forwarding."
            ) from exc

    async def _call(self, method: str, **kwargs: Any) -> Any:
        host, port = await self._resolve_endpoint()
        tls = _IloTLS(self._host, self.verify_tls)

        def invoke():
            if method in ("set_host_power", "press_pwr_btn", "reset_server"):
                session_owner()
            # auto detection launches hponcfg for localhost
            ilo = hpilo.Ilo(
                host,
                port=port,
                protocol=hpilo.ILO_HTTP,
                timeout=_SOCKET_TIMEOUT,
                login=self._device.user,
                password=self._device.password,
                ssl_context=tls,
                delayed=method == "identity",
            )
            try:
                if method == "identity":
                    ilo.get_product_name()
                    ilo.get_server_name()
                    ilo.get_fw_version()
                    return ilo.call_delayed()
                return getattr(ilo, method)(**kwargs)
            finally:
                tls.close()

        try:
            return await asyncio.to_thread(invoke)
        except asyncio.CancelledError:
            tls.cancel()
            raise

    @_session()
    async def server_info(self) -> dict[str, Any]:
        product, name, firmware = await self._call("identity")
        if not isinstance(firmware, dict):
            raise ValueError
        return {"product_name": product, "server_name": name, "firmware": firmware}

    @_session()
    async def health(self) -> dict[str, Any]:
        result = await self._call("get_embedded_health")
        if not isinstance(result, dict) or not result or "error" in result:
            raise ValueError
        return result

    @_session()
    async def power_status(self) -> dict[str, Any]:
        status = str(await self._call("get_host_power_status")).strip().upper()
        if status not in ("ON", "OFF"):
            raise ValueError
        return {"power_status": status}

    @_session(power=True)
    async def power_on(self) -> dict[str, Any]:
        await self._call("set_host_power", host_power=True)
        return {"action": "power_on", "result": "success", "state": "requested"}

    @_session(power=True)
    async def power_off(self, force: bool = False) -> dict[str, Any]:
        state = str(await self._call("get_host_power_status")).strip().upper()
        if state == "OFF":
            return {"action": "power_off", "force": force, "result": "already_off"}
        if state != "ON":
            return {
                "error": "Cannot establish current iLO power state. No action taken.",
                "code": "invalid_response",
            }
        if force:
            await self._call("set_host_power", host_power=False)
        else:
            await self._call("press_pwr_btn")
        return {
            "action": "power_off",
            "force": force,
            "result": "requested",
            "state": "requested",
        }

    @_session(power=True)
    async def power_reset(self) -> dict[str, Any]:
        await self._call("reset_server")
        return {"action": "power_reset", "result": "success", "state": "requested"}

    @_session()
    async def event_log(self, limit: int = 50) -> dict[str, Any]:
        events = await self._call("get_ilo_event_log")
        # hpilo represents an empty EVENT_LOG element as an empty mapping
        if events == {}:
            events = []
        if not isinstance(events, list):
            raise ValueError
        events = events[: max(1, min(200, limit))]
        return {"events": events, "total": len(events)}
