"""DMTF Redfish over HTTPS for generic controllers, iDRAC and Supermicro."""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import math
import re
import ssl
from datetime import datetime
from functools import wraps
from json import loads
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..config import BMCDevice, Config, is_redfish_id
from ..utils import InactiveRequest, session_owner
from .base import connection_error_code

_SYSTEMS = "/redfish/v1/Systems"
_CHASSIS = "/redfish/v1/Chassis"
_MANAGERS = "/redfish/v1/Managers"
_MAX_RESPONSE = 2 * 1024 * 1024
_OPERATION_TIMEOUT = 30
_CHANNEL = contextvars.ContextVar[httpx.AsyncClient]("redfish_channel")
_ERRORS = {
    "authentication": "Redfish rejected the login.",
    "permission": "Redfish denied access to the requested operation.",
    "unsupported": "The controller does not support this Redfish resource or operation.",
    "unreachable": "Unable to contact the Redfish service.",
    "timeout": "The Redfish request timed out.",
    "tls": "Redfish TLS verification or negotiation failed.",
    "redirect": "The Redfish service returned an unexpected redirect.",
    "invalid_response": "Redfish returned an unexpected response.",
    "too_large": "The Redfish response exceeded the size limit.",
}


def _error(code: str) -> dict[str, Any]:
    return {"code": code, "error": _ERRORS[code]}


def _origin(host: str) -> str:
    try:
        if host.count(":") >= 2 and not host.startswith("["):
            host = f"[{ipaddress.IPv6Address(host)}]"
        url = urlsplit(f"https://{host}")
        if (
            not url.hostname
            or re.search(r"[\\/@#?%\s\x00-\x1f]", host)
            or host.endswith(":")
            or url.port == 0
        ):
            raise ValueError
        return url.geturl()
    except ValueError:
        raise ValueError(
            "Invalid Redfish host. Use a hostname or IP and optional port."
        ) from None


def _operation(method):
    @wraps(method)
    async def run(self: RedfishBackend, *args, **kwargs):
        try:
            async with (
                asyncio.timeout(_OPERATION_TIMEOUT),
                self._slots,
                httpx.AsyncClient(
                    base_url=self._url,
                    verify=self._tls,
                    auth=self._auth,
                    timeout=15,
                    trust_env=False,
                    follow_redirects=False,
                    headers={
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    },
                ) as client,
            ):
                # reuse the TLS connection within this operation only
                token = _CHANNEL.set(client)
                try:
                    return await method(self, *args, **kwargs)
                finally:
                    _CHANNEL.reset(token)
        except (TimeoutError, httpx.TimeoutException):
            return _error("timeout")
        except (httpx.HTTPError, OSError) as exc:
            return _error(connection_error_code(exc) or "unreachable")
        except (ValueError, TypeError, RecursionError, OverflowError):
            return _error("invalid_response")

    return run


def _matches(data: dict, path: str) -> bool:
    expected = path.rsplit("/", 1)[1]
    return (
        data.get("@odata.id", path) in (path, path + "/")
        and data.get("Id", expected) == expected
    )


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _number(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError
    return parsed


def _incomplete(data: dict, length: int, key: str = "Members") -> bool:
    count = data.get(f"{key}@odata.count", length)
    return (
        type(count) is not int
        or count != length
        or f"{key}@odata.nextLink" in data
        or "@odata.nextLink" in data
    )


def _select(
    data: dict, root: str, kind: str, *, key: str = "Members", wanted: str | None = None
) -> str | dict[str, Any]:
    if "error" in data and key == "Members":
        return data
    members = data.get(key)
    if not isinstance(members, list) or (
        key == "Members" and data.get("@odata.id", root) not in (root, root + "/")
    ):
        return _error("invalid_response")
    choices = {}
    for member in members:
        if not isinstance(member, dict) or not isinstance(member.get("@odata.id"), str):
            return _error("invalid_response")
        path = member["@odata.id"].removesuffix("/")
        ident = path.removeprefix(root + "/")
        if (
            not path.startswith(root + "/")
            or not is_redfish_id(ident)
            or not _matches(member, path)
            or ident in choices
        ):
            return _error("invalid_response")
        choices[ident] = path

    if choices and not _incomplete(data, len(choices), key):
        if wanted is not None and wanted in choices:
            return choices[wanted]
        if wanted is None and len(choices) == 1:
            return next(iter(choices.values()))
        if kind == "log service":
            for name in ("sel", "iml"):
                paths = [p for ident, p in choices.items() if ident.lower() == name]
                if len(paths) == 1:
                    return paths[0]
    result = {
        "code": "selection",
        "error": f"Cannot select a unique Redfish {kind}: missing target, multiple matches or incomplete collection.",
    }
    if kind == "system":
        result["system_paths"] = list(choices.values())[:32]
    return result


def _status(data: dict, key: str) -> str | None:
    status = data.get("Status")
    value = status.get(key) if isinstance(status, dict) else None
    return value if isinstance(value, str) else None


def _sensors(
    data: dict, key: str, reading: str, output: str, errors: list[str]
) -> list[dict]:
    items = data.get(key)
    if not isinstance(items, list):
        detail = data.get("error", "Readings are unavailable.")
        errors.append(f"{key}. {detail}")
        return []
    results = []
    bad = False
    for item in items:
        if not isinstance(item, dict):
            bad = True
            continue
        measurement = item.get(reading)
        if measurement is not None and (
            type(measurement) not in (int, float) or not math.isfinite(measurement)
        ):
            measurement = None
            bad = True
        results.append(
            {
                "name": item.get("Name"),
                output: measurement,
                "health": _status(item, "Health"),
            }
        )
    if bad:
        errors.append(f"Some {key} readings were invalid.")
    return results


def _created(entry: dict) -> float:
    stamp = datetime.fromisoformat(entry["created"])
    if stamp.tzinfo is None:
        raise ValueError
    return stamp.timestamp()


class RedfishBackend:
    def __init__(self, device: BMCDevice, config: Config) -> None:
        self.device = device
        self.id = device.id
        self.type = device.type
        self._url = _origin(device.host)
        self._auth = (device.user, device.password)
        self._verify = self.verify_tls = device.verify_tls
        self._tls = ssl.create_default_context() if self.verify_tls else False
        self._slots = asyncio.Semaphore(3)
        self._power_lock = asyncio.Lock()

    async def _request(
        self, method: str, path: str, json: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            async with _CHANNEL.get().stream(method, path, json=json) as response:
                return await self._decode(response, method)
        except httpx.TimeoutException:
            return _error("timeout")
        except (httpx.HTTPError, OSError) as exc:
            return _error(connection_error_code(exc) or "unreachable")
        except (ValueError, RecursionError):
            return _error("invalid_response")

    @staticmethod
    async def _decode(response: httpx.Response, method: str) -> dict[str, Any]:
        status = response.status_code
        if response.is_redirect:
            return _error("redirect")
        if status >= 400:
            codes = {
                401: "authentication",
                403: "permission",
                404: "unsupported",
                405: "unsupported",
            }
            result = _error(
                codes.get(
                    status, "unreachable" if status >= 500 else "invalid_response"
                )
            )
            return {**result, "http_status": status}
        if status not in ((200,) if method == "GET" else (200, 202, 204)):
            return _error("invalid_response")
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            return _error("invalid_response")
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=65536):
            if len(body) + len(chunk) > _MAX_RESPONSE:
                return _error("too_large")
            body.extend(chunk)
        data = (
            loads(
                body,
                object_pairs_hook=_unique_fields,
                parse_float=_number,
                parse_constant=_number,
            )
            if body or method == "GET"
            else {}
        )
        if not isinstance(data, dict) or "error" in data:
            return _error("invalid_response")
        if method == "POST" and (
            data.get("TaskState") in ("Exception", "Cancelled", "Killed", "Interrupted")
            or data.get("TaskStatus") == "Critical"
        ):
            return {
                "error": "The controller reported a failed or interrupted task.",
                "code": "task_failed",
            }
        return data if method == "GET" else {"accepted": status == 202}

    async def _system(self, *, write: bool = False) -> dict[str, Any]:
        systems = await self._request("GET", _SYSTEMS)
        path = _select(systems, _SYSTEMS, "system", wanted=self.device.system_id)
        if isinstance(path, dict):
            return path
        system = await self._request("GET", path)
        if "error" in system:
            return system
        kind = system.get("@odata.type", "#ComputerSystem.ComputerSystem")
        if (
            not _matches(system, path)
            or not isinstance(kind, str)
            or not re.fullmatch(
                r"#ComputerSystem\.(v\d+_\d+_\d+\.)?ComputerSystem", kind
            )
        ):
            return _error("invalid_response")
        if write and "Id" not in system and "@odata.id" not in system:
            return _error("invalid_response")
        return {**system, "@odata.id": path, "_multiple": len(systems["Members"]) > 1}

    async def _related(
        self, system: dict, relation: str, collection: str, kind: str
    ) -> str | dict:
        if "error" in system:
            return system
        links = system.get("Links", {})
        if not isinstance(links, dict):
            return _error("invalid_response")
        if relation in links:
            return _select(links, collection, kind, key=relation)
        if system["_multiple"]:
            return {"error": f"This system has no linked {kind}.", "code": "selection"}
        return _select(await self._request("GET", collection), collection, kind)

    @_operation
    async def server_info(self) -> dict[str, Any]:
        system = await self._system()
        if "error" in system:
            return system
        if not any(
            system.get(key)
            for key in (
                "Model",
                "Manufacturer",
                "SerialNumber",
                "BiosVersion",
                "Status",
            )
        ):
            return _error("invalid_response")
        return {
            "model": system.get("Model", "Unknown"),
            "manufacturer": system.get("Manufacturer", "Unknown"),
            "serial": system.get("SerialNumber", "Unknown"),
            "bios_version": system.get("BiosVersion", "Unknown"),
            "state": _status(system, "State") or "Unknown",
            "health": _status(system, "Health") or "Unknown",
        }

    @_operation
    async def health(self) -> dict[str, Any]:
        system = await self._system()
        chassis = await self._related(system, "Chassis", _CHASSIS, "chassis")
        if isinstance(chassis, dict):
            return chassis
        thermal = await self._request("GET", f"{chassis}/Thermal")
        power = await self._request("GET", f"{chassis}/Power")
        errors = []
        result = {
            "fans": _sensors(thermal, "Fans", "Reading", "reading", errors),
            "temperatures": _sensors(
                thermal, "Temperatures", "ReadingCelsius", "reading_celsius", errors
            ),
            "power_supplies": _sensors(
                power,
                "PowerSupplies",
                "PowerCapacityWatts",
                "power_capacity_watts",
                errors,
            ),
            "overall_health": _status(system, "HealthRollup")
            or _status(system, "Health"),
        }
        if not result["overall_health"]:
            errors.append("System health is unavailable.")
        if errors:
            result.update(partial=True, errors=errors)
        return result

    @_operation
    async def power_status(self) -> dict[str, Any]:
        system = await self._system()
        if "error" in system:
            return system
        state = system.get("PowerState")
        if state not in ("On", "Off", "Paused", "PoweringOn", "PoweringOff"):
            return _error("invalid_response")
        return {"power_state": state.lower(), "power_status": state.lower()}

    @_operation
    async def _submit(self, reset_type: str) -> dict[str, Any]:
        system = await self._system(write=True)
        if "error" in system:
            return system
        actions = system.get("Actions")
        reset = (
            actions.get("#ComputerSystem.Reset") if isinstance(actions, dict) else None
        )
        if not isinstance(reset, dict):
            return _error("unsupported")
        target = system["@odata.id"] + "/Actions/ComputerSystem.Reset"
        if reset.get("target") != target:
            return _error("invalid_response")
        allowed = reset.get("ResetType@Redfish.AllowableValues", [reset_type])
        if (
            not isinstance(allowed, list)
            or not all(isinstance(mode, str) for mode in allowed)
            or reset_type not in allowed
        ):
            return _error("unsupported")
        try:
            await asyncio.to_thread(session_owner)
        except InactiveRequest as exc:
            return exc.as_error()
        response = await self._request("POST", target, json={"ResetType": reset_type})
        if "error" in response:
            return response
        if response.get("accepted"):
            return {"status": "accepted", "action": reset_type, "state": "pending"}
        return {"status": "success", "action": reset_type, "state": "requested"}

    async def _send_power_action(self, reset_type: str) -> dict[str, Any]:
        if self._power_lock.locked():
            return {"error": "A power action is in progress.", "code": "busy"}
        async with self._power_lock:
            result = await self._submit(reset_type)
            if "error" in result:
                result["state"] = "unknown"
            return result

    async def power_on(self) -> dict[str, Any]:
        return await self._send_power_action("On")

    async def power_off(self, force: bool = False) -> dict[str, Any]:
        return await self._send_power_action(
            "ForceOff" if force else "GracefulShutdown"
        )

    async def power_reset(self) -> dict[str, Any]:
        return await self._send_power_action("ForceRestart")

    @_operation
    async def event_log(self, limit: int = 50) -> dict[str, Any]:
        manager = await self._related(
            await self._system(), "ManagedBy", _MANAGERS, "manager"
        )
        if isinstance(manager, dict):
            return manager
        root = manager + "/LogServices"
        service = _select(await self._request("GET", root), root, "log service")
        if isinstance(service, dict):
            return service
        data = await self._request("GET", service + "/Entries")
        if "error" in data:
            return data
        entries = data.get("Members")
        if not isinstance(entries, list):
            return _error("invalid_response")
        logs = [
            {
                "id": entry.get("Id"),
                "severity": entry.get("Severity"),
                "created": entry.get("Created"),
                "message": entry.get("Message"),
            }
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("Message"), str)
        ]
        try:
            logs = sorted(logs, key=_created, reverse=True)
            order = "newest_first"
        except (ValueError, TypeError, OverflowError, OSError):
            order = "controller"
        result = {"logs": logs[: max(1, min(200, limit))], "order": order}
        if len(logs) != len(entries) or _incomplete(data, len(entries)):
            result.update(
                partial=True,
                errors=["Some log entries were missing or on another page."],
            )
        return result
