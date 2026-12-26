"""One read-only power check shared by MCP and local preflight."""

from __future__ import annotations

import asyncio
from typing import Any

from ..config import is_redfish_id
from .base import BMCClient, BMCTunnelError, connection_error_code

_PROBLEMS = {
    "unknown_device": (
        "Select a configured controller.",
        "Check the device ID with bmc_list_devices.",
    ),
    "tunnel": (
        "The iLO SSH tunnel failed.",
        "Check the jump host, its SSH host key and the forwarding policy.",
    ),
    "tls": (
        "The controller TLS handshake failed.",
        "Check the certificate name, expiration and trusted CA on the BeaconMCP host.",
    ),
    "authentication": (
        "The controller rejected the login.",
        "Verify the configured account and credential source.",
    ),
    "permission": (
        "Access to power status was denied.",
        "Review the account's read access to this system.",
    ),
    "redirect": (
        "The controller redirected the request.",
        "Check the configured HTTPS host and port.",
    ),
    "selection": (
        "The controller did not identify one matching system.",
        "Check the complete Systems collection and set system_id to its exact member ID.",
    ),
    "unsupported": (
        "The controller does not expose the requested resource.",
        "Check the selected BMC type and enabled management interface.",
    ),
    "timeout": (
        "The power check timed out.",
        "Check management network latency and controller availability.",
    ),
    "missing_binary": (
        "ipmitool is not installed on this host.",
        "Check that ipmitool is installed and available to the service.",
    ),
    "ipmi_failed": (
        "ipmitool could not read the power state.",
        "Check IPMI over LAN, the account and management network access.",
    ),
    "too_large": (
        "The controller response exceeded the size limit.",
        "Check the management interface and inventory size.",
    ),
    "busy": (
        "The controller is busy.",
        "Wait for the current operation to finish before checking again.",
    ),
    "unreachable": (
        "The controller could not be reached.",
        "Check the controller address and management network route.",
    ),
    "invalid_response": (
        "The controller returned an unexpected power reading.",
        "Check the BMC type, firmware and supported power states.",
    ),
    "failed": (
        "Unable to read the controller power state.",
        "Check the management interface and configured access.",
    ),
}


_WARNINGS = {
    "tls_unverified": (
        "The controller responded without certificate verification.",
        "Provision a matching certificate and trusted CA, then enable verify_tls.",
    ),
    "transition": (
        "A power transition is in progress.",
        "Check the power state again after the transition.",
    ),
}


def _warning(code: str) -> dict[str, str]:
    message, suggestion = _WARNINGS[code]
    return {"status": "warning", "code": code, "message": message, "suggestion": suggestion}


def power_snapshot(device: str, kind: str, data: dict[str, Any]) -> dict[str, str] | None:
    if data.get("device_id", device) != device or data.get("type", kind) != kind:
        return None
    status, code = data.get("status", "ok"), data.get("code", "ok")
    if not isinstance(code, str) or data.get("errors") or data.get("partial"):
        return None
    # only relay local guidance, never raw controller or transport errors
    if status == "error" and code in _PROBLEMS:
        message, suggestion = _PROBLEMS[code]
        return {"error": "read_unavailable", "message": message, "suggestion": suggestion}
    power = data.get("power_state", data.get("power_status"))
    if "error" in data or not isinstance(power, str):
        return None
    state = power.lower()
    if state not in ("on", "off", "paused", "poweringon", "poweringoff", "unknown"):
        return None
    if str(data.get("power_status", state)).lower() != state:
        return None
    if status not in ("ok", "warning") or (status == "ok" and code != "ok"):
        return None
    if data.get("verify_tls") is False and code in ("ok", "tls_unverified"):
        return {"power": state, **_warning("tls_unverified")}
    if state in ("poweringon", "poweringoff") and code in ("ok", "transition"):
        return {"power": state, **_warning("transition")}
    if status == "ok" and code == "ok":
        return {"power": state}
    return None


async def diagnose_device(
    registry: dict[str, BMCClient],
    device_id: str | None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Report power and connectivity without forwarding raw transport errors."""
    device = registry.get(device_id) if device_id is not None else None
    kind = device.type if device else None
    verify = getattr(device, "verify_tls", None) if kind != "ipmi" else None
    result = {
        "device_id": device.id if device else None,
        "type": kind,
        "verify_tls": verify,
        "power_status": "unknown",
        "status": "error",
    }
    if device is None:
        return _failure(result, "unknown_device")
    try:
        async with asyncio.timeout(timeout):
            reply = await device.power_status()
    except BMCTunnelError:
        return _failure(result, "tunnel")
    except Exception as exc:
        return _failure(result, connection_error_code(exc) or "failed")

    if not isinstance(reply, dict):
        return _failure(result, "invalid_response")
    if "error" not in reply:
        return _reading(result, reply)
    code = reply.get("code")
    if not isinstance(code, str) or code not in _PROBLEMS:
        code = "failed"
    paths = reply.get("system_paths")
    if code == "selection" and isinstance(paths, list):
        prefix = "/redfish/v1/Systems/"
        result["system_paths"] = [
            p
            for p in paths[:32]
            if isinstance(p, str)
            and p.startswith(prefix)
            and is_redfish_id(p.removeprefix(prefix))
        ]
    return _failure(result, code)


def _failure(result: dict[str, Any], code: str) -> dict[str, Any]:
    message, suggestion = _PROBLEMS[code]
    return {
        **result,
        "code": code,
        "message": message,
        "error": message,
        "suggestion": suggestion,
    }


def _reading(result: dict[str, Any], reply: dict[str, Any]) -> dict[str, Any]:
    snapshot = power_snapshot(result["device_id"], result["type"], reply)
    if (
        not snapshot
        or snapshot.get("power") in (None, "unknown")
        or reply.get("verify_tls", result["verify_tls"]) is not result["verify_tls"]
    ):
        return _failure(result, "invalid_response")
    state = snapshot["power"]
    result["power_status"] = state
    if result["type"] in ("redfish", "idrac", "supermicro"):
        result["power_state"] = state
    if result["type"] == "ipmi" and reply.get("raw") == f"Chassis Power is {state}":
        result["raw"] = reply["raw"]
    if result["verify_tls"] is False:
        return {**result, **_warning("tls_unverified")}
    if state in ("poweringon", "poweringoff"):
        return {**result, **_warning("transition")}
    return {
        **result,
        "status": "ok",
        "code": "ok",
        "message": "The controller returned a power reading.",
        "suggestion": None,
    }
