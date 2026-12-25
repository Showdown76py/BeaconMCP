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
    power = reply.get("power_status")
    state = power.lower() if isinstance(power, str) else None
    if state not in ("on", "off", "paused", "poweringon", "poweringoff"):
        return _failure(result, "invalid_response")
    result["power_status"] = state
    if result["type"] == "redfish":
        result["power_state"] = state
    if result["type"] == "ipmi" and reply.get("raw") == f"Chassis Power is {state}":
        result["raw"] = reply["raw"]
    if result["verify_tls"] is False:
        return {
            **result,
            "status": "warning",
            "code": "tls_unverified",
            "message": "The controller responded without certificate verification.",
            "suggestion": "Provision a matching certificate and trusted CA, then enable verify_tls.",
        }
    if state in ("poweringon", "poweringoff"):
        return {
            **result,
            "status": "warning",
            "code": "transition",
            "message": "A power transition is in progress.",
            "suggestion": "Check the power state again after the transition.",
        }
    return {
        **result,
        "status": "ok",
        "code": "ok",
        "message": "The controller returned a power reading.",
        "suggestion": None,
    }
