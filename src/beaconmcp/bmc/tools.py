"""MCP tool wrappers for the BMC registry.

One tool per action (plus a ``bmc_list_devices`` discovery tool). Every
action tool takes a ``device_id`` parameter that names which backend to
dispatch to. When only one device is configured, ``device_id`` is
optional and defaults to that single device.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..utils import filter_fields
from .base import BMCClient, BMCNotConfiguredError, BMCTunnelError
from .diagnostics import diagnose_device


def register_bmc_tools(mcp: MCPServer, registry: dict[str, BMCClient]) -> None:
    """Register BMC management tools on the MCP server.

    No-op when the registry is empty (no ``bmc.devices`` in config).
    """
    if not registry:
        return

    device_ids = sorted(registry.keys())
    ids_hint = ", ".join(f"'{d}'" for d in device_ids)

    def _resolve(device_id: str | None) -> BMCClient:
        if device_id is None:
            if len(registry) != 1:
                raise BMCNotConfiguredError(
                    f"device_id is required (multiple BMC devices configured: {ids_hint}). "
                    "Call bmc_list_devices to see all configured devices."
                )
            return next(iter(registry.values()))
        backend = registry.get(device_id)
        if backend is None:
            raise BMCNotConfiguredError(
                f"Unknown device_id. Valid values: {ids_hint}. "
                "Call bmc_list_devices to see all configured devices."
            )
        return backend

    async def _invoke(
        device_id: str | None,
        call: Callable[[BMCClient], Awaitable[dict[str, Any]]],
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        try:
            data = await call(_resolve(device_id))
        except BMCNotConfiguredError as exc:
            return {"error": str(exc), "code": "unknown_device"}
        except BMCTunnelError:
            return {
                "error": "The iLO SSH tunnel failed. Check the jump host and host key.",
                "code": "tunnel",
            }
        except Exception:
            return {
                "error": "The BMC operation failed. Verify the current state before retrying.",
                "code": "failed",
            }
        if not isinstance(data, dict):
            return {"error": "Invalid BMC response.", "code": "invalid_response"}
        if not fields:
            return data
        metadata = [
            "error",
            "code",
            "partial",
            "errors",
            "http_status",
            "system_paths",
            "order",
        ]
        return filter_fields(data, [*fields, *metadata])

    @mcp.tool()
    async def bmc_list_devices() -> dict[str, Any]:
        """List all configured BMC devices (iLO / IPMI / iDRAC / Supermicro).

        Returns each device's stable ``id`` and ``type``. Use the ``id``
        values as the ``device_id`` parameter of the other bmc_* tools.
        """
        return {
            "devices": [{"id": cli.id, "type": cli.type} for cli in registry.values()]
        }

    @mcp.tool()
    async def bmc_server_info(
        device_id: str | None = None,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Get physical server information (model, serial, firmware) from a BMC.

        Use to identify the hardware behind a BMC and confirm firmware
        levels before issuing power actions. Pass ``fields=[...]`` to trim
        the response -- iLO in particular returns many keys.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
            fields: optional allow-list of top-level keys to keep.
        """
        return await _invoke(device_id, lambda device: device.server_info(), fields)

    @mcp.tool()
    async def bmc_health_status(
        device_id: str | None = None,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Get hardware health from a BMC: temperatures, fans, power supplies, disks, memory.

        Sensor coverage depends on the controller. Check partial and errors
        before interpreting missing readings. Pass ``fields=[...]`` to trim
        the response.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
            fields: optional allow-list of top-level keys to keep.
        """
        return await _invoke(device_id, lambda device: device.health(), fields)

    @mcp.tool()
    async def bmc_power_status(device_id: str | None = None) -> dict[str, Any]:
        """Get the current physical power state (on/off) of a server via its BMC.

        Read the power state, TLS verification setting and any diagnostic
        suggestion. A powered server can still have hardware faults.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
        """
        try:
            selected = _resolve(device_id).id
        except BMCNotConfiguredError:
            selected = None
        report = await diagnose_device(registry, selected)
        if report["type"] == "hp_ilo" and "error" not in report:
            report["power_status"] = report["power_status"].upper()
        return report

    @mcp.tool()
    async def bmc_power_on(device_id: str | None = None) -> dict[str, Any]:
        """Power on a physical server via its BMC.

        Use when the server is powered off and needs to boot. Confirm the
        current state with bmc_power_status first. After powering on, allow
        2–3 minutes before the node reappears in proxmox_list_nodes.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
        """
        return await _invoke(device_id, lambda device: device.power_on())

    @mcp.tool()
    async def bmc_power_off(
        device_id: str | None = None, force: bool = False
    ) -> dict[str, Any]:
        """Power off a physical server via its BMC.

        The default requests a graceful shutdown. The OS may ignore it.
        force=true cuts power and risks data loss. Confirm the final state
        with bmc_power_status before retrying.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
            force: skip the ACPI graceful path and cut power immediately.
        """
        return await _invoke(device_id, lambda device: device.power_off(force))

    @mcp.tool()
    async def bmc_power_reset(device_id: str | None = None) -> dict[str, Any]:
        """Hard-reset a physical server via its BMC.

        This can interrupt every guest on the host. A successful response
        acknowledges submission. Check actual availability separately.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
        """
        return await _invoke(device_id, lambda device: device.power_reset())

    @mcp.tool()
    async def bmc_get_event_log(
        device_id: str | None = None,
        limit: int = 50,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Fetch a BMC event log: hardware errors, reboots, power events, PSU/fan faults.

        Returns up to 200 events. Redfish reports whether entries are
        ordered by creation time or by the controller. A partial response
        can omit entries from other pages.

        Args:
            device_id: id of the target BMC. Optional when only one device
              is configured. Use bmc_list_devices to discover valid ids.
            limit: maximum number of events to return (1–200).
            fields: optional allow-list of top-level keys to keep.
        """
        limit = max(1, min(int(limit), 200))
        return await _invoke(device_id, lambda device: device.event_log(limit), fields)
