"""Read-only server facts and the three operator diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..bmc.diagnostics import power_snapshot
from ..config import Config
from ..proxmox.client import valid_upid
from ..ssh.client import host_key_policy
from ..tool_annotations import TOOL_ANNOTATIONS, configured


@dataclass(frozen=True)
class ConsoleConfig:
    nodes: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    devices: tuple[tuple[str, str], ...] = ()
    profile: str = "default"
    strict: bool = False
    tls_unverified: tuple[str, ...] = ()
    tools: frozenset[str] | None = None
    ssh_trust: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_config(cls, config: Config) -> ConsoleConfig:
        nodes = tuple(node.name for node in config.pve_nodes)
        unverified = list(nodes) if config.verify_ssl is False else []
        unverified.extend(
            device.id for device in config.bmc_devices
            if device.type != "ipmi" and not device.verify_tls
        )
        ssh_trust = {
            host.name: host_key_policy(config, host).mode
            for host in config.ssh.hosts
        } if config.ssh_available else {}
        return cls(
            nodes=nodes, hosts=tuple(ssh_trust), ssh_trust=ssh_trust,
            devices=tuple((d.id, d.type) for d in config.bmc_devices),
            profile="custom" if config.server.confirm_tools is not None else config.server.confirm_profile,
            strict=config.server.confirm_strict,
            tls_unverified=tuple(unverified),
            tools=frozenset(name for name in TOOL_ANNOTATIONS if configured(name, config)),
        )

    def read_call(self, body: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
        if self.nodes and body == {"view": "tasks"}:
            return "proxmox_get_tasks", {"limit": 20}
        if self.hosts and body == {"view": "sessions"}:
            return "ssh_list_sessions", {}
        if body.get("view") == "power" and body.keys() == {"view", "device"}:
            device = body["device"]
            if isinstance(device, str) and device and any(d == device for d, _ in self.devices):
                return "bmc_power_status", {"device_id": device}
        return None

    def snapshot(self, name: str, data: Any, *, device: str | None = None) -> dict[str, Any] | None:
        if not isinstance(data, dict):
            return None
        if name == "bmc_power_status":
            kind = dict(self.devices).get(device) if device else None
            if device and kind:
                return power_snapshot(device, kind, data)
            return None
        if "error" in data or data.get("errors"):
            return None
        if name == "ssh_list_sessions":
            rows = data.get("sessions")
            if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
                keys = ("host", "status", "elapsed_s")
                return {"sessions": [{k: row[k] for k in keys if k in row} for row in rows]}
        if name == "proxmox_get_tasks":
            groups = data.get("tasks")
            if not isinstance(groups, dict) or not any(node in groups for node in self.nodes):
                return None
            return {"tasks": {node: _history(node, groups.get(node)) for node in self.nodes}}
        return None


def _history(node: str, rows: Any) -> list[dict[str, Any]]:
    unavailable = {"error": "History unavailable."}
    if not isinstance(rows, list):
        return [unavailable]
    public = ("node", "upid", "type", "id", "state", "starttime", "endtime")
    return [
        {k: row.get(k) for k in public}
        if isinstance(row, dict) and "error" not in row
        and row.get("node") == node and valid_upid(node, row.get("upid"))
        else unavailable
        for row in rows[:20]
    ]
