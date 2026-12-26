"""Owner-based access to infrastructure tools, independent of confirmation policy."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

ROLES = ("observer", "operator", "admin")
_OBSERVE = frozenset({
    "cluster_overview", "cluster_overview_interactive", "cluster_health", "vm_find",
    "proxmox_list_nodes", "proxmox_node_status", "proxmox_list_vms", "proxmox_vm_status",
    "proxmox_get_tasks", "proxmox_task_status", "proxmox_vm_panel", "proxmox_storage_status",
    "bmc_list_devices", "bmc_health_status", "bmc_power_status", "security_end_session",
})
_OPERATE = frozenset({"proxmox_vm_start", "proxmox_vm_stop", "proxmox_vm_restart"})


@dataclass(frozen=True)
class AccessPolicy:
    default_role: str
    clients: Mapping[str, str]

    def __post_init__(self):
        object.__setattr__(self, "clients", MappingProxyType(dict(self.clients)))

    def role(self, owner_id: str) -> str:
        return self.clients.get(owner_id, self.default_role)


@dataclass(frozen=True)
class Consent:
    owner_id: str
    role: str

    @classmethod
    def direct(cls, client_id: str) -> Consent:
        # direct credentials follow the account policy without a connector's ceiling
        return cls(client_id, "admin")

    def permits(self, current: Consent) -> bool:
        return (
            self.owner_id == current.owner_id
            and self.role in ROLES and current.role in ROLES
            and ROLES.index(current.role) <= ROLES.index(self.role)
        )


@dataclass(frozen=True)
class Grant:
    client_id: str
    owner_id: str
    active: Callable[[], bool]


current_grant: ContextVar[Grant | None] = ContextVar("beaconmcp_grant", default=None)


def current_role(policy: AccessPolicy | None) -> str | None:
    if policy is None:
        return "admin"
    grant = current_grant.get()
    return policy.role(grant.owner_id) if grant else None


def allows(role: str | None, name: str, args: dict[str, Any] | None = None) -> bool:
    if role == "admin":
        return True
    if role not in ("observer", "operator"):
        return False
    if name in _OBSERVE:
        return True
    if role != "operator" or name not in _OPERATE:
        return False
    # keep force and any future lifecycle flags out of the operator profile
    if args is None:
        return True
    keys = {"node", "vmid", "force"} if name == "proxmox_vm_stop" else {"node", "vmid"}
    return args.keys() <= keys and args.get("force", False) is False
