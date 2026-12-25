import base64
import inspect
import os
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path

import anyio

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import Icon

from .bmc import build_registry as build_bmc_registry
from .bmc import register_bmc_tools
from .config import Config
from .maintenance import register_maintenance_tools
from .proxmox.aggregators import register_aggregator_tools
from .proxmox.client import ProxmoxClient
from .proxmox.monitoring import register_monitoring_tools
from .proxmox.panel import register_panel_tools
from .proxmox.system import register_system_tools
from .proxmox.vms import register_vm_tools
from .security.tools import register_security_tools
from .ssh.client import SSHClient
from .ssh.tools import register_ssh_tools

from functools import partial, wraps
import time
from . import access, audit, confirm
from .auth import current_client_id
from .metrics import tool_calls, tool_latency_ms
from .outcomes import tool_outcome
from .tool_annotations import TOOL_ANNOTATIONS

config = Config.load()
proxmox_client = ProxmoxClient(config)
ssh_client = SSHClient(config)
bmc_registry = build_bmc_registry(config)


def _csv_env(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return [v.strip() for v in raw.split(",") if v.strip()]


# DNS-rebinding protection: the MCP SDK rejects any Host header that is not
# explicitly allowlisted. The public hostname behind the reverse proxy MUST
# appear either in ``server.allowed_hosts`` in beaconmcp.yaml or in the
# legacy BEACONMCP_ALLOWED_HOSTS env var.
_allowed_hosts = config.server.allowed_hosts or _csv_env(
    "BEACONMCP_ALLOWED_HOSTS",
    ["127.0.0.1:*", "localhost:*", "[::1]:*"],
)
_allowed_origins = config.server.allowed_origins or _csv_env(
    "BEACONMCP_ALLOWED_ORIGINS",
    ["https://claude.ai", "https://chat.openai.com", "https://gemini.google.com"],
)


def _load_icons() -> list[Icon]:
    """Load the bundled logo as a data-URL icon for MCP clients.

    Shipped inline so clients get the icon without needing a public static
    route, and so nothing breaks when the server is hidden behind a tunnel
    that only forwards /mcp.
    """
    logo_path = Path(__file__).parent / "assets" / "logo.webp"
    if not logo_path.is_file():
        return []
    data = base64.b64encode(logo_path.read_bytes()).decode("ascii")
    return [
        Icon(
            src=f"data:image/webp;base64,{data}",
            mime_type="image/webp",
            sizes=["512x512"],
        )
    ]


def _build_instructions() -> str:
    """Assemble the MCP server greeting from whatever capabilities are enabled.

    Each capability contributes its own blurb so a server with only SSH (e.g.
    a couple of VPS) doesn't advertise Proxmox tools it can't expose, and a
    Proxmox-only server doesn't pretend to have an SSH fallback. The greeting
    is the first thing a client model reads — keeping it truthful is what
    makes the conditional registration useful.
    """
    if config.server.access is not None:
        return "Use tools/list to see the capabilities of this identity. Check task status before repeating an operation."
    blurbs: list[str] = []
    entry: list[str] = []
    if config.pve_nodes:
        node_count = len(config.pve_nodes)
        blurbs.append(
            f"a Proxmox VE cluster ({node_count} node"
            f"{'s' if node_count > 1 else ''}) via proxmox_* tools"
        )
        entry.append("proxmox_list_nodes to see the cluster")
    if config.ssh_available:
        host_count = len(config.ssh.hosts)
        blurbs.append(
            f"{host_count} SSH host{'s' if host_count > 1 else ''} via "
            "ssh_* tools for direct shell access"
        )
        entry.append("ssh_list_sessions to track running commands")
    if bmc_registry:
        dev_count = len(bmc_registry)
        blurbs.append(
            f"{dev_count} BMC device{'s' if dev_count > 1 else ''} "
            "(HP iLO / IPMI / iDRAC / Supermicro) via bmc_* tools for "
            "hardware power and health"
        )
        entry.append("bmc_list_devices to see hardware endpoints")

    if not blurbs:
        # Defensive: the config loader refuses to start with no capability.
        return "BeaconMCP running with no capabilities configured."

    body = "BeaconMCP exposes " + "; ".join(blurbs) + "."
    entry_line = " Start with " + ", or ".join(entry) + "." if entry else ""
    return body + entry_line


try:
    _version = _pkg_version("beaconmcp")
except PackageNotFoundError:
    _version = ""

# Must be passed to ``mcp.streamable_http_app(transport_security=...)``: the
# 2.x MCPServer constructor has no such parameter, and with
# ``transport_security=None`` the factory auto-enables a loopback-only
# allowlist (``127.0.0.1:*``, ``localhost:*``), so every public Host header
# would get a 421.
transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=_allowed_hosts,
    allowed_origins=_allowed_origins,
)

def _require_access(name: str, args: dict) -> None:
    role = access.current_role(config.server.access)
    if not access.allows(role, name, args):
        audit.emit("access.denied", client_id=current_client_id(), role=role,
                   tool=name if name in TOOL_ANNOTATIONS else "unknown")
        raise ToolError("This operation is not available to your role.")


class BeaconServer(MCPServer):
    async def list_tools(self):
        role = access.current_role(config.server.access)
        return [tool for tool in await super().list_tools() if access.allows(role, tool.name)]

    async def call_tool(self, name: str, arguments: dict, context=None):
        # check before sdk resolvers can start a confirmation
        _require_access(name, arguments)
        return await super().call_tool(name, arguments, context)


mcp = BeaconServer(
    "beaconmcp",
    instructions=_build_instructions(),
    website_url="https://github.com/Showdown76py/BeaconMCP",
    icons=_load_icons(),
    version=_version,
)


# Wrap mcp.tool to inject metrics tracking.
#
# The wrapper is kept on purpose: it measures latency, emits the audit event,
# and keeps blocking work off the event loop. Most Proxmox tools are sync
# ``def`` wrappers around blocking proxmoxer calls (5s timeout x 2 retries),
# so we run sync bodies on a worker thread via ``anyio.to_thread``. The SDK
# only ever sees async tools (it offloads sync functions itself, so an
# ``async def`` wrapper avoids a double offload). ``@wraps(func)`` preserves
# the original signature so the tool input schema is still derived correctly.
#
# In mcp 2.x only ``ToolError`` keeps its message for the model; any other
# exception becomes a generic "Error executing tool X" and the text stays
# server-side. We therefore convert unexpected exceptions to ``ToolError``.
_orig_tool = mcp.tool

# mcp 2.x hands the request Context only to tools that declare a parameter
# annotated with it; every wrapper declares this hidden one (kept out of the
# input schema by the SDK) so sensitive tools can ask for a confirmation
_CTX_KW = "_beacon_ctx"

_confirm_strict = bool(config.server.confirm_strict)
_confirm_tools = confirm.set_active_tools(
    config.server.confirm_tools, profile=config.server.confirm_profile,
)

def _metric_tool(*args, **kwargs):
    def decorator(func):
        tool_name = func.__name__
        is_coro = inspect.iscoroutinefunction(func)

        @wraps(func)
        async def wrapper(*f_args, **f_kwargs):
            start = time.monotonic()
            status = "ok"
            grant = access.current_grant.get()
            ctx = f_kwargs.pop(_CTX_KW, None)
            answer = f_kwargs.pop(confirm.RESOLVE_KW, None)
            try:
                try:
                    f_kwargs = await confirm.confirm_destructive(
                        ctx, tool_name, f_kwargs, _confirm_tools, _confirm_strict,
                        answer=answer,
                    )
                except confirm.ConfirmationDeclined:
                    status = "declined"
                    raise
                except confirm.ConfirmationUnavailable:
                    status = "confirm_unavailable"
                    raise
                _require_access(tool_name, f_kwargs)
                if grant and not await anyio.to_thread.run_sync(grant.active):
                    status = "revoked"
                    raise ToolError("This session is no longer active. Sign in again.")
                if is_coro:
                    result = await func(*f_args, **f_kwargs)
                else:
                    result = await anyio.to_thread.run_sync(
                        partial(func, *f_args, **f_kwargs)
                    )
                status = tool_outcome(result)
                return result
            except anyio.get_cancelled_exc_class():
                status = "cancelled"
                raise
            except (ToolError, MCPError):
                if status == "ok":
                    status = "error"
                raise
            except Exception as e:
                status = "error"
                raise ToolError(f"{tool_name} failed. Verify the target state before retrying.") from e
            finally:
                latency = (time.monotonic() - start) * 1000
                tool_calls.inc(tool=tool_name, status=status)
                tool_latency_ms.observe(latency, tool=tool_name)
                audit.emit(
                    "tool.call", tool=tool_name, status=status,
                    duration_ms=round(latency, 1),
                    client_id=grant.client_id if grant else current_client_id(), args=audit.compact_args(f_kwargs),
                )

        wrapper.__annotations__ = {**getattr(func, "__annotations__", {}), _CTX_KW: Context}
        if tool_name in _confirm_tools:
            confirm.add_confirm_param(wrapper, func, tool_name, _confirm_tools)
        # Client hints from the central table, unless the caller passed its own.
        tool_kwargs = dict(kwargs)
        if "annotations" not in tool_kwargs and tool_name in TOOL_ANNOTATIONS:
            tool_kwargs["annotations"] = TOOL_ANNOTATIONS[tool_name]
        return _orig_tool(*args, **tool_kwargs)(wrapper)
    return decorator
mcp.tool = _metric_tool


@mcp.resource("beaconmcp://infrastructure")
def get_infrastructure() -> str:
    """Infrastructure context: node topology, naming conventions, and access constraints."""
    if access.current_role(config.server.access) != "admin":
        return "Infrastructure notes require administrator access."
    if not config.infrastructure:
        return "No infrastructure context configured."

    import yaml

    return yaml.dump(config.infrastructure, default_flow_style=False, allow_unicode=True)


@mcp.prompt()
def beaconmcp_context() -> str:
    """Inject infrastructure context: topology and capability-aware diagnostic workflow."""
    if access.current_role(config.server.access) != "admin":
        return "Use the available inventory and health tools. Check each node and task before reporting success."
    topology_lines: list[str] = []
    if config.pve_nodes:
        topology_lines.append(
            "Proxmox nodes: " + ", ".join(n.name for n in config.pve_nodes)
        )
    if config.ssh_available:
        topology_lines.append(
            "SSH hosts: " + ", ".join(h.name for h in config.ssh.hosts)
        )
    if bmc_registry:
        topology_lines.append(
            "BMC devices: "
            + ", ".join(f"{d.id} ({d.type})" for d in config.bmc_devices)
        )
    topology = "\n".join(topology_lines) if topology_lines else "(no capabilities)"

    # Build a diagnostic workflow that only references tools that are
    # actually registered. A VPS-only deployment gets a one-step workflow
    # and no Proxmox/BMC references, which stops the model from suggesting
    # tool calls that would 404.
    steps: list[str] = []
    if config.pve_nodes:
        steps.append(
            "Start with cluster_overview for the whole cluster in one call, "
            "or cluster_health(node=...) for node metrics + BMC + recent errors."
        )
        steps.append(
            "Drill in with proxmox_node_status / proxmox_list_vms as needed. "
            "Pass fields=[...] on detail tools to trim the response."
        )
        steps.append(
            "For VM configuration issues, use proxmox_read_file to safely read configs via QEMU."
        )
        steps.append(
            "Find a VM by name with vm_find('web-*'); act on many at once with "
            "vm_bulk_action(vmids=[...], action='stop'). "
            "Consider taking a snapshot or proxmox_backup_create before a risky operation if relevant."
        )
    if config.pve_nodes and config.ssh_available:
        steps.append(
            "If a Proxmox node is unreachable via API, try ssh_run against "
            "the matching ssh.hosts entry."
        )
    if bmc_registry:
        steps.append(
            "If a host is completely unresponsive, cluster_health already "
            "includes BMC facts; otherwise use bmc_list_devices + "
            "bmc_health_status / bmc_power_status."
        )
    if config.pve_nodes and config.ssh_available:
        steps.append(
            "For in-VM issues, prefer proxmox_run (QEMU Guest Agent) or ssh_run. "
            "Both auto-switch to async on timeout and accept exec_id for polling."
        )
    elif config.pve_nodes:
        steps.append("For in-VM issues, use proxmox_run (QEMU Guest Agent).")
    elif config.ssh_available:
        steps.append(
            "Use ssh_run on declared hosts. Pass wait=False for long commands; "
            "poll with ssh_run(exec_id=...)."
        )
    workflow = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1)) or "(no workflow: no capabilities configured)"

    infra = config.infrastructure
    conventions = ""
    if infra.get("conventions"):
        conventions = "\n".join(f"- {k}: {v}" for k, v in infra["conventions"].items())

    notes = ""
    if infra.get("notes"):
        notes = "\n".join(f"- {n}" for n in infra["notes"])

    return f"""You are operating a BeaconMCP-managed infrastructure with the following topology:

{topology}

Conventions:
{conventions}

Notes:
{notes}

Diagnostic workflow:
{workflow}"""


# Register tool modules only for the capabilities that are actually
# configured. Each ``if`` gate here is what makes a VPS-only, Proxmox-only,
# or BMC-only deployment possible: tools the server cannot honor stay out
# of the exposed tool list.
if config.pve_nodes:
    register_monitoring_tools(mcp, proxmox_client)
    register_vm_tools(mcp, proxmox_client)
    register_panel_tools(mcp, proxmox_client)
    register_system_tools(mcp, proxmox_client, ssh_client if config.ssh_available else None)
    # Aggregators ride on top of the Proxmox client and opportunistically
    # pull BMC facts when the registry is non-empty.
    register_aggregator_tools(mcp, proxmox_client, config, bmc_registry)
if config.ssh_available:
    register_ssh_tools(mcp, ssh_client)
if bmc_registry:
    register_bmc_tools(mcp, bmc_registry)
register_security_tools(mcp)
# Not tied to any infrastructure capability: keeping the server itself
# current is useful on every deployment shape.
register_maintenance_tools(
    mcp, config.features.updates, config_path=config.source_path,
)
