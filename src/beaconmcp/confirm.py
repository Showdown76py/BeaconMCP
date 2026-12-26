"""Best-effort human confirmation for a few destructive tools.

When the client supports form elicitation, the user gets a yes/no dialog
before the tool runs. When it doesn't, the tool runs as it always did unless
``server.confirm_strict`` is on, in which case it is refused.
"""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Callable, Collection, Mapping
from typing import Annotated, Any
from urllib.parse import urlsplit

from mcp.server.mcpserver import (
    AcceptedElicitation, Context, Elicit, ElicitationResult, Resolve,
)
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

from . import audit

DEFAULT_CONFIRM_TOOLS: tuple[str, ...] = (
    "bmc_power_off",
    "bmc_power_reset",
    "proxmox_snapshot_rollback",
    "proxmox_snapshot_delete",
    "proxmox_backup_restore",
    "beaconmcp_self_update",
    "proxmox_vm_create",
    "proxmox_vm_config",
)


# The opt-in extended profile covers commands, file operations and other
# disruptive lifecycle changes. It selects which tools ask, independently of
# the strict policy for clients that cannot display the question.
EXTENDED_CONFIRM_TOOLS = DEFAULT_CONFIRM_TOOLS + (
    "ssh_run", "proxmox_run", "proxmox_vm_stop", "proxmox_vm_restart",
    "vm_bulk_action", "proxmox_vm_migrate", "proxmox_vm_clone",
    "proxmox_read_file", "proxmox_write_file", "proxmox_upload_file",
    "proxmox_download_file", "proxmox_fetch_url", "proxmox_delete_transfer",
    "proxmox_upload_link", "proxmox_download_link", "proxmox_backup_create",
    "bmc_power_on",
)


class ConfirmationDeclined(ToolError):
    """The user said no (or dismissed the dialog). Not an error."""


class ConfirmationUnavailable(ToolError):
    """The client declared elicitation but could not show the dialog."""


class _Confirm(BaseModel):
    confirm: bool = Field(default=False, strict=True, description="Yes, do it")


_LINE_BREAK = " ⏎ "
_DIALOG_TIMEOUT = 300
_BMC_POWER = frozenset({"bmc_power_on", "bmc_power_off", "bmc_power_reset"})
_bmc_targets: Collection[str] = ()


def set_bmc_targets(devices: Collection[str]) -> None:
    global _bmc_targets
    _bmc_targets = devices


def bind_bmc_target(
    tool: str, arguments: dict, *, devices: Collection[str] | None = None,
) -> dict:
    """Resolve the target before the dashboard or MCP asks for approval."""
    if tool not in _BMC_POWER:
        return arguments
    device_id = arguments.get("device_id")
    if device_id is not None:
        if not isinstance(device_id, str) or not device_id or (devices is not None and device_id not in devices):
            raise ToolError("Unknown device_id. Use bmc_list_devices to choose the target.")
        return arguments
    available = _bmc_targets if devices is None else devices
    if len(available) != 1:
        raise ToolError("An explicit device_id is required. Choose a target with bmc_list_devices.")
    return {**arguments, "device_id": next(iter(available))}


def _flat(text: Any) -> str:
    """One line, no control characters, runs of whitespace collapsed."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", " ", str(text)).split())


def _clip(text: str, limit: int) -> str:
    """Cap at ``limit`` characters, keeping both ends.

    The cut is in the middle and says how much it hides, so that neither a
    padded start nor a padded end can push the rest out of the dialog unseen.
    """
    if len(text) <= limit:
        return text
    head = limit * 3 // 5
    tail = limit - head
    return f"{text[:head]} [... {len(text) - limit} chars not shown ...] {text[-tail:]}"


def _command(text: Any, limit: int = 200) -> str:
    """A shell command on one dialog line, with its line breaks left visible.

    A newline separates two commands for the shell, so it is rendered as a
    mark instead of a space: ``echo a`` + newline + ``rm -rf /srv`` must not
    read as a single echo.
    """
    lines = re.split(r"\r\n|\r|\n", str(text).strip())
    # the second split drops the double space an empty line leaves behind
    return _clip(" ".join(_LINE_BREAK.join(_flat(line) for line in lines).split()), limit)


def _flagged(cfg: Any) -> str:
    """Sensitive config keys for a dialog. Only disk and mount values are shown
    (clipped); other values may hold secrets such as cipassword."""
    if not isinstance(cfg, dict):
        return ""
    by_key = {str(k).strip().lower(): v for k, v in cfg.items()}
    return ", ".join(
        f"{k}={_clip(_flat(by_key[k]), 80)}" if k == "rootfs" or _DISK_KEY.match(k) else k
        for k in _sensitive_keys(cfg)
    )


def _message(tool: str, kw: dict) -> str:
    def guest_id(value: Any) -> Any:
        # json schema accepts 101.0 as an integer and the sdk delivers 101
        return int(value) if isinstance(value, float) and value.is_integer() else value

    def label(key: str, default: str = "unspecified") -> str:
        value = kw.get(key)
        if key in ("vmid", "newid"):
            value = guest_id(value)
        return _clip(_flat(value), 160) if value is not None and value != "" else default

    device = label("device_id", "the only configured device")
    vm = f"VM {label('vmid')} on {label('node')}"
    if tool == "bmc_power_on":
        return f"Power on {device} via its BMC?"
    if tool == "bmc_power_off":
        how = " (hard power cut)" if kw.get("force") else ""
        return f"Power off {device} via its BMC{how}?"
    if tool == "bmc_power_reset":
        return f"Hard reset {device} via its BMC?"
    if tool == "vm_bulk_action":
        ids = kw.get("vmids") or []
        if not isinstance(ids, (list, tuple)):
            return "Invalid guest list. Reject this request."
        guests = ", ".join(_flat(guest_id(v)) for v in ids)
        force = "Force " if kw.get("force") else ""
        return f"{force}{label('action')} {len(ids)} guests with IDs {guests}? Each guest runs independently."
    if tool == "proxmox_vm_stop" and "vmid" in kw:
        return f"Hard stop {vm}? Unsaved data may be lost." if kw.get("force") else f"Shut down {vm}?"
    if tool == "proxmox_vm_start":
        return f"Start {vm}?"
    if tool == "proxmox_vm_restart":
        return f"Restart {vm}? Services will be interrupted."
    if tool == "proxmox_vm_migrate":
        return f"Migrate {vm} to {label('target_node')}?"
    if tool == "proxmox_vm_clone":
        full = kw.get("full")
        kind = "full" if full is True else "linked" if full is False else "server-selected"
        return (
            f"Create a {kind} clone of {vm} as {label('newid')} on "
            f"{label('target', label('node'))} using {label('storage', 'default storage')}?"
        )
    if tool == "proxmox_snapshot_create":
        memory = " including guest memory" if kw.get("vmstate") else ""
        return f"Create snapshot {label('snapname')} of {vm}{memory}?"
    if tool == "proxmox_snapshot_rollback":
        return f"Roll back {vm} to snapshot {label('snapname')}? Changes since then are lost."
    if tool == "proxmox_snapshot_delete":
        return f"Delete snapshot {label('snapname')} of {vm}?"
    if tool == "proxmox_backup_create":
        return f"Back up {vm} to {label('storage')} in {label('mode', 'snapshot')} mode?"
    if tool == "proxmox_backup_restore":
        return f"Restore {label('archive')} over {vm}? This overwrites it."
    if tool == "beaconmcp_self_update":
        revision = label("expected_sha", "the latest upstream revision (not pinned)")
        action = "and restart the server" if kw.get("restart", True) else "without restarting"
        return f"Update BeaconMCP to {revision} {action}?"
    if tool == "proxmox_vm_create":
        what = f"Create {label('vm_type', 'qemu')} {label('vmid')} on {label('node')}"
        return f"{what}? Sensitive settings: {_flagged(kw.get('config'))}."
    if tool == "proxmox_vm_config":
        return f"Change the config of {vm}? Sensitive settings: {_flagged(kw.get('updates'))}."
    if tool == "ssh_run":
        return f"Run on {label('host')}: {_command(kw.get('command'))}"
    if tool == "proxmox_run":
        return f"Run in guest {label('vmid')} on {label('node')}: {_command(kw.get('command'))}"
    if tool == "proxmox_read_file":
        return f"Read {label('path')} from {vm} and return its contents?"
    if tool == "proxmox_write_file":
        size = len(str(kw.get("content", "")).encode("utf-8"))
        return f"Write {size} bytes to {label('path')} on {vm}? Existing contents will be replaced."
    if tool == "proxmox_upload_file":
        return f"Copy staged file {label('source')} to {label('dest')} on {vm}? This can overwrite the file."
    if tool == "proxmox_download_file":
        overwrite = " Overwrite the staged file if it exists." if kw.get("overwrite") else ""
        return f"Copy {label('source')} from {vm} into staging as {label('dest')}?{overwrite}"
    if tool == "proxmox_delete_transfer":
        return f"Delete staged file {label('name')}?"
    if tool == "proxmox_fetch_url":
        try:
            url = urlsplit(str(kw.get("url", "")))
            host = url.hostname or "unknown host"
            origin = f"{url.scheme}://{host}" + (f":{url.port}" if url.port else "")
        except ValueError:
            origin = "invalid URL"
        return f"Fetch from {_clip(_flat(origin), 160)} and write to {label('dest')} on {vm}? The URL path and query are hidden."
    if tool == "proxmox_upload_link":
        return f"Mint a one-shot upload link into {vm}: {label('dest')}? Anyone holding the URL can write that file."
    if tool == "proxmox_download_link":
        return (
            f"Mint a one-shot download link for {label('source')} from {vm}? "
            "Anyone holding the URL can read that file."
        )
    return f"Run {tool}?"


def _supports_form(ctx: Any) -> bool:
    """True when the client declared form elicitation for this session."""
    try:
        session = ctx.request_context.session
        # client_capabilities also covers stateless 2026-07-28 clients, which
        # declare them per request in _meta instead of at initialize
        caps = getattr(session, "client_capabilities", None)
        if caps is None:
            caps = session.client_params.capabilities
        elicitation = caps.elicitation
    except (AttributeError, ValueError, LookupError):
        return False
    if elicitation is None:
        return False
    # a bare {} is the 2025-06-18 form-only declaration
    return elicitation.form is not None or elicitation.url is None


# Config keys that reach the host or other guests' disks. PVE already refuses
# several of them to API tokens (bind mounts, devN passthrough, hookscript,
# most features), so for those this filter is defense in depth: it keeps
# working if the server runs with a more privileged credential. What PVE does
# let a token do is attach an EXISTING volume of another guest (``mp1:
# local:102/vm-102-disk-9.raw``), which gives one guest the disk of another.
# Disk keys are therefore sensitive unless the value is clearly harmless: a
# freshly allocated volume, ``none`` or an ISO in a CD-ROM drive.
_DISK_KEY = re.compile(r"^(mp|scsi|virtio|sata|ide|efidisk|tpmstate|unused)\d+$")
_NEW_VOLUME = re.compile(r"^[\w.-]+:\d+(\.\d+)?$")  # <storage>:<size>
_ISO_VOLUME = re.compile(r"^[\w.-]+:iso/[^/]+\.(iso|img)$", re.IGNORECASE)
# Host passthrough: devices (devN, hostpciN, usbN, parallelN) and host
# directories (virtiofsN). serialN is a host device too unless it is a socket.
_SENSITIVE_PATTERN = re.compile(r"^(dev|hostpci|usb|parallel|virtiofs)\d+$")
_SERIAL_KEY = re.compile(r"^serial\d+$")
_SENSITIVE_PREFIXES = ("lxc.",)
# Sensitive whenever set to something non falsy. ``cicustom`` points cloud-init
# at snippet files read from a storage on the host.
_SENSITIVE_KEYS = frozenset({"archive", "hookscript", "args", "restore", "force", "cicustom"})


def _falsy(value: Any) -> bool:
    return value is None or str(value).strip().lower() in ("", "0", "false", "no", "off")


def _sensitive_disk(value: Any) -> bool:
    """True unless a disk value is a new volume, ``none`` or an ISO CD-ROM."""
    parts = str(value).strip().split(",")
    first = parts[0].strip()
    opts = [p.strip().lower() for p in parts[1:]]
    if any(o.startswith("import-from=") for o in opts):
        return True
    if _NEW_VOLUME.match(first) or first.lower() == "none":
        return False
    if "media=cdrom" in opts and (first.lower() == "cdrom" or _ISO_VOLUME.match(first)):
        return False
    return True


def _sensitive_features(value: Any) -> bool:
    """True when an LXC ``features`` value enables anything besides nesting.

    keyctl, fuse, mknod, force_rw_sys and mount= widen what the container can
    do against the host kernel; PVE refuses them to API tokens, this keeps the
    gate if the server runs with a stronger credential.
    """
    for part in str(value).split(","):
        name, sep, flag = part.partition("=")
        name = name.strip().lower()
        if not name or name == "nesting":
            continue
        if not sep or not _falsy(flag):
            return True
    return False


def _sensitive_keys(cfg: Any) -> list[str]:
    """Keys (lowercased) of a Proxmox guest config that reach the host."""
    if not isinstance(cfg, dict):
        return []
    found: list[str] = []
    for key, value in cfg.items():
        k = str(key).strip().lower()
        if k in _SENSITIVE_KEYS:
            hit = not _falsy(value)
        elif k == "unprivileged":
            hit = _falsy(value)
        elif k == "rootfs" or _DISK_KEY.match(k):
            hit = _sensitive_disk(value)
        elif k == "features":
            hit = _sensitive_features(value)
        elif _SERIAL_KEY.match(k):
            hit = str(value).strip().lower() != "socket"
        else:
            hit = bool(_SENSITIVE_PATTERN.match(k) or k.startswith(_SENSITIVE_PREFIXES))
        if hit:
            found.append(k)
    return found


def _sensitive_config(cfg: Any) -> bool:
    """True when a Proxmox guest config dict carries a host-reaching key."""
    return bool(_sensitive_keys(cfg))


def _runs_command(kw: dict) -> bool:
    # polling a running command (exec_id without command) executes nothing
    return bool(kw.get("command")) or not kw.get("exec_id")


# Tools that are only dangerous in some call shapes: tool -> kw -> needs a dialog.
# A listed tool without an entry here always needs one.
_CONDITIONS: dict[str, Callable[[dict], bool]] = {
    "proxmox_backup_restore": lambda kw: bool(kw.get("force")),
    "proxmox_vm_create": lambda kw: _sensitive_config(kw.get("config")),
    "proxmox_vm_config": lambda kw: _sensitive_config(kw.get("updates")),
    "ssh_run": _runs_command,
    "proxmox_run": _runs_command,
    # link_id alone only reads a link's state: nothing to approve.
    "proxmox_upload_link": lambda kw: not kw.get("link_id"),
    "proxmox_download_link": lambda kw: not kw.get("link_id"),
}


def _needs_confirmation(tool: str, kw: dict, tools: Collection[str]) -> bool:
    if tool not in tools or (
        tool in {"proxmox_snapshot_create", "proxmox_snapshot_rollback", "proxmox_snapshot_delete"}
        and kw.get("dry_run") is True
    ):
        return False
    condition = _CONDITIONS.get(tool)
    return condition(kw) if condition else True


# The tool list in force for this process. server.py sets it from the config
# at import; the dashboard (same process) reads it so that its approval card
# covers whatever the server would ask.
_active_tools: frozenset[str] = frozenset(DEFAULT_CONFIRM_TOOLS)


def set_active_tools(configured: Collection[str] | None, *, profile: str = "default") -> frozenset[str]:
    """Select the profile's list unless ``server.confirm_tools`` is set."""
    global _active_tools
    if profile == "extended":
        defaults = EXTENDED_CONFIRM_TOOLS
    elif profile == "default":
        defaults = DEFAULT_CONFIRM_TOOLS
    else:
        raise ValueError(f"Unknown confirmation profile: {profile!r}")
    _active_tools = frozenset(defaults if configured is None else configured)
    return _active_tools


def active_tools() -> frozenset[str]:
    return _active_tools


def requires_confirmation(
    tool: str, kw: dict, tools: Collection[str] | None = None,
) -> bool:
    """Public form of the server rule: would this call raise the dialog?"""
    return _needs_confirmation(tool, kw, _active_tools if tools is None else tools)


# 2026-07-28+ clients are stateless, no server->client request so ctx.elicit
# can't reach them. the question goes back in an InputRequiredResult instead,
# via an SDK resolver on a hidden param, and the answer comes in on the retry
RESOLVE_KW = "beacon_confirm"  # the SDK refuses params starting with _
_RESOLVER_CTX = "_beacon_rctx"
_INPUT_REQUIRED_VERSION = "2026-07-28"
_NO_ANSWER = object()


def _uses_input_required(ctx: Any) -> bool:
    try:
        version = ctx.protocol_version
    except (AttributeError, ValueError, LookupError):
        return False
    # protocol versions are ISO dates, str compare is fine
    return isinstance(version, str) and version >= _INPUT_REQUIRED_VERSION


def confirm_resolver(
    tool: str, arg_names: Collection[str], tools: Collection[str],
) -> Callable[..., Any]:
    """Build the resolver that asks the confirmation through input_required.

    The SDK passes it the validated tool args by name plus the Context. It only
    returns an Elicit for 2026-07-28+ clients that can show a form, older ones
    still go through ctx.elicit in confirm_destructive (and the dashboard too).
    """
    async def resolver(**kw: Any) -> Any:
        ctx = kw.pop(_RESOLVER_CTX)
        if (
            not _uses_input_required(ctx)
            or not _needs_confirmation(tool, kw, tools)
            or not _supports_form(ctx)
        ):
            return _NO_ANSWER
        return Elicit(_message(tool, kw), _Confirm)

    params = [
        inspect.Parameter(name, inspect.Parameter.KEYWORD_ONLY)
        for name in (*arg_names, _RESOLVER_CTX)
    ]
    resolver.__signature__ = inspect.Signature(params)  # type: ignore[attr-defined]
    resolver.__annotations__ = {_RESOLVER_CTX: Context}
    # module:qualname is the wire key in input_requests, keep one per tool
    resolver.__name__ = resolver.__qualname__ = f"confirm_{tool}"
    return resolver


def add_confirm_param(
    wrapper: Callable[..., Any], func: Callable[..., Any], tool: str,
    tools: Collection[str],
) -> None:
    """Give a tool wrapper the hidden param the resolver's answer lands in.

    The SDK only runs resolvers for params in the signature and keeps them out
    of the input schema. The wrapper pops it and passes it as ``answer``.
    """
    # a custom __signature__ bypasses sdk evaluation of deferred return types
    sig = inspect.signature(func, eval_str=True)
    params = list(sig.parameters.values())
    arg_names = [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    annotation = Annotated[
        ElicitationResult[_Confirm], Resolve(confirm_resolver(tool, arg_names, tools)),
    ]
    hidden = inspect.Parameter(
        RESOLVE_KW, inspect.Parameter.KEYWORD_ONLY, default=None, annotation=annotation,
    )
    # kw-only has to sit before a **kwargs
    idx = next((i for i, p in enumerate(params) if p.kind is p.VAR_KEYWORD), len(params))
    params.insert(idx, hidden)
    wrapper.__signature__ = sig.replace(parameters=params)  # type: ignore[attr-defined]
    wrapper.__annotations__ = {**getattr(wrapper, "__annotations__", {}), RESOLVE_KW: annotation}


def _update_arguments(ctx: Any) -> Mapping[str, Any] | None:
    try:
        request = ctx.request_context
        params = request.params
        if (
            request.method != "tools/call" or request.request_id is None
            or not isinstance(params, Mapping) or params.get("name") != "beaconmcp_self_update"
        ):
            return None
        arguments = params.get("arguments", {})
        return arguments if isinstance(arguments, Mapping) else None
    except (AttributeError, ValueError, LookupError):
        return None


def _legacy_update_arguments_without_backchannel(ctx: Any) -> Mapping[str, Any] | None:
    """Recognize a self-update request whose legacy dialog is impossible *before* asking.

    The SDK may know a client's form capability even when the request channel
    cannot deliver a server-initiated request. Never use an exception after
    attempting a dialog as evidence of consent. Modern input_required clients
    and calls without authoritative request metadata are not fallback cases.
    """
    try:
        request = ctx.request_context
        version = ctx.protocol_version
        # In MCP 2.3 ServerSession.can_send_request can also be false after
        # an otherwise capable request channel has closed. The transport's
        # own flag is structural. Until the SDK exposes it on ServerSession,
        # consult the pinned SDK's request-scoped outbound; if missing, do
        # not fall back. A disconnected/cancelled dialog is never consent.
        outbound = getattr(request.session, "_request_outbound", None)
        transport = getattr(outbound, "transport", None)
        if (
            not isinstance(version, str)
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", version)
            or _uses_input_required(ctx)
            or request.session.can_send_request is not False
            or getattr(transport, "can_send_request", None) is not False
        ):
            return None
        return _update_arguments(ctx)
    except (AttributeError, ValueError, LookupError):
        return None


def _declared_update(arguments: Mapping[str, Any] | None, kwargs: dict, method: str) -> dict:
    if kwargs.get("confirm") is not True:
        return {**kwargs, "confirm": False}
    # SDK bool validation can coerce strings and integers before dispatch
    if arguments is None or arguments.get("confirm") is not True:
        audit.emit("tool.confirm.unavailable", tool="beaconmcp_self_update", error="missing explicit boolean confirmation")
        raise ConfirmationUnavailable(
            "beaconmcp_self_update requires an explicit boolean confirm=True "
            "without a dialog. Nothing was run."
        )
    audit.emit("tool.confirm.declared", tool="beaconmcp_self_update", method=method)
    return kwargs


async def confirm_destructive(
    ctx: Any, tool: str, kwargs: dict, tools: Collection[str] = DEFAULT_CONFIRM_TOOLS,
    strict: bool = False, answer: Any = None,
) -> dict:
    """Ask the user before a destructive tool runs. Returns the kwargs to use.

    ``answer`` is what :func:`confirm_resolver` got back on the input_required
    path, ``None`` (or the no-answer marker) means ask here with ``ctx.elicit``.

    Raises :class:`ConfirmationDeclined` when the user declines or cancels,
    :class:`ConfirmationUnavailable` when the dialog could not be shown, or,
    with ``strict``, when the client cannot show one at all.
    """
    if isinstance(answer, AcceptedElicitation) and answer.data is _NO_ANSWER:
        answer = None
    if answer is None and not _needs_confirmation(tool, kwargs, tools):
        if tool == "beaconmcp_self_update":
            return _declared_update(_update_arguments(ctx), kwargs, "profile")
        return kwargs
    has_context = True
    if ctx is None:
        has_context = False
    else:
        try:
            ctx.request_context
        except (AttributeError, ValueError, LookupError):
            has_context = False
    # a retry can change capabilities but never erase a refusal
    if answer is None and (not has_context or not _supports_form(ctx)):
        if strict:
            audit.emit("tool.confirm.unavailable", tool=tool, error="no form elicitation")
            raise ConfirmationUnavailable(
                f"{tool} needs a confirmation but this client cannot show a "
                "confirmation and server.confirm_strict is on. Nothing was run."
            )
        if tool == "beaconmcp_self_update":
            return _declared_update(_update_arguments(ctx), kwargs, "no_form")
        return kwargs
    if tool == "beaconmcp_self_update" and answer is None:
        arguments = _legacy_update_arguments_without_backchannel(ctx)
        if arguments is not None:
            if strict:
                audit.emit("tool.confirm.unavailable", tool=tool, error="no backchannel")
                raise ConfirmationUnavailable(
                    f"{tool} needs a confirmation but this client cannot show a "
                    "confirmation and server.confirm_strict is on. Nothing was run."
                )
            return _declared_update(arguments, kwargs, "no_backchannel")
    try:
        if answer is not None:
            result = answer
        else:
            async with asyncio.timeout(_DIALOG_TIMEOUT) as deadline:
                result = await ctx.elicit(message=_message(tool, kwargs), schema=_Confirm)
            if deadline.expired():
                raise TimeoutError
    except Exception as exc:  # noqa: BLE001 -- transport, timeout, client error
        audit.emit("tool.confirm.unavailable", tool=tool, error=type(exc).__name__)
        raise ConfirmationUnavailable(
            f"{tool} needs a confirmation but the client could not show it "
            f"({exc.__class__.__name__}). Nothing was run."
        ) from exc
    data = getattr(result, "data", None)
    action = getattr(result, "action", "")
    if action != "accept" or getattr(data, "confirm", False) is not True:
        reason = action if action in ("cancel", "decline") else "unconfirmed"
        audit.emit("tool.confirm.declined", tool=tool, reason=reason)
        raise ConfirmationDeclined("Cancelled by the user.")
    audit.emit("tool.confirm.ok", tool=tool)
    if tool == "beaconmcp_self_update":
        # the dialog is the confirmation, no need for the model to pass confirm=True
        return {**kwargs, "confirm": True}
    return kwargs
