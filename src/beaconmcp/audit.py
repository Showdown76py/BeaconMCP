"""Structured audit log for BeaconMCP.

Every auth event (login success/failure, token mint, client revoke) and
every MCP tool invocation can be fed through :func:`emit` to produce a
single line of JSON on the audit sink. The sink defaults to the
``beaconmcp.audit`` logger (which inherits the root config wired in
``__main__._configure_logging``) so operators can point it at a
dedicated file with a standard ``logging`` filter, without the rest of
the code caring how bytes land on disk.

Design:

* One line of JSON per event. Keys are stable so the file can be
  grep'd / shipped to Loki / ingested into Elasticsearch without
  schema maintenance on our side.
* Event timestamps use UTC ISO-8601 with microseconds.
* Secrets are *never* in the payload -- callers pass ``client_id`` and
  high-level tool args, and ``_redact`` masks anything that looks like
  a secret (keys matching ``password``, ``secret``, ``token``, ...).
* Fire-and-forget: emitting never raises. If the underlying logger
  explodes the caller keeps going.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

_logger = logging.getLogger("beaconmcp.audit")

# Argument keys whose values are always masked before emission.
_REDACT_KEYS = frozenset({
    "password", "passwd", "secret", "token", "token_secret", "client_secret",
    "client_secret_hash", "api_key", "apikey", "authorization", "totp",
    "totp_secret", "bearer", "access_token", "refresh_token",
    # OAuth / session material: a code_verifier or a session_id is as good
    # as a credential to whoever reads the log.
    "code_verifier", "session_id", "session_key", "private_key",
    "cipassword", "ssh_password", "client_password", "passphrase", "access_key",
})


def _redact(value: Any) -> Any:
    """Walk ``value`` replacing obviously-sensitive leaf values with ``***``."""
    if isinstance(value, dict):
        return {
            k: ("***" if isinstance(k, str) and k.lower() in _REDACT_KEYS else _redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


# Tool-arg keys that carry free-form payloads (file contents, shell command
# lines). Their values routinely embed secrets that key-based redaction
# cannot see (``content="DB_PASSWORD=..."``), so :func:`compact_args` always
# collapses them to a length marker regardless of size.
_CONTENT_KEYS = frozenset({"content", "command", "script", "url", "source_url", "config", "updates", "environment", "env", "data", "payload", "stdin"})

# Fixed Proxmox schema field names are useful during an audit, but even a
# short value, or an arbitrary user-supplied key, can contain credentials.
_VM_CONFIG_FIELDS = frozenset({
    "archive", "args", "cicustom", "cipassword", "ciuser", "cores", "cpu",
    "delete", "description", "features", "force", "hookscript", "hostname",
    "memory", "name", "onboot", "ostemplate", "pool", "restore", "rootfs",
    "sockets", "sshkeys", "storage", "tags", "unprivileged",
})
_VM_CONFIG_INDEXED_FIELD = re.compile(
    r"(?:dev|efidisk|hostpci|ide|mp|net|parallel|sata|scsi|serial|tpmstate|unused|usb|virtio|virtiofs)[0-9]{1,3}",
)

# The confirmation gate covers every raw lxc.* option. Audit names only
# selected documented LXC properties: an open-ended suffix (e.g. cgroup or
# sysctl names) may itself be arbitrary user data, so keep unknowns in the count.
# https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html
_LXC_CONFIG_FIELDS = frozenset({
    "lxc.apparmor.allow_incomplete", "lxc.apparmor.allow_nesting",
    "lxc.apparmor.profile", "lxc.apparmor.raw", "lxc.autodev",
    "lxc.cap.drop", "lxc.cap.keep", "lxc.cgroup.devices.allow", "lxc.cgroup.devices.deny",
    "lxc.cgroup2.devices.allow", "lxc.cgroup2.devices.deny", "lxc.cgroup.dir",
    "lxc.hook.autodev", "lxc.hook.clone", "lxc.hook.destroy", "lxc.hook.mount",
    "lxc.hook.post-stop", "lxc.hook.pre-mount", "lxc.hook.pre-start",
    "lxc.hook.start", "lxc.hook.start-host", "lxc.hook.stop", "lxc.hook.version",
    "lxc.idmap", "lxc.include", "lxc.mount.auto", "lxc.mount.entry", "lxc.mount.fstab",
    "lxc.namespace.clone", "lxc.namespace.keep", "lxc.namespace.share.net",
    "lxc.namespace.share.pid", "lxc.namespace.share.user", "lxc.no_new_privs", "lxc.net",
    "lxc.rootfs.managed", "lxc.rootfs.mount", "lxc.rootfs.options", "lxc.rootfs.path",
    "lxc.seccomp.allow_nesting", "lxc.seccomp.notify.cookie", "lxc.seccomp.notify.proxy",
    "lxc.seccomp.profile", "lxc.selinux.context", "lxc.selinux.context.keyring",
})
_LXC_CONFIG_INDEXED_FIELD = re.compile(
    r"lxc\.net\.[0-9]{1,3}\.(?:type|flags|link|name|hwaddr|mtu|l2proxy|"
    r"ipv[46]\.(?:address|gateway)|script\.(?:up|down)|veth\.(?:mode|pair|ipv[46]\.route|"
    r"vlan\.(?:id|tagged\.id))|vlan\.id|macvlan\.mode|ipvlan\.(?:mode|isolation))",
)



def compact_args(kwargs: dict) -> dict:
    """Compact, log-safe view of tool kwargs.

    Long strings are collapsed to ``<str:N chars>``; content-bearing keys
    (:data:`_CONTENT_KEYS`) are collapsed unconditionally so shell command
    lines and file payloads never reach the audit sink verbatim.
    """
    def compact(key: str, value: Any) -> Any:
        key = key.lower()
        if key in _REDACT_KEYS:
            return "***"
        if key in {"config", "updates"} and isinstance(value, dict):
            fields = sorted(
                k for k in value
                if isinstance(k, str) and (
                    k in _VM_CONFIG_FIELDS or k in _LXC_CONFIG_FIELDS
                    or _VM_CONFIG_INDEXED_FIELD.fullmatch(k)
                    or _LXC_CONFIG_INDEXED_FIELD.fullmatch(k)
                )
            )[:64]
            return {"fields": fields, "other_fields": len(value) - len(fields)}
        if key in _CONTENT_KEYS and not isinstance(value, str):
            return "<payload omitted>"
        if isinstance(value, str) and (len(value) > 120 or key in _CONTENT_KEYS):
            return f"<str:{len(value)} chars>"
        if isinstance(value, dict):
            return {k: compact(str(k), v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [compact(key, v) for v in value]
        return value

    return {k: compact(str(k), v) for k, v in kwargs.items()}


def emit(event: str, **fields: Any) -> None:
    """Write one audit event as a JSON line.

    ``event`` is a short dotted identifier (``tool.call``, ``auth.login``,
    ``auth.token.issue``, ...). Any number of additional keyword fields
    can be attached; they're redacted and merged into the JSON record.
    """
    try:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "event": event,
        }
        # Run the fields through _redact as a dict so top-level keys get
        # the same masking as nested ones (emit("x", totp=...) must not
        # log the code).
        record.update(_redact(dict(fields)))
        _logger.info(json.dumps(record, default=str, ensure_ascii=False))
    except Exception:  # noqa: BLE001  -- audit must never break a request
        pass
