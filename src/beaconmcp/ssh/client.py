from __future__ import annotations

import asyncio
import os
import stat
import threading
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import Context
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, TextIO
from weakref import WeakValueDictionary

import anyio
import asyncssh

from ..config import Config, SSHHost
from ..utils import session_owner

try:
    import fcntl
except ImportError:
    fcntl = None


class SSHNotConfiguredError(Exception):
    def __init__(self) -> None:
        super().__init__(
            "SSH is not configured. Add an 'ssh:' section with at least "
            "one entry under 'ssh.hosts[]' in beaconmcp.yaml."
        )


class SFTPTooLarge(Exception):
    """An SFTP read went past its byte cap; the partial file is left in place."""

    def __init__(self, path: str, limit: int) -> None:
        super().__init__(f"{path!r} is larger than {limit} bytes")
        self.path = path
        self.limit = limit


#: Read size for a capped SFTP copy. asyncssh splits a read this big into
#: parallel requests, so the transfer stays close to ``sftp.get`` speed.
_SFTP_CHUNK = 256 * 1024
_SFTP_PUT_CHUNK = 2 * 1024 * 1024


class SSHHostResolutionError(Exception):
    """Raised when a host identifier cannot be resolved to a declared SSH host."""


class SSHSessionLimitError(Exception):
    pass


@dataclass
class SSHExecSession:
    exec_id: str
    host: str
    command: str
    status: str = "running"
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    started_at: float = field(default_factory=time.time)
    owner: str | None = None
    finished_at: float | None = None
    error: str | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    done: asyncio.Event | None = None


_ssh_sessions: dict[str, SSHExecSession] = {}
_ssh_tasks: set[asyncio.Task[None]] = set()
_ssh_lock = threading.Lock()
_ConnectionKey = tuple[asyncio.AbstractEventLoop, str]


@dataclass
class _CachedConnection:
    key: _ConnectionKey
    conn: asyncssh.SSHClientConnection
    created_at: float
    last_used: float
    active: int = 0  # callers currently running something on ``conn``
    timer: asyncio.TimerHandle | None = None


_CONNECTION_TTL = 300  # idle seconds before a cached connection is dropped
_CONNECT_TIMEOUT = 30
_SSH_SESSION_TTL = 3600  # drop completed sessions older than this
_SSH_SESSION_LIMIT = 128
_SSH_STREAM_LIMIT = 256 * 1024
_SSH_RUN_TIMEOUT = 600
_SSH_CLEANUP_TIMEOUT = 10
_LOCAL_FILE_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _prune_ssh_sessions(*, reserve: bool = False) -> None:
    now = time.time()
    for key, session in list(_ssh_sessions.items()):
        if session.status == "running":
            continue
        if now - (session.finished_at or session.started_at) > _SSH_SESSION_TTL:
            del _ssh_sessions[key]
    if reserve and len(_ssh_sessions) >= _SSH_SESSION_LIMIT:
        for key, session in _ssh_sessions.items():
            if session.status != "running":
                del _ssh_sessions[key]
                return
        raise SSHSessionLimitError("SSH session limit reached. Wait for a running command to finish.")


async def _read_output(stream: asyncssh.SSHReader[bytes]) -> tuple[str, bool]:
    # drain past the limit so the other stream and the exit status can still arrive
    data = bytearray()
    truncated = False
    while chunk := await stream.read(64 * 1024):
        remaining = _SSH_STREAM_LIMIT - len(data)
        if len(chunk) > remaining:
            truncated = True
        data.extend(chunk[:remaining])
    return data.decode("utf-8", errors="replace"), truncated


class HostKeyChangedError(Exception):
    """A host presented a different key than the one recorded on first contact."""


# Name of the managed known_hosts file used for trust-on-first-use, kept
# beside clients.json so it lives on the same persistent volume.
TOFU_KNOWN_HOSTS_NAME = "ssh_known_hosts"


@dataclass(frozen=True)
class HostKeyPolicy:
    """How a connection verifies the server's host key.

    * ``file``: only keys listed in ``path`` (an OpenSSH known_hosts file).
    * ``system``: only keys in the user's ``~/.ssh/known_hosts``.
    * ``tofu``: like OpenSSH ``accept-new``. A host never seen before is
      trusted and its key recorded in ``path``; afterwards only that key is
      accepted.
    * ``any``: accept every key (explicit ``strict_host_key_checking: false``).
    """

    mode: str
    path: str | None = None


def tofu_known_hosts_path(config: Config) -> Path:
    clients = os.environ.get("BEACONMCP_CLIENTS_FILE") or str(config.server.clients_file)
    return Path(clients).expanduser().parent / TOFU_KNOWN_HOSTS_NAME


def host_key_policy(config: Config, spec: SSHHost) -> HostKeyPolicy:
    """Resolve the host-key policy for ``spec`` from the YAML settings.

    Per-host ``known_hosts`` / ``strict_host_key_checking`` win over the
    ``ssh:`` level ones; ``None`` means "inherit". A known_hosts file, once
    set at either level, always applies (overrides only tighten). With
    nothing set, new hosts are trusted on first use and pinned.
    """
    ssh = config.ssh
    known_hosts = spec.known_hosts or (ssh.known_hosts if ssh else None)
    strict = spec.strict_host_key_checking
    if strict is None and ssh is not None:
        strict = ssh.strict_host_key_checking
    if known_hosts:
        return HostKeyPolicy("file", os.path.expanduser(known_hosts))
    if strict is True:
        return HostKeyPolicy("system")
    if strict is False:
        return HostKeyPolicy("any")
    return HostKeyPolicy("tofu", str(tofu_known_hosts_path(config)))


_tofu_lock = threading.Lock()


def _known_host_pattern(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def _read_pins(file: TextIO, pattern: str) -> tuple[list[asyncssh.SSHKey], bool]:
    # asyncssh would retry an unmatched nonstandard port against port 22
    keys: list[asyncssh.SSHKey] = []
    terminated = True
    for raw in file:
        terminated = raw.endswith("\n")
        parts = raw.split()
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) < 3 or any(c in parts[0] for c in "@|*!?"):
            raise ValueError
        if pattern.lower() in parts[0].lower().split(","):
            keys.append(asyncssh.import_public_key(f"{parts[1]} {parts[2]}"))
    return keys, terminated


def _pinned_keys(
    path: str, host: str, port: int, *, first: asyncssh.SSHKey | None = None,
) -> list[asyncssh.SSHKey]:
    pattern = _known_host_pattern(host, port)
    flags = os.O_RDONLY if first is None else os.O_RDWR | os.O_CREAT | os.O_APPEND
    try:
        if not hasattr(os, "O_NOFOLLOW") and os.path.islink(path):
            raise ValueError
        if first is not None:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True, mode=0o700)
        with _tofu_lock:
            try:
                fd = os.open(path, flags | _LOCAL_FILE_FLAGS, 0o600)
            except FileNotFoundError:
                if first is None:
                    return []
                raise
            with os.fdopen(fd, "r" if first is None else "a+", encoding="utf-8") as file:
                info = os.fstat(fd)
                writable = os.name == "posix" and info.st_mode & 0o022
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or writable:
                    raise ValueError
                if fcntl is not None:
                    # a concurrent CLI check can reach the same host as the service
                    lock = fcntl.LOCK_SH if first is None else fcntl.LOCK_EX
                    fcntl.flock(fd, lock | fcntl.LOCK_NB)
                file.seek(0)
                keys, terminated = _read_pins(file, pattern)
                if not keys and first is not None:
                    algorithm, data, *_ = first.export_public_key("openssh").decode().split()
                    prefix = "" if terminated else "\n"
                    file.write(f"{prefix}{pattern} {algorithm} {data}\n")
                    file.flush()
                    os.fsync(fd)
                    keys.append(first)
                return keys
    except (OSError, ValueError, asyncssh.KeyImportError) as exc:
        raise SSHHostResolutionError(
            "Cannot verify the managed SSH host keys. Check ssh_known_hosts, its permissions and any concurrent edits."
        ) from exc


class _TofuClient(asyncssh.SSHClient):
    """Accepts and records the key of a host the managed file doesn't know.

    asyncssh only calls ``validate_host_public_key`` when the presented key
    is not among the trusted keys it loaded from the managed file when the
    connection started. The file is re-read here, under the lock: a parallel
    first connection may have recorded this very key in the meantime, which
    is a match. Only a different key on file means the key has changed.
    """

    def __init__(self, path: str, host: str, port: int) -> None:
        self._path = path
        self._host = host
        self._port = port
        self.changed = False

    def validate_host_public_key(self, host: str, addr: str, port: int, key) -> bool:
        pinned = _pinned_keys(self._path, self._host, self._port, first=key)
        self.changed = key not in pinned
        return not self.changed


async def _connect_to_host(
    spec: SSHHost,
    policy: HostKeyPolicy,
) -> asyncssh.SSHClientConnection:
    """Open an asyncssh connection to a declared host using its auth method.

    Exposed at module level so BMC jump-host tunneling in ``bmc/hp_ilo.py``
    can reuse the same auth plumbing (password vs. key_file, port override,
    host-key policy from :func:`host_key_policy`) instead of duplicating it.
    """
    if bool(spec.password) == bool(spec.key_file):
        raise SSHHostResolutionError("Declare exactly one SSH password or key file.")
    connect_kwargs: dict[str, Any] = {
        "host": spec.host,
        "port": spec.port,
        "username": spec.user,
        "connect_timeout": _CONNECT_TIMEOUT,
        # ambient SSH config can override the address and supply unrelated keys
        "config": None,
        "agent_path": None,
        "gss_host": None,
        "x509_trusted_certs": [],
        "x509_trusted_cert_paths": [],
        "disable_trivial_auth": True,
        "password": spec.password,
        "client_keys": [os.path.expanduser(spec.key_file)] if spec.key_file else None,
    }
    tofu_client: _TofuClient | None = None
    if policy.mode == "file":
        connect_kwargs["known_hosts"] = policy.path
    elif policy.mode == "any":
        connect_kwargs["known_hosts"] = None
    elif policy.mode == "tofu":
        assert policy.path is not None
        connect_kwargs["known_hosts"] = (
            _pinned_keys(policy.path, spec.host, spec.port), [], [],
        )
        tofu_client = _TofuClient(policy.path, spec.host, spec.port)
        connect_kwargs["client_factory"] = lambda: tofu_client
    # "system": omit the kwarg -> asyncssh uses ~/.ssh/known_hosts.
    try:
        return await asyncssh.connect(**connect_kwargs)
    except asyncssh.HostKeyNotVerifiable as exc:
        if tofu_client is not None and tofu_client.changed:
            pattern = _known_host_pattern(spec.host, spec.port)
            raise HostKeyChangedError(
                f"SSH host key for {spec.name!r} ({pattern}) does not match the "
                f"key recorded on first contact in {policy.path}. Someone may "
                "be intercepting the connection. If the host was reinstalled "
                f"or its keys regenerated, remove its entry (ssh-keygen -R "
                f"'{pattern}' -f {policy.path}) and retry."
            ) from exc
        raise


class SSHClient:
    """Async SSH client with declarative host resolution and connection caching.

    Every SSH target must be declared under ``ssh.hosts[]`` in beaconmcp.yaml.
    The client looks up an identifier (a host name, a numeric VMID, or a raw
    IP/hostname) against that declaration to recover full connect params
    (host, port, user, password or key_file). There is no implicit
    passthrough to an arbitrary host with shared credentials — this keeps
    credentials a declarative concern, not a runtime guess.
    """

    def __init__(self, config: Config) -> None:
        self._config = config
        self._connection_cache: dict[_ConnectionKey, _CachedConnection] = {}
        self._connection_locks: WeakValueDictionary[_ConnectionKey, asyncio.Lock] = WeakValueDictionary()

    def _by_address(self, address: str) -> SSHHost | None:
        matches = [spec for spec in self._config.ssh.hosts if spec.host == address]
        if len(matches) > 1:
            raise SSHHostResolutionError(
                f"Address {address!r} matches multiple SSH hosts. Use a unique "
                "ssh.hosts[].name or declare the VMID itself as a name."
            )
        return matches[0] if matches else None

    def resolve(self, identifier: str) -> SSHHost:
        """Resolve an identifier to a declared :class:`SSHHost`.

        Resolution order:
        1. Match ``identifier`` against ``ssh.hosts[].name``.
        2. If numeric and ``ssh.vmid_to_ip`` is set, apply the template and
           match the resulting IP against ``ssh.hosts[].host``.
        3. Otherwise, match ``identifier`` directly against
           ``ssh.hosts[].host``.

        Raises :class:`SSHNotConfiguredError` if SSH has no hosts declared,
        or :class:`SSHHostResolutionError` with an actionable message when
        no host matches.
        """
        if not self._config.ssh_available:
            raise SSHNotConfiguredError()

        # 1. By declared name
        by_name = self._config.get_ssh_host(identifier)
        if by_name is not None:
            return by_name

        # 2. Numeric VMID → template → address match
        if identifier.isdigit():
            template = self._config.ssh.vmid_to_ip
            if not template:
                raise SSHHostResolutionError(
                    f"Identifier {identifier!r} looks like a numeric VMID "
                    "but no 'ssh.vmid_to_ip' template is configured. Either "
                    "set the template (e.g. '192.168.1.{id}') or reference "
                    "one of the declared host names under ssh.hosts[]."
                )
            literal = template.replace("{id}", "") if isinstance(template, str) else ""
            if not isinstance(template, str) or "{id}" not in template or "{" in literal or "}" in literal:
                raise SSHHostResolutionError(
                    "Invalid ssh.vmid_to_ip template. Use '{id}' as the only placeholder."
                )
            resolved_ip = template.replace("{id}", identifier)
            by_addr = self._by_address(resolved_ip)
            if by_addr is not None:
                return by_addr
            raise SSHHostResolutionError(
                f"VMID {identifier!r} resolves to {resolved_ip!r} via "
                "ssh.vmid_to_ip, but no ssh.hosts[] entry has that address. "
                f"Declare one (e.g. name: vm-{identifier}, host: "
                f"{resolved_ip}, user: ..., password or key_file: ...)."
            )

        # 3. Direct IP/hostname
        by_addr = self._by_address(identifier)
        if by_addr is not None:
            return by_addr

        declared = ", ".join(h.name for h in self._config.ssh.hosts) or "<none>"
        hint = ""
        # When the identifier matches a Proxmox node that wasn't declared as
        # an SSH host, point the caller at the two common fixes instead of
        # just reporting "not declared". This is the single most common
        # foot-gun — pre-2.0 code let you SSH into a Proxmox node by name
        # implicitly.
        if any(n.name == identifier for n in self._config.pve_nodes):
            hint = (
                f" Note: {identifier!r} is a Proxmox node. To reach it via "
                "SSH, either add it under ssh.hosts[] explicitly, or set "
                "'ssh.inherit_proxmox_nodes: true' with 'ssh.defaults:' so "
                "every node is auto-declared. If you meant to run something "
                "*inside* a VM/LXC on that node, use proxmox_run(node=..., "
                "vmid=..., command=...) instead — it goes through QEMU Guest "
                "Agent / pct exec and doesn't need SSH."
            )
        raise SSHHostResolutionError(
            f"Host {identifier!r} is not declared in ssh.hosts[]. Add an "
            "entry (name, host, user, password or key_file) to enable SSH "
            f"to this target. Declared hosts: {declared}.{hint}"
        )

    def resolve_host(self, identifier: str) -> str:
        """Return the connect-target address for an identifier.

        Helper used by ``ssh_run`` (and its ``wait=False`` / ``exec_id=…``
        polling paths) to surface the resolved IP/hostname in the tool
        response. Prefer :meth:`resolve` when the full host spec (port,
        user, auth) is needed.
        """
        return self.resolve(identifier).host

    async def _get_connection(self, identifier: str) -> asyncssh.SSHClientConnection:
        """Get or create an SSH connection with caching.

        Each client and event loop has its own connections, keyed by
        declared name so accounts at the same address stay separate.
        """
        return (await self._acquire(identifier, hold=False)).conn

    @asynccontextmanager
    async def _use_connection(
        self, identifier: str,
    ) -> AsyncIterator[asyncssh.SSHClientConnection]:
        """Yield the cached connection, pinned while the caller uses it.

        A pinned connection is never expired for idleness, so a long command
        or SFTP transfer is not cut by a concurrent caller.
        """
        entry = await self._acquire(identifier, hold=True)
        try:
            yield entry.conn
        finally:
            entry.active -= 1
            self._touch(entry)

    def _touch(self, entry: _CachedConnection) -> None:
        entry.last_used = time.monotonic()
        if entry.timer:
            entry.timer.cancel()
            entry.timer = None
        if entry.active == 0 and self._connection_cache.get(entry.key) is entry:
            # don't retain the request's bearer token until idle expiry
            entry.timer = entry.key[0].call_later(
                _CONNECTION_TTL, self._discard, entry, context=Context(),
            )

    def _discard(self, entry: _CachedConnection) -> None:
        if self._connection_cache.get(entry.key) is entry:
            del self._connection_cache[entry.key]
        if entry.timer:
            entry.timer.cancel()
            entry.timer = None
        try:
            entry.conn.close()
        except Exception:
            pass

    async def _acquire(self, identifier: str, hold: bool) -> _CachedConnection:
        host_spec = self.resolve(identifier)
        cache_key = (asyncio.get_running_loop(), host_spec.name)
        lock = self._connection_locks.setdefault(cache_key, asyncio.Lock())

        async with lock:
            entry = self._connection_cache.get(cache_key)
            if entry is not None:
                try:
                    closed = entry.conn.is_closed()
                except Exception:
                    closed = True
                idle = time.monotonic() - entry.last_used > _CONNECTION_TTL
                if not closed and (entry.active > 0 or not idle):
                    if hold:
                        entry.active += 1
                    self._touch(entry)
                    return entry
                self._discard(entry)

            conn = await _connect_to_host(
                host_spec, host_key_policy(self._config, host_spec),
            )
            now = time.monotonic()
            entry = _CachedConnection(cache_key, conn, now, now, 1 if hold else 0)
            self._connection_cache[cache_key] = entry
            self._touch(entry)
            return entry

    async def exec_command(self, host: str, command: str, timeout: int = 60) -> dict[str, Any]:
        """Execute a command via SSH and wait for the result."""
        try:
            owner = session_owner()
            async with asyncio.timeout(timeout), self._use_connection(host) as conn:
                if session_owner() != owner:
                    raise PermissionError
                proc = await conn.create_process(command, encoding=None, stdin=asyncssh.DEVNULL)
                try:
                    async with asyncio.TaskGroup() as group:
                        out = group.create_task(_read_output(proc.stdout))
                        err = group.create_task(_read_output(proc.stderr))
                    await proc.wait_closed()
                finally:
                    proc.close()

            stdout, out_clipped = out.result()
            stderr, err_clipped = err.result()
            result: dict[str, Any] = {
                "stdout": stdout, "stderr": stderr, "exit_code": proc.exit_status,
                "stdout_truncated": out_clipped, "stderr_truncated": err_clipped,
            }
            if proc.exit_status is None:
                result["error"] = "SSH channel closed without an exit status. Remote completion is unconfirmed."
            elif proc.exit_status != 0:
                result["error"] = f"SSH command exited with status {proc.exit_status}."
            return result
        except TimeoutError:
            return {
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "status": "timeout",
                "error": f"SSH timed out after {timeout:g}s. Remote completion is unconfirmed.",
            }
        except SSHNotConfiguredError:
            raise
        except (SSHHostResolutionError, HostKeyChangedError) as exc:
            return {"error": str(exc)}
        except PermissionError:
            return {"error": "SSH authorization is no longer valid or access was denied."}
        except Exception:
            return {"error": f"SSH to {host!r} failed. Check host access, host key and credentials."}

    async def exec_command_async(self, host: str, command: str) -> str:
        """Start a long-running command and return an exec_id."""
        self.resolve(host)
        exec_id = uuid.uuid4().hex
        done = asyncio.Event()
        session = SSHExecSession(
            exec_id=exec_id, host=host, command=command, owner=session_owner(), done=done,
        )
        with _ssh_lock:
            _prune_ssh_sessions(reserve=True)
            _ssh_sessions[exec_id] = session

        async def _run() -> None:
            try:
                if session_owner() != session.owner:
                    raise PermissionError
                result = await self.exec_command(host, command, timeout=_SSH_RUN_TIMEOUT)
            except PermissionError:
                result = {"error": "Request authorization expired before command dispatch."}
            session.stdout = result.get("stdout", "")
            session.stderr = result.get("stderr", "")
            session.stdout_truncated = result.get("stdout_truncated", False)
            session.stderr_truncated = result.get("stderr_truncated", False)
            session.exit_code = result.get("exit_code")
            session.error = result.get("error")
            session.finished_at = time.time()
            session.status = result.get("status", "failed" if session.error else "completed")

        def _settle(task: asyncio.Task[None]) -> None:
            # cancellation can happen before the coroutine ever enters its body
            _ssh_tasks.discard(task)
            if task.cancelled() or task.exception() is not None:
                session.error = "SSH command interrupted. Remote completion is unconfirmed."
                session.finished_at = time.time()
                session.status = "failed"
            done.set()

        task = asyncio.create_task(_run())
        _ssh_tasks.add(task)
        task.add_done_callback(_settle)
        return exec_id

    @asynccontextmanager
    async def staging_file(self, host: str) -> AsyncIterator[str]:
        directory = f"/tmp/beaconmcp-{uuid.uuid4().hex}"
        path = f"{directory}/payload"
        owned = False
        try:
            async with self._use_connection(host) as conn, conn.start_sftp_client() as sftp:
                await sftp.mkdir(directory, asyncssh.SFTPAttrs(permissions=0o700))
                owned = True
            yield path
        finally:
            if owned:
                with anyio.move_on_after(_SSH_CLEANUP_TIMEOUT, shield=True):
                    await self.sftp_remove(host, path, remove_parent=True)

    async def sftp_put(
        self, host: str, local_path: str, remote_path: str, *, expected: os.stat_result | None = None,
    ) -> None:
        """Send only the bytes of the inspected file, even if it grows."""
        async with self._use_connection(host) as conn, conn.start_sftp_client() as sftp:
            fd = os.open(local_path, os.O_RDONLY | _LOCAL_FILE_FLAGS)
            with os.fdopen(fd, "rb") as src:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or (expected is not None and (
                    not os.path.samestat(info, expected) or info.st_size != expected.st_size
                    or info.st_mtime_ns != expected.st_mtime_ns
                )):
                    raise OSError("Staged file changed before upload.")
                remaining = info.st_size
                session_owner()
                async with sftp.open(remote_path, "wb", attrs=asyncssh.SFTPAttrs(permissions=0o600)) as dst:
                    while remaining:
                        chunk = await anyio.to_thread.run_sync(src.read, min(remaining, _SFTP_PUT_CHUNK))
                        if not chunk or await dst.write(chunk) != len(chunk):
                            raise OSError("Incomplete SFTP upload.")
                        remaining -= len(chunk)
                after = os.fstat(fd)
                if after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
                    raise OSError("Staged file changed during upload.")

    async def sftp_get(
        self, host: str, remote_path: str, local_path: str, max_bytes: int | None = None,
        *, expected: os.stat_result | None = None,
    ) -> None:
        """Stream ``remote_path`` from ``host`` into ``local_path`` via SFTP.

        With ``max_bytes``, the copy reads in chunks and raises
        :class:`SFTPTooLarge` as soon as the source turns out bigger than
        that, without writing the excess. A size checked beforehand can be
        stale by the time the copy runs (a file swapped for a symlink to
        ``/dev/zero``), so the cap has to hold during the read. The partial
        file is left for the caller, which already owns its cleanup.
        """
        if max_bytes is not None and max_bytes < 0:
            raise ValueError("SFTP byte limit must be non-negative.")
        async with self._use_connection(host) as conn, conn.start_sftp_client() as sftp:
            if max_bytes is None:
                await sftp.get(remote_path, local_path)
                return
            total = 0
            async with sftp.open(remote_path, "rb") as src:
                flags = os.O_WRONLY | _LOCAL_FILE_FLAGS
                if expected is None:
                    flags |= os.O_CREAT
                fd = os.open(local_path, flags, 0o600)
                with os.fdopen(fd, "wb") as dst:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (
                        expected is not None and not os.path.samestat(info, expected)
                    ):
                        raise OSError("Staged file changed before download.")
                    dst.truncate(0)
                    while chunk := await src.read(min(_SFTP_CHUNK, max_bytes - total + 1)):
                        total += len(chunk)
                        if total > max_bytes:
                            raise SFTPTooLarge(remote_path, max_bytes)
                        await anyio.to_thread.run_sync(dst.write, chunk)

    async def sftp_remove(self, host: str, remote_path: str, *, remove_parent: bool = False) -> None:
        """Best-effort SFTP unlink, used to clean up staging files on a node."""
        try:
            async with self._use_connection(host) as conn, conn.start_sftp_client() as sftp:
                try:
                    await sftp.remove(remote_path)
                except asyncssh.SFTPNoSuchFile:
                    pass
                if remove_parent:
                    await sftp.rmdir(str(PurePosixPath(remote_path).parent))
        except Exception:
            pass

    @staticmethod
    def get_session(exec_id: str) -> SSHExecSession | None:
        with _ssh_lock:
            _prune_ssh_sessions()
            session = _ssh_sessions.get(exec_id)
        return session if session is not None and session.owner == session_owner() else None

    @staticmethod
    def list_sessions() -> list[dict[str, Any]]:
        owner = session_owner()
        with _ssh_lock:
            _prune_ssh_sessions()
            sessions = list(_ssh_sessions.values())
        return [
            {
                "exec_id": s.exec_id,
                "host": s.host,
                "command": s.command,
                "status": s.status,
                "elapsed_s": round((s.finished_at or time.time()) - s.started_at),
            }
            for s in sessions if s.owner == owner
        ]
