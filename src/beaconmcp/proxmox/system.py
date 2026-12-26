from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import ipaddress
import os
import re
import shlex
import socket
import stat
import threading
import time
import uuid
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlparse

import anyio
import httpcore
import httpx
from mcp.server.mcpserver import MCPServer

from .. import transfers
from ..ssh.client import SFTPTooLarge
from ..ssh.tools import session_to_result, wait_for_session
from ..utils import session_owner
from .client import NodeNotFoundError, ProxmoxClient
from .monitoring import guest_matches, guest_status, storage_inventory


@dataclass
class ExecSession:
    exec_id: str
    node: str
    vmid: int
    vm_type: str
    command: str
    status: str = "running"
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    pid: int | None = None
    started_at: float = field(default_factory=time.monotonic)
    owner: str | None = None
    finished_at: float | None = None
    error: str | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    poll_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def finish(self, status: str, error: str | None = None) -> None:
        self.finished_at = time.monotonic()
        self.error = error
        self.status = status

    def result(self) -> dict[str, Any]:
        elapsed = round((self.finished_at or time.monotonic()) - self.started_at, 1)
        result = {
            "exec_id": self.exec_id, "status": self.status,
            "command": self.command, "elapsed_s": elapsed,
        }
        if self.status != "running":
            result.update(
                duration_s=elapsed, stdout=self.stdout, stderr=self.stderr,
                exit_code=self.exit_code, stdout_truncated=self.stdout_truncated,
                stderr_truncated=self.stderr_truncated,
            )
        if self.error:
            result["error"] = self.error
        return result


_exec_sessions: dict[str, ExecSession] = {}
_exec_lock = threading.Lock()
_EXEC_SESSION_TTL = 3600
_EXEC_SESSION_LIMIT = 128
_EXEC_TIMEOUT = 600
_EXEC_STREAM_LIMIT = 256 * 1024

#: Ceiling for one guest-to-staging pull (the copy out of a CT alone may take 600 s).
_PULL_TIMEOUT = 1800.0
_PUSH_TIMEOUT = 1800.0
_FETCH_MAX_TIMEOUT = 1800


def _prune_exec_sessions() -> None:
    now = time.monotonic()
    for key, session in list(_exec_sessions.items()):
        if now - (session.finished_at or session.started_at) > _EXEC_SESSION_TTL:
            _exec_sessions.pop(key, None)


def _reserve_session(session: ExecSession) -> bool:
    with _exec_lock:
        _prune_exec_sessions()
        if len(_exec_sessions) >= _EXEC_SESSION_LIMIT:
            oldest = next((key for key, s in _exec_sessions.items() if s.status != "running"), None)
            if oldest is None:
                return False
            del _exec_sessions[oldest]
        _exec_sessions[session.exec_id] = session
        return True


def _agent_stream(data: dict[str, Any], stream: str) -> tuple[str, bool]:
    content = data.get(f"{stream}-data", "")
    if not isinstance(content, str):
        raise ValueError
    encoding = data.get(f"{stream}-data-encoding")
    if encoding == "base64":
        raw = base64.b64decode(content, validate=True)
    elif encoding in (None, "utf-8"):
        raw = content.encode()
    else:
        raise ValueError
    truncated = bool(data.get(f"{stream}-truncated")) or len(raw) > _EXEC_STREAM_LIMIT
    return raw[:_EXEC_STREAM_LIMIT].decode("utf-8", errors="replace"), truncated


async def _running_guest(
    client: ProxmoxClient, node: str, vmid: int, *, verb: str | None = "pushed into",
) -> tuple[str | None, dict[str, Any] | None]:
    try:
        guest = await asyncio.to_thread(guest_status, client, node, vmid)
    except NodeNotFoundError as exc:
        return None, {"status": "error", "error": str(exc)}
    if "error" in guest:
        return None, {"status": "error", "error": guest["error"]}
    if guest["status"] != "running":
        detail = f" Files can only be {verb} a running guest." if verb else ""
        return None, {
            "status": "error",
            "error": f"VM/CT {vmid} is {guest['status']}. Start it first.{detail}",
            "guest_status": guest["status"],
        }
    return guest["type"], None


#: Added to an agent/exec error when the guest OS could not be detected, so a
#: Windows guest whose agent blocks guest-get-osinfo is not left guessing.
_OS_UNKNOWN_HINT = (
    "The guest agent did not report its OS (guest-get-osinfo failed or is "
    "blocked), so the command was run through /bin/sh -c. On a Windows guest, "
    "allow guest-get-osinfo in the agent so cmd.exe /c is used instead."
)


class _ConflictingGuestOS(ValueError):
    pass


def _guest_argv(
    client: ProxmoxClient, node: str, vmid: int, command: str,
) -> tuple[list[str], str | None]:
    """Wrap ``command`` in the guest's shell for the QEMU guest agent.

    ``agent/exec`` takes an argv and runs it without a shell, so pipes,
    redirections, ``&&`` and quoting would otherwise reach the program as
    literal arguments. LXC commands already go through ``sh -c``; this gives
    QEMU guests the same semantics. Windows guests have no ``/bin/sh`` and get
    ``cmd.exe /c`` instead. When the agent can't report its OS (old agent,
    command blocked), assume a POSIX guest, which is by far the common case,
    and return a hint to attach to an exec error (``None`` when the OS is known).

    On Windows the agent joins the argv into one command line with C runtime
    quoting (``"`` becomes ``\\"``), which cmd.exe does not understand: a
    command that itself contains double quotes can reach cmd.exe mangled.
    Commands without inner double quotes are unaffected.
    """
    info = client.get(node, f"nodes/{node}/qemu/{vmid}/agent/get-osinfo")
    result = info.get("result") if isinstance(info, dict) else None
    if result is not None and not guest_matches(info, node, "qemu", vmid):
        raise _ConflictingGuestOS
    if not isinstance(result, dict) or not result.get("id"):
        return ["/bin/sh", "-c", command], _OS_UNKNOWN_HINT
    if result.get("id") == "mswindows":
        return ["cmd.exe", "/c", command], None
    return ["/bin/sh", "-c", command], None


def _publish_staged(part: Path, dest: Path, overwrite: bool) -> None:
    """Publish a complete file atomically, retaining no-clobber semantics."""
    part.chmod(0o600)
    if overwrite:
        part.replace(dest)
    else:
        owned = part.lstat()
        transfers.publish_noclobber(part, dest)
        transfers.unlink_owned(part, owned)


def _staging_dir(client: ProxmoxClient) -> Path:
    """Return the resolved staging directory, creating it on first use."""
    base = Path(client._config.server.transfers_dir).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    owner = session_owner()
    if owner is None:
        return base
    # Never use an identifier supplied by a tool argument as a path.
    directory = base / transfers.CLIENT_SUBDIR
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink():
        raise ValueError("Client staging directory must not be a symlink.")
    scoped = directory / hashlib.sha256(owner.encode()).hexdigest()
    scoped.mkdir(mode=0o700, exist_ok=True)
    if scoped.is_symlink():
        raise ValueError("Client staging directory must not be a symlink.")
    return scoped


#: ``stat -L`` follows a symlink: the size is the target's, which is what
#: ``head -c`` and SFTP copy. ``%F`` lets us refuse devices, FIFOs, dirs.
_STAT_FORMAT = "%s %F"
_REGULAR_FILE_KINDS = ("regular file", "regular empty file")


def _check_source_stat(stdout: str | None, source: str) -> tuple[int, str | None]:
    """Parse ``stat -L -c '%s %F'`` output: ``(size, error)``."""
    size_s, _, kind = (stdout or "").strip().partition(" ")
    try:
        size = int(size_s)
    except ValueError:
        return 0, f"Could not read the size of {source!r}: unexpected stat output."
    if size < 0:
        return 0, f"Could not read the size of {source!r}: negative file size."
    if kind.strip() not in _REGULAR_FILE_KINDS:
        return size, f"{source!r} is a {kind.strip() or 'unknown file type'}, not a regular file."
    return size, None


def _download_dir(client: ProxmoxClient) -> Path:
    """Where download-link files are staged, out of the transit tools' reach."""
    path = _staging_dir(client) / transfers.DOWNLOAD_SUBDIR
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("Download staging directory must not be a symlink.")
    return path


def _staging_path(client: ProxmoxClient, name: str) -> Path:
    """Resolve ``name`` against the staging dir, refusing path traversal.

    Only plain basenames are accepted: no slashes, no ``..``, no absolute
    paths. The resolved target must remain inside the staging directory.
    """
    if not isinstance(name, str) or not name or name in (".", ".."):
        raise ValueError("staging filename must be a non-empty basename")
    if transfers.internal_name(name):
        raise ValueError("staging filename is reserved")
    if "/" in name or "\\" in name or "\x00" in name or name.startswith(".."):
        raise ValueError(
            "staging filename must be a plain basename (no slashes, no '..')"
        )
    base = _staging_dir(client)
    target = base / name
    if target.is_symlink():
        raise ValueError("staging filename must not be a symlink")
    target = target.resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(
            f"staging filename {name!r} resolves outside the transfers directory"
        ) from exc
    return target


def _sha256_file(path: Path, expected: os.stat_result) -> str:
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        if not transfers.same_staged_file(os.fstat(fd), expected):
            raise OSError("Staged file was replaced.")
        remaining = expected.st_size
        while remaining:
            chunk = f.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise OSError("Staged file was truncated.")
            remaining -= len(chunk)
            h.update(chunk)
        actual = os.fstat(fd)
        if actual.st_size != expected.st_size or actual.st_mtime_ns != expected.st_mtime_ns:
            raise OSError("Staged file changed.")
    return h.hexdigest()


# Hard cap for the guest-agent file-read path (matches proxmox_write_file).
_FILE_READ_MAX_BYTES = 1024 * 1024
#: PVE caps agent/file-write ``content`` at 60 KiB, and the content goes
#: base64-encoded (4/3 larger): 45 KiB of raw bytes is what fits.
_FILE_WRITE_MAX_BYTES = 45 * 1024


def _agent_read_bytes(
    client: ProxmoxClient, node: str, vmid: int, path: str,
) -> bytes | dict[str, Any]:
    """Raw bytes of a guest file via agent/file-read, or an error result.

    Reads one byte past the limit so an oversized file is told apart from
    one exactly at it. ``decode=0`` keeps the guest agent's base64 as is:
    PVE's default decodes it server-side and the bytes then come back as
    JSON text, which isn't base64 any more.
    """
    api = f"nodes/{node}/qemu/{vmid}/agent/file-read"
    count = _FILE_READ_MAX_BYTES + 1
    result = client.get(node, api, file=path, count=count, decode=0)
    legacy = False
    if isinstance(result, dict) and "400" in str(result.get("error", "")) and any(
        name in str(result["error"]) for name in ("decode", "count")
    ):
        # PVE before the `decode` parameter: content arrives decoded, one
        # JSON code point per byte. `count` may be just as new, so it is left
        # out too; the caller's length check still enforces the limit.
        result = client.get(node, api, file=path)
        legacy = True
    if isinstance(result, dict) and "error" in result:
        return {"status": "error", "error": result["error"]}
    if not guest_matches(result, node, "qemu", vmid) or not isinstance(result.get("content"), str):
        return {"status": "error", "error": "Unexpected guest file-read response."}
    declared = result.get("bytes-read")
    if declared is not None and (type(declared) is not int or declared < 0):
        return {"status": "error", "error": "Invalid guest file byte count."}
    # pve may append a separately padded base64 chunk for the extra byte
    if result.get("truncated") or (declared is not None and declared > _FILE_READ_MAX_BYTES):
        return {
            "status": "error",
            "error": "Incomplete file or over the 1 MiB read limit. Use proxmox_download_file.",
        }
    try:
        if legacy:
            data = result["content"].encode("latin-1")
        else:
            data = base64.b64decode(result["content"], validate=True)
    except ValueError:
        return {"status": "error", "error": "Failed to decode guest file content."}
    if declared is not None and declared != len(data):
        return {"status": "error", "error": "The file size differs from the guest's byte count."}
    return data


def _agent_pid(data: Any, node: str, vmid: int) -> int | None:
    pid = data.get("pid") if guest_matches(data, node, "qemu", vmid) else None
    return pid if type(pid) is int and pid > 0 else None


def _agent_exited(data: Any, node: str, vmid: int, pid: int | None) -> bool | None:
    if pid is None or not guest_matches(data, node, "qemu", vmid):
        return None
    if "pid" in data and (type(data["pid"]) is not int or data["pid"] != pid):
        return None
    exited = data.get("exited")
    return bool(exited) if type(exited) in (bool, int) and exited in (0, 1) else None


def _qemu_file_size(client: ProxmoxClient, node: str, vmid: int, path: str) -> int | None:
    """Best-effort size (bytes) of ``path`` inside a QEMU VM via the guest agent.

    Returns ``None`` when the size can't be determined (no ``stat`` in the
    guest, agent error, slow exec). Callers use this to reject oversized
    reads *before* pulling the whole file into memory; ``None`` means
    "couldn't check" so the caller falls back to its post-read guard rather
    than blocking a legitimate read.
    """
    start = client.post(
        node, f"nodes/{node}/qemu/{vmid}/agent/exec",
        command=["stat", "-c", "%s", "--", path],
    )
    pid = _agent_pid(start, node, vmid)
    if pid is None:
        return None
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = client.get(
            node, f"nodes/{node}/qemu/{vmid}/agent/exec-status", pid=pid,
        )
        exited = _agent_exited(status, node, vmid, pid)
        if exited is None:
            return None
        if exited:
            if type(status.get("exitcode")) is not int or status["exitcode"] != 0 or "signal" in status:
                return None
            try:
                out, clipped = _agent_stream(status, "out")
                size = int(out.strip())
                return size if not clipped and size >= 0 else None
            except ValueError:
                return None
        time.sleep(0.5)
    return None


class _LocalTargetRefused(Exception):
    """A proxmox_fetch_url hop pointed at the BeaconMCP host or link-local."""


def _is_local_address(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    return _is_host_address(ip)


def _is_host_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if ``ip`` is assigned to one of this machine's interfaces.

    A UDP ``bind`` only succeeds on an address the host owns (``EADDRNOTAVAIL``
    otherwise), so this covers every interface without a list to maintain.
    Nothing is sent and the socket is always closed.
    """
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.bind((str(ip), 0))
        return True
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            return False
        raise _LocalTargetRefused("Could not verify whether the target address is local.") from None
    finally:
        sock.close()


async def _host_addresses(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


async def _refuse_local_target(request: httpx.Request) -> None:
    """httpx request hook: refuse loopback / link-local targets on every hop.

    Keeps proxmox_fetch_url from reading services that only listen on the
    BeaconMCP host (its own /metrics, the Proxmox API on 127.0.0.1) or a
    cloud metadata endpoint into a guest. This early check gives a clear
    error before any connection; the one that holds is
    :class:`_GuardedNetworkBackend`, which connects to the very address it
    checked (a DNS answer that changes between two lookups can't slip a
    loopback address past it).
    """
    host = request.url.host
    try:
        ipaddress.ip_address(host)
        addrs = [host]  # IP literal, nothing to resolve
    except ValueError:
        try:
            addrs = await _host_addresses(host)
        except OSError:
            return  # unresolvable: the request fails on its own
    local = next((a for a in addrs if _is_local_address(a)), None)
    if local is not None:
        raise _LocalTargetRefused(
            f"Refusing to fetch from {host} ({local}): loopback, link-local and "
            "host-owned addresses are not allowed."
        )


class _GuardedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Resolve once, refuse local addresses, connect to the checked IP.

    TLS still verifies against the URL's hostname: httpcore takes the SNI
    and certificate name from the request origin, not from this address.
    Resolution failures fail closed.
    """

    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            ipaddress.ip_address(host)
            addrs = [host]
        except ValueError:
            try:
                addrs = await _host_addresses(host)
            except OSError as e:
                raise httpcore.ConnectError(f"cannot resolve {host}: {e}") from e
        if not addrs:
            raise httpcore.ConnectError(f"cannot resolve {host}")
        local = next((a for a in addrs if _is_local_address(a)), None)
        if local is not None:
            raise _LocalTargetRefused(
                f"Refusing to fetch from {host} ({local}): loopback, link-local and "
                "host-owned addresses are not allowed."
            )
        # Every address was checked above, so trying them in turn keeps the
        # guarantee: an unreachable AAAA on an IPv4-only host must not end it.
        last: Exception | None = None
        for addr in addrs:
            try:
                return await self._inner.connect_tcp(
                    addr, port, timeout=timeout,
                    local_address=local_address, socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as e:
                last = e
        raise httpcore.ConnectError(f"cannot connect to {host}: {last}") from last

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _fetch_transport() -> httpx.AsyncBaseTransport:
    """Transport for proxmox_fetch_url: every connection goes through the guard.

    Passing a transport also turns off HTTP(S)_PROXY from the environment:
    a proxy would resolve the name itself, out of the guard's reach.
    """
    transport = httpx.AsyncHTTPTransport()
    # httpx has no public hook for the network backend; `_pool` is the pool
    # every request goes through (checked against httpx 0.28.1 / httpcore
    # 1.0.9, and pinned by test_upload_links' rebinding test).
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=httpx.create_ssl_context(),
        network_backend=_GuardedNetworkBackend(),
    )
    return transport


async def _fetch_to_file(
    url: httpx.URL, fh: BinaryIO, limit: int, timeout: int,
) -> dict[str, Any] | None:
    async with asyncio.timeout(timeout), httpx.AsyncClient(
        follow_redirects=False, timeout=timeout, headers={"Accept-Encoding": "identity"},
        event_hooks={"request": [_refuse_local_target]}, transport=_fetch_transport(),
    ) as http:
        for _ in range(http.max_redirects + 1):
            if url.scheme not in ("http", "https") or not url.host:
                return {"status": "error", "error": "Unsupported redirect target."}
            async with http.stream("GET", url) as response:
                if response.next_request is not None:
                    # automatic redirects buffer the entire intermediate body
                    url = response.next_request.url
                    continue
                if response.status_code != 200:
                    return {"status": "error", "error": f"File request returned HTTP {response.status_code}."}
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    return {"status": "error", "error": "Request an uncompressed HTTP response from the file server."}
                declared = response.headers.get("content-length")
                if declared is not None:
                    if not re.fullmatch(r"[0-9]{1,20}", declared):
                        return {"status": "error", "error": "Invalid remote Content-Length."}
                    if int(declared) > limit:
                        return {"status": "error", "error": f"Remote file exceeds the {limit} byte transfer cap."}

                received = 0
                async for chunk in response.aiter_bytes(chunk_size=256 * 1024):
                    received += len(chunk)
                    if received > limit:
                        return {"status": "error", "error": f"Download exceeded the {limit} byte transfer cap."}
                    await anyio.to_thread.run_sync(fh.write, chunk)
                if declared is not None and received != int(declared):
                    return {"status": "error", "error": "Download size differs from the remote Content-Length."}
                return None
    return {"status": "error", "error": "Too many HTTP redirects."}


def _checksum_from(sum_res: dict[str, Any]) -> tuple[str | None, str | None]:
    code = sum_res.get("exit_code")
    if code == 127:
        return None, None
    if code != 0:
        return None, "Checksum check failed. Check guest file access and SSH connectivity."
    output = sum_res.get("stdout")
    fields = output.split(maxsplit=1) if isinstance(output, str) else []
    # gnu sha256sum prefixes a backslash for escaped filenames
    digest = fields[0].removeprefix("\\") if fields else ""
    if not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        return None, "Checksum check returned no valid SHA-256 digest."
    return digest.lower(), None


async def _push_staged(
    client: ProxmoxClient,
    ssh_client: Any,
    node: str,
    vmid: int,
    local_path: Path,
    dest: str,
    verify_checksum: bool = True,
    *,
    expected_type: str | None = None,
    expected: os.stat_result | None = None,
) -> dict[str, Any]:
    try:
        async with asyncio.timeout(_PUSH_TIMEOUT):
            return await _send_staged(
                client, ssh_client, node, vmid, local_path, dest, verify_checksum, expected_type, expected,
            )
    except TimeoutError:
        return {
            "status": "error", "timeout": True,
            "error": "Upload timed out. Remote completion is unconfirmed.",
        }
    except OSError:
        return {"status": "error", "error": "Unable to read the original staged file."}


async def _send_staged(
    client: ProxmoxClient, ssh_client: Any, node: str, vmid: int,
    local_path: Path, dest: str, verify_checksum: bool,
    expected_type: str | None, expected: os.stat_result | None,
) -> dict[str, Any]:
    if not ssh_client:
        return {"status": "error", "error": "Large-file transfer requires SSH."}
    if not isinstance(dest, str) or not dest.startswith("/") or "\x00" in dest:
        return {"status": "error", "error": "`dest` must be an absolute path inside the guest."}
    owner = session_owner()
    info = local_path.lstat()
    if not stat.S_ISREG(info.st_mode) or (expected is not None and (
        not os.path.samestat(info, expected) or info.st_size != expected.st_size
        or info.st_mtime_ns != expected.st_mtime_ns
    )):
        return {"status": "error", "error": "Staged file changed before upload."}
    if info.st_size > client._config.server.transfers_max_mb * 1024 * 1024:
        return {"status": "error", "error": "The staged file exceeds transfers_max_mb."}
    vm_type, err = await _running_guest(client, node, vmid)
    if err is not None:
        return err
    if expected_type and expected_type != vm_type:
        return {"status": "error", "error": "The target guest type has changed.", "guest_status": "changed"}

    container = vm_type == "lxc"
    host = node if container else str(vmid)
    started = time.monotonic()
    if not container:
        try:
            ssh_client.resolve(host)
        except Exception:
            return {
                "status": "error",
                "error": f"VM {vmid} needs a unique SSH declaration. Check ssh.hosts[] or ssh.vmid_to_ip.",
            }
        check = await ssh_client.exec_command(host, f"test -d {shlex.quote(dest)}", timeout=30)
        if check.get("exit_code") == 0:
            return {"status": "error", "error": "The destination is a directory. Give the full file path."}
        if check.get("exit_code") != 1:
            return {"status": "error", "error": "Could not verify the VM destination. Check SSH connectivity."}

    local_sha = await asyncio.to_thread(_sha256_file, local_path, info) if verify_checksum else None
    if session_owner() != owner:
        raise PermissionError("The request identity changed before upload.")
    remote = ssh_client.staging_file(node) if container else nullcontext(dest)
    try:
        async with remote as remote_path:
            await ssh_client.sftp_put(host, str(local_path), remote_path, expected=info)
            if container:
                push = await ssh_client.exec_command(
                    node, f"pct push {vmid} {shlex.quote(remote_path)} {shlex.quote(dest)}", timeout=600,
                )
                if push.get("exit_code") != 0:
                    # the upload link holder can see this response
                    detail = str(push.get("stderr") or "").lower()
                    if "no such directory" in detail or "no such file or directory" in detail:
                        reason = "no such directory or file. Check the destination path."
                    elif "permission denied" in detail:
                        reason = "permission denied. Check the destination permissions."
                    else:
                        reason = "check the guest destination and the node logs."
                    return {"status": "error", "error": f"pct push failed: {reason}"}
    except TimeoutError:
        raise
    except Exception:
        return {"status": "error", "error": "SFTP upload failed. Remote completion is unconfirmed."}

    remote_sha = None
    if verify_checksum:
        prefix = f"pct exec {vmid} -- " if container else ""
        sum_res = await ssh_client.exec_command(
            host, f"{prefix}sha256sum {shlex.quote(dest)}", timeout=300,
        )
        remote_sha, sum_err = _checksum_from(sum_res)
        if sum_err:
            return {"status": "error", "error": sum_err, "bytes": info.st_size}
        if remote_sha and remote_sha != local_sha:
            return {"status": "error", "error": "Checksum mismatch after upload.", "bytes": info.st_size}

    result: dict[str, Any] = {
        "status": "success", "vmid": vmid, "node": node, "dest": dest,
        "bytes": info.st_size, "sha256": local_sha,
        "duration_s": round(time.monotonic() - started, 2),
        "transport": "sftp+pct_push" if container else "sftp",
        "checksum_verified": remote_sha is not None,
    }
    if verify_checksum and remote_sha is None:
        result["warning"] = "sha256sum unavailable in guest. Checksum verification was skipped."
    return result


def register_system_tools(mcp: MCPServer, client: ProxmoxClient, ssh_client: Any = None) -> None:
    """Register Proxmox system administration and command execution tools."""

    async def _push_for_link(
        node: str, vmid: int, local_path: Path, dest: str, verify_checksum: bool,
        *, expected_type: str | None = None, expected: os.stat_result | None = None,
    ) -> dict[str, Any]:
        return await _push_staged(
            client, ssh_client, node, vmid, local_path, dest, verify_checksum,
            expected_type=expected_type, expected=expected,
        )

    mint_lock = asyncio.Lock()
    transfers.install_access_log_redaction()

    # The upload-link HTTP route lives outside MCP; hand it the push path.
    transfers.register_pusher(_push_for_link if ssh_client else None)

    # Download links live in memory only: files staged for a previous
    # process can no longer be reached by any token, so drop them.
    try:
        transfers.sweep_orphan_downloads(
            Path(client._config.server.transfers_dir).expanduser()
        )
    except Exception:  # noqa: BLE001 -- a bad staging path must not stop startup
        pass

    @mcp.tool()
    async def proxmox_read_file(node: str, vmid: int, path: str, binary: bool = False) -> dict[str, Any]:
        """Read up to 1 MiB from a VM using the QEMU Guest Agent.

        For containers use proxmox_download_file or proxmox_download_link over SSH.
        """
        # Every Proxmox call below is a blocking proxmoxer request (5 s timeout,
        # retried). This tool is async, so server._metric_tool runs it on the
        # event loop as-is: each call must go through an executor or one slow
        # node freezes every other request, /health included.
        loop = asyncio.get_running_loop()
        vm_type, err = await _running_guest(client, node, vmid, verb=None)
        if err is not None:
            return err
            
        if vm_type == "qemu":
            # Pre-flight: refuse oversized files before the guest agent pulls
            # the whole thing into memory. Best-effort -- if the guest has no
            # `stat` we fall through to the post-read guard below.
            size = await loop.run_in_executor(
                None, _qemu_file_size, client, node, vmid, path,
            )
            if size is not None and size > _FILE_READ_MAX_BYTES:
                return {
                    "status": "error",
                    "error": (
                        f"File is {size} bytes, over the 1MB guest-agent read "
                        "limit. Use proxmox_download_file for large files."
                    ),
                }
            data = await loop.run_in_executor(
                None, _agent_read_bytes, client, node, vmid, path,
            )
            if isinstance(data, dict):
                return data
            if len(data) > _FILE_READ_MAX_BYTES:
                return {
                    "status": "error",
                    "error": "File exceeds the 1MB guest-agent read limit. Use proxmox_download_file for large files.",
                }
            if binary:
                return {
                    "status": "success", "vmid": vmid, "node": node, "path": path,
                    "content_base64": base64.b64encode(data).decode("ascii"),
                }
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                return {"status": "error", "error": "Binary data detected. Pass binary=True to retrieve as base64."}
            return {"status": "success", "vmid": vmid, "node": node, "path": path, "content": content}
        
        return {"status": "error", "error": "For LXC files, use proxmox_download_file or proxmox_download_link over SSH."}

    @mcp.tool()
    async def proxmox_write_file(node: str, vmid: int, path: str, content: str) -> dict[str, Any]:
        """Write up to 45 KiB of UTF-8 text to a VM using the QEMU Guest Agent.

        For containers use proxmox_upload_file or proxmox_upload_link over SSH.
        """
        # Blocking proxmoxer calls go through the executor (see proxmox_read_file).
        loop = asyncio.get_running_loop()
        vm_type, err = await _running_guest(client, node, vmid, verb=None)
        if err is not None:
            return err
            
        raw = content.encode("utf-8")
        if len(raw) > _FILE_WRITE_MAX_BYTES:
            return {
                "status": "error",
                "error": (
                    f"Content is {len(raw)} bytes, over the {_FILE_WRITE_MAX_BYTES} byte "
                    "guest-agent write limit. Use proxmox_upload_link or proxmox_upload_file."
                ),
            }

        if vm_type == "qemu":
            # encode=0: the content is already base64. With PVE's default
            # (encode=1) it would be encoded a second time and the guest
            # would get the base64 text instead of the file.
            encoded = base64.b64encode(raw).decode("ascii")
            result = await loop.run_in_executor(
                None,
                lambda: client.post(
                    node, f"nodes/{node}/qemu/{vmid}/agent/file-write",
                    file=path, content=encoded, encode=0,
                ),
            )
            if isinstance(result, dict) and "error" in result:
                return {"status": "error", "error": result["error"]}
            if result is not None and result != {}:
                return {"status": "error", "error": "Unexpected guest response. File write is unconfirmed."}
            return {"status": "success", "vmid": vmid, "node": node, "path": path, "action": "file_write"}
            
        return {"status": "error", "error": "For LXC files, use proxmox_upload_file or proxmox_upload_link over SSH."}

    @mcp.tool()
    async def proxmox_upload_file(
        node: str,
        vmid: int,
        source: str,
        dest: str,
        verify_checksum: bool = True,
    ) -> dict[str, Any]:
        """Upload a large file from the BeaconMCP staging dir into a VM/CT.

        ``source`` must be a plain basename in this client's staging directory.
        Use ``proxmox_list_transfers`` to find the directory and available files.
        Local stdio uses ``server.transfers_dir`` directly.
        ``dest`` is an absolute path inside the guest. Capped by
        ``server.transfers_max_mb`` (default 500 MB).

        - **LXC**: SFTP-streams to ``/tmp/`` on the Proxmox node, then
          ``pct push <vmid>`` into the container, and cleans up.
        - **VM**: SFTP-streams directly into the VM. The VM must be
          declared under ``ssh.hosts[]`` by VMID or with a unique address
          matching ``ssh.vmid_to_ip``. For VMs without SSH, fall back to
          ``proxmox_write_file`` (45 KiB cap).

        When ``verify_checksum=True``, computes a SHA-256 locally and
        re-checks it inside the guest after transfer. If the guest lacks
        ``sha256sum`` (e.g. minimal Alpine CTs), the success response
        carries ``checksum_verified=False`` and a ``warning`` field
        rather than silently treating the transfer as verified.
        """
        if not ssh_client:
            return {
                "status": "error",
                "error": "Large-file transfer requires SSH. Add an ssh.hosts[] entry for the Proxmox node (or the VM).",
            }
        try:
            local_path = _staging_path(client, source)
        except ValueError as e:
            return {"status": "error", "error": str(e)}
        if not local_path.is_file():
            return {
                "status": "error",
                "error": (
                    f"Staging file {source!r} not found. Use proxmox_list_transfers "
                    "to check the directory or send the file with proxmox_upload_link."
                ),
            }
        size_bytes = local_path.stat().st_size
        max_bytes = client._config.server.transfers_max_mb * 1024 * 1024
        if size_bytes > max_bytes:
            return {
                "status": "error",
                "error": (
                    f"File size {size_bytes} bytes exceeds the configured "
                    f"transfers_max_mb ({client._config.server.transfers_max_mb} MB)."
                ),
            }
        return await _push_staged(
            client, ssh_client, node, vmid, local_path, dest, verify_checksum,
        )

    async def _pull_to_staging(
        node: str, vmid: int, source: str, local_path: Path, verify_checksum: bool,
        budget: int | None = None, overwrite: bool = False,
        published: dict[Path, os.stat_result] | None = None,
    ) -> dict[str, Any]:
        """Bound the whole pull by ``_PULL_TIMEOUT``.

        ``sftp_get`` has no timeout of its own: a frozen peer would hold the
        mint lock (and a client slot) for good. On expiry the inner call is
        cancelled, so its ``finally`` blocks remove the ``.part`` and node copy.
        """
        try:
            return await asyncio.wait_for(
                _pull_to_staging_unbounded(
                    node, vmid, source, local_path, verify_checksum, budget, overwrite, published,
                ),
                _PULL_TIMEOUT,
            )
        except asyncio.TimeoutError:
            return {
                "status": "error",
                "error": (
                    f"Transfer of {source!r} from VM/CT {vmid} timed out after "
                    f"{_PULL_TIMEOUT:g} s. Remote cleanup is best effort."
                ),
            }
        except PermissionError:
            raise
        except OSError:
            return {
                "status": "error",
                "error": "Could not stage the download. Check staging filesystem support and available space.",
            }

    def _download_checksum(source: str, max_bytes: int) -> str:
        # report read errors outside the hash stream on shells without pipefail
        script = (
            'command -v sha256sum >/dev/null || exit 127; '
            'exec 3>&1; { head -c "$1" -- "$2" || echo read-error >&3; } | sha256sum'
        )
        return shlex.join(["sh", "-c", script, "sh", str(max_bytes + 1), source])

    async def _pull_to_staging_unbounded(
        node: str, vmid: int, source: str, local_path: Path, verify_checksum: bool,
        budget: int | None = None, overwrite: bool = False,
        published: dict[Path, os.stat_result] | None = None,
    ) -> dict[str, Any]:
        """Pull ``source`` out of a guest into ``local_path`` (the staging dir).

        Shared by ``proxmox_download_file`` and ``proxmox_download_link`` so
        both go through the same size cap, ``.part`` rename and checksum code.
        ``budget`` lowers the cap below ``transfers_max_mb`` (what the pending
        download links have not already staged); the check stays before any
        data moves.
        """
        owner = session_owner()
        vm_type, err = await _running_guest(client, node, vmid, verb="pulled from")
        if err is not None:
            return err
        cap_mb = client._config.server.transfers_max_mb
        cap_bytes = cap_mb * 1024 * 1024
        max_bytes = cap_bytes if budget is None else max(0, min(cap_bytes, budget))
        started = time.monotonic()

        def too_big(src_size: int | None = None) -> str:
            # src_size None: the copy itself hit the cap, so the source grew
            # (or was swapped) after the pre-flight stat and its size is unknown.
            head = (
                f"Source size {src_size} bytes exceeds" if src_size is not None
                else (
                    f"Source {source!r} grew past {max_bytes} bytes while it was "
                    f"being copied, which exceeds"
                )
            )
            if max_bytes < cap_bytes:
                return (
                    f"{head} the {max_bytes} bytes still "
                    f"free: pending download links already hold staged files and "
                    f"transfers_max_mb ({cap_mb} MB) counts them all."
                )
            return (
                f"{head} the configured "
                f"transfers_max_mb ({cap_mb} MB)."
            )

        container = vm_type == "lxc"
        host = node if container else str(vmid)
        prefix = f"pct exec {vmid} -- " if container else ""
        if not container:
            try:
                ssh_client.resolve(host)
            except Exception:
                return {
                    "status": "error",
                    "error": f"VM {vmid} needs a unique SSH declaration. Check ssh.hosts[] or ssh.vmid_to_ip.",
                }

        size_res = await ssh_client.exec_command(
            host, f"{prefix}stat -L -c {shlex.quote(_STAT_FORMAT)} {shlex.quote(source)}", timeout=60,
        )
        if size_res.get("exit_code") != 0:
            return {"status": "error", "error": f"Could not stat {source!r} in VM/CT {vmid}."}
        src_size, stat_err = _check_source_stat(size_res.get("stdout"), source)
        if stat_err:
            return {"status": "error", "error": stat_err}
        if src_size > max_bytes:
            return {"status": "error", "error": too_big(src_size)}

        remote_sha = None
        if verify_checksum:
            sum_res = await ssh_client.exec_command(
                host, prefix + _download_checksum(source, max_bytes), timeout=300,
            )
            remote_sha, sum_err = _checksum_from(sum_res)
            if sum_err:
                return {"status": "error", "error": sum_err}

        part_name = (
            local_path.name + ".part" if local_path.parent.name == transfers.DOWNLOAD_SUBDIR
            else f".stage-{uuid.uuid4().hex}.part"
        )
        tmp_path = local_path.with_name(part_name)
        owned = None
        try:
            remote = ssh_client.staging_file(node) if container else nullcontext(source)
            try:
                async with remote as remote_path:
                    if container:
                        # cap the node copy even if the guest file grew after stat
                        pull_res = await ssh_client.exec_command(
                            node,
                            f"umask 077 && set -C && {prefix}head -c {max_bytes + 1} -- {shlex.quote(source)}"
                            f" > {shlex.quote(remote_path)}",
                            timeout=600,
                        )
                        if pull_res.get("exit_code") != 0:
                            return {"status": "error", "error": f"Copy out of CT {vmid} failed."}
                        node_stat = await ssh_client.exec_command(
                            node, f"stat -c %s {shlex.quote(remote_path)}", timeout=60,
                        )
                        try:
                            node_size = int(node_stat.get("stdout", ""))
                        except (TypeError, ValueError):
                            node_size = -1
                        if node_stat.get("exit_code") != 0 or node_size < 0:
                            return {"status": "error", "error": f"Could not stat the copy on node {node!r}."}
                        if node_size > max_bytes:
                            return {"status": "error", "error": too_big()}
                        if node_size != src_size:
                            return {"status": "error", "error": "Guest file size changed during the node copy."}

                    fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    try:
                        owned = os.fstat(fd)
                    finally:
                        os.close(fd)
                    await ssh_client.sftp_get(
                        host, remote_path, str(tmp_path), max_bytes=max_bytes, expected=owned,
                    )
            except SFTPTooLarge:
                return {"status": "error", "error": too_big()}
            except TimeoutError:
                raise
            except Exception:
                return {"status": "error", "error": f"Could not stage the download over SFTP from {host!r}."}

            copied = tmp_path.lstat()
            if not transfers.same_staged_file(copied, owned):
                return {"status": "error", "error": "Staging file changed before publication."}
            if copied.st_size > max_bytes:
                return {"status": "error", "error": too_big()}
            if copied.st_size != src_size:
                return {"status": "error", "error": "Copy size differs from the guest file. Retry with a stable source."}
            local_sha = await asyncio.to_thread(_sha256_file, tmp_path, copied) if verify_checksum else None
            if remote_sha and local_sha != remote_sha:
                return {
                    "status": "error", "error": "Checksum mismatch after download.",
                    "bytes": copied.st_size,
                }
            if session_owner() != owner:
                raise PermissionError("The request identity changed while staging the file.")
            actual = tmp_path.lstat()
            if not transfers.same_staged_file(actual, copied) or copied.st_mtime_ns != actual.st_mtime_ns:
                return {"status": "error", "error": "Staging file changed before publication."}
            try:
                _publish_staged(tmp_path, local_path, overwrite)
            except FileExistsError:
                return {"status": "error", "error": "Staging destination already exists."}
            owned = None
            if published is not None:
                published[local_path] = copied
        finally:
            if owned is not None:
                transfers.unlink_owned(tmp_path, owned)

        result: dict[str, Any] = {
            "status": "success", "vmid": vmid, "node": node, "vm_type": vm_type,
            "source": source, "staged_path": str(local_path),
            "bytes": copied.st_size, "sha256": local_sha,
            "duration_s": round(time.monotonic() - started, 2),
            "transport": "pct_exec+sftp" if container else "sftp",
            "checksum_verified": remote_sha is not None,
        }
        if verify_checksum and remote_sha is None:
            result["warning"] = "sha256sum unavailable in guest. Checksum verification was skipped."
        return result

    @mcp.tool()
    async def proxmox_download_file(
        node: str,
        vmid: int,
        source: str,
        dest: str,
        verify_checksum: bool = True,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Download a large file from a VM/CT into the BeaconMCP staging dir.

        ``source`` is an absolute path inside the guest. ``dest`` is a plain
        basename in this client's staging directory (see
        ``proxmox_list_transfers``). Local stdio uses ``server.transfers_dir``
        directly. Capped by
        ``server.transfers_max_mb`` (default 500 MB) — oversized sources
        are rejected before any data is moved.

        Set ``overwrite=True`` to replace an existing file in the staging
        directory. Without it, the tool refuses to clobber existing files.
        BeaconMCP stages the data in a private temporary file and publishes
        it atomically at ``dest`` after the transfer and requested checks.

        When ``verify_checksum=True`` but the guest lacks ``sha256sum``,
        the success response carries ``checksum_verified=False`` and a
        ``warning`` field rather than silently treating the transfer as
        verified.

        - **LXC**: ``pct exec <vmid> -- head -c`` (cut at the size cap) to
          ``/tmp/`` on the Proxmox node, then SFTP-streams it back to the
          staging dir, and cleans up.
        - **VM**: SFTP-streams directly from the VM. Requires the VM to be
          SSH-reachable (see ``proxmox_upload_file`` for details).
        """
        if not ssh_client:
            return {
                "status": "error",
                "error": "Large-file transfer requires SSH. Add an ssh.hosts[] entry for the Proxmox node (or the VM).",
            }
        try:
            try:
                local_path = _staging_path(client, dest)
            except ValueError as e:
                return {"status": "error", "error": str(e)}
            if local_path.exists() and not overwrite:
                return {
                    "status": "error",
                    "error": (
                        f"Staging file {dest!r} already exists. "
                        "Pass overwrite=True to replace it."
                    ),
                }
            if not isinstance(source, str) or not source.startswith("/") or "\x00" in source:
                return {"status": "error", "error": "`source` must be an absolute path inside the guest."}

            return await _pull_to_staging(node, vmid, source, local_path, verify_checksum, overwrite=overwrite)
        except PermissionError:
            # session_owner() raises PermissionError for an invalid identity.
            raise
        except OSError:
            return {
                "status": "error",
                "error": "Could not stage the download. Check staging filesystem support and available space.",
            }

    @mcp.tool()
    def proxmox_list_transfers() -> dict[str, Any]:
        """List files currently in the BeaconMCP staging directory.

        Returns each file's basename, size in bytes, and last-modified epoch.
        Use this to discover which ``source`` names are available for
        ``proxmox_upload_file``, or to confirm a ``proxmox_download_file``
        landed.
        """
        base = _staging_dir(client)
        entries: list[dict[str, Any]] = []
        for entry in sorted(base.iterdir()):
            if transfers.internal_name(entry.name):
                continue
            try:
                info = entry.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            entries.append({
                "name": entry.name,
                "bytes": info.st_size,
                "modified": int(info.st_mtime),
            })
        return {
            "transfers_dir": str(base),
            "max_mb": client._config.server.transfers_max_mb,
            "files": entries,
            "total": len(entries),
        }

    @mcp.tool()
    def proxmox_delete_transfer(name: str) -> dict[str, Any]:
        """Delete a file from the BeaconMCP staging directory.

        ``name`` must be a plain basename (no slashes). Use
        ``proxmox_list_transfers`` to see available files.
        """
        try:
            target = _staging_path(client, name)
        except ValueError as e:
            return {"status": "error", "error": str(e)}
        if not target.is_file():
            return {"status": "error", "error": f"File {name!r} not found in staging directory."}
        size = target.stat().st_size
        target.unlink()
        return {"status": "success", "deleted": name, "freed_bytes": size}

    @mcp.tool()
    async def proxmox_upload_link(
        node: str = "",
        vmid: int = 0,
        dest: str = "",
        expires_in: int = transfers.DEFAULT_TTL,
        verify_checksum: bool = True,
        link_id: str = "",
    ) -> dict[str, Any]:
        """Mint a one-shot HTTP link that writes the uploaded bytes into a VM/CT.

        Use this to send a file you hold locally (any size up to
        ``server.transfers_max_mb``, binary included) without base64-ing it
        into a tool call. Two call patterns:

        - **Mint**: pass ``node``, ``vmid`` and ``dest`` (absolute path inside
          the guest). Returns ``url``; send the raw file to it with
          ``curl -T <file> <url>`` (PUT; POST with ``--data-binary @<file>``
          works too). The server stages the bytes, pushes them into the guest
          like ``proxmox_upload_file`` (SHA-256 checked by default) and
          answers with the transfer result.
        - **Status**: pass ``link_id`` only. Returns the link's state
          (pending, uploading, success, error, expired) and, once finished,
          the transfer result. Useful when the HTTP reply got lost.

        The link works once, expires after ``expires_in`` seconds (60-3600,
        default 600), and dies on server restart. Anyone holding the URL can
        use it until then, so treat it like a password. Behind Cloudflare, a
        request body is capped at 100 MB on the free plan.
        """
        store = transfers.get_store()
        if link_id:
            link = store.get(link_id)
            if link is None:
                return {"status": "error", "error": f"No upload link with link_id {link_id!r}."}
            return link.public()

        if not ssh_client:
            return {
                "status": "error",
                "error": "Large-file transfer requires SSH. Add an ssh.hosts[] entry for the Proxmox node (or the VM).",
            }
        if not node or not vmid:
            return {"status": "error", "error": "`node` and `vmid` are required to mint a link."}
        if not isinstance(dest, str) or not dest.startswith("/") or "\x00" in dest:
            return {"status": "error", "error": "`dest` must be an absolute path inside the guest."}
        vm_type, err = await _running_guest(client, node, vmid)
        if err is not None:
            return err

        max_bytes = client._config.server.transfers_max_mb * 1024 * 1024
        try:
            link = store.issue(
                node=node, vmid=vmid, dest=dest, max_bytes=max_bytes,
                staging_dir=_staging_dir(client),
                verify_checksum=verify_checksum, ttl=expires_in, vm_type=vm_type, pusher=_push_for_link,
            )
        except RuntimeError as e:
            return {"status": "error", "error": str(e)}

        path = f"{transfers.UPLOAD_PATH_PREFIX}{link.token}"
        base = transfers.public_base_url(client._config.features.dashboard.public_url)
        url = f"{base}{path}" if base else path
        result: dict[str, Any] = {
            "status": "success",
            "link_id": link.link_id,
            "url": url,
            "method": "PUT",
            "curl": f"curl -sS -T <file> '{url}'",
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "dest": dest,
            "max_bytes": max_bytes,
            "expires_at": int(link.expires_at),
        }
        if not base:
            result["warning"] = (
                "Public URL unknown: prefix `url` with the address this server "
                "is reached at (set features.dashboard.public_url to fix)."
            )
        return result

    @mcp.tool()
    async def proxmox_download_link(
        node: str = "",
        vmid: int = 0,
        source: str = "",
        expires_in: int = transfers.DEFAULT_TTL,
        verify_checksum: bool = True,
        link_id: str = "",
    ) -> dict[str, Any]:
        """Mint a one-shot HTTP link that downloads a file out of a VM/CT.

        Use this to bring a file from a guest back to the machine you work on
        (any size up to ``server.transfers_max_mb``, binary included) without
        base64-ing it through a tool call, e.g. screenshots or logs. Two call
        patterns:

        - **Mint**: pass ``node``, ``vmid`` and ``source`` (absolute path
          inside the guest). The server first pulls the file into its staging
          directory like ``proxmox_download_file`` (SHA-256 checked by
          default), then returns ``url``, ``size``, ``sha256`` and
          ``filename``. Fetch it with ``curl -sS -o <file> <url>`` (GET).
        - **Status**: pass ``link_id`` only. Returns the link's state
          (pending, downloading, success, error, expired) and, once finished,
          the outcome. Useful when the HTTP transfer got cut.

        The link works once (a request that is cut still uses it up), expires
        after ``expires_in`` seconds (60-3600, default 600), and dies on server
        restart. The staged copy is deleted as soon as it was sent or the link
        expired, and pending links share the ``transfers_max_mb`` budget.
        Anyone holding the URL can download the file until it is used or
        expires; treat it like a password.
        """
        store = transfers.get_download_store()
        if link_id:
            link = store.get(link_id)
            if link is None:
                return {"status": "error", "error": f"No download link with link_id {link_id!r}."}
            return link.public()

        if not ssh_client:
            return {
                "status": "error",
                "error": "Large-file transfer requires SSH. Add an ssh.hosts[] entry for the Proxmox node (or the VM).",
            }
        if not node or not vmid:
            return {"status": "error", "error": "`node` and `vmid` are required to mint a link."}
        if not isinstance(source, str) or not source.startswith("/") or "\x00" in source:
            return {"status": "error", "error": "`source` must be an absolute path inside the guest."}

        # One mint at a time: the byte budget is only known once the previous
        # file is staged and issued. Without this, parallel mints would each
        # see the same free budget and fill the disk before any was refused.
        async with mint_lock:
            # Pending links hold their staged files: refuse before moving data
            # when there is no slot or no byte budget left.
            max_total = client._config.server.transfers_max_mb * 1024 * 1024
            try:
                store.check_capacity()
            except RuntimeError as e:
                return {"status": "error", "error": str(e)}
            new_id = transfers.new_link_id()
            staged = _download_dir(client) / transfers.download_staged_name(new_id)
            issued = False
            published: dict[Path, os.stat_result] = {}
            try:
                pulled = await _pull_to_staging(
                    node, vmid, source, staged, verify_checksum,
                    budget=max_total - store.pending_bytes(), published=published,
                )
                if pulled.get("status") != "success":
                    return pulled
                try:
                    link = store.issue(
                        node=node, vmid=vmid, source=source, filename=source,
                        staged_path=staged, size=int(pulled["bytes"]),
                        sha256=pulled.get("sha256"), max_total_bytes=max_total,
                        link_id=new_id, ttl=expires_in, expected=published[staged],
                    )
                except RuntimeError as e:
                    # Refused at the last check: the file is not ours to keep.
                    return {"status": "error", "error": str(e)}
                issued = True
            finally:
                if not issued and staged in published:
                    # The pull owns its partial file; this call only owns a
                    # completed file published by that pull.
                    transfers.unlink_owned(staged, published[staged])

        path = f"{transfers.DOWNLOAD_PATH_PREFIX}{link.token}"
        base = transfers.public_base_url(client._config.features.dashboard.public_url)
        url = f"{base}{path}" if base else path
        result: dict[str, Any] = {
            "status": "success",
            "link_id": link.link_id,
            "url": url,
            "method": "GET",
            "curl": f"curl -sS -o <file> '{url}'",
            "node": node,
            "vmid": vmid,
            "vm_type": pulled["vm_type"],
            "source": source,
            "filename": link.filename,
            "size": link.size,
            "sha256": link.sha256,
            "checksum_verified": pulled.get("checksum_verified", False),
            "expires_at": int(link.expires_at),
        }
        if pulled.get("warning"):
            result["warning"] = pulled["warning"]
        if not base:
            result["warning"] = (
                (result["warning"] + " " if "warning" in result else "")
                + "Public URL unknown: prefix `url` with the address this server "
                "is reached at (set features.dashboard.public_url to fix)."
            )
        return result

    @mcp.tool()
    async def proxmox_fetch_url(
        node: str,
        vmid: int,
        url: str,
        dest: str,
        verify_checksum: bool = True,
        timeout: int = 300,
    ) -> dict[str, Any]:
        """Download ``url`` on the BeaconMCP server and write it into a VM/CT.

        The server fetches the file (http/https with redirects, identity encoding),
        capped by ``server.transfers_max_mb`` and a total HTTP ``timeout`` of 1-1800
        seconds. It stages the file and pushes it to ``dest``
        (absolute path inside the guest) like ``proxmox_upload_file``. Use it
        when the file is reachable by URL, e.g. a release asset or a raw file
        on GitHub. The staged copy is deleted afterwards.

        URLs that resolve to a loopback or link-local address, or to any
        address assigned to the BeaconMCP host itself (cloud metadata
        endpoints, the host's own services on any interface), are refused,
        redirects included. Other private LAN addresses are allowed.
        """
        if not ssh_client:
            return {
                "status": "error",
                "error": "Large-file transfer requires SSH. Add an ssh.hosts[] entry for the Proxmox node (or the VM).",
            }
        try:
            if not urlparse(url).hostname:
                raise ValueError
            source = httpx.URL(url)
            if source.scheme not in ("http", "https") or not source.host:
                raise ValueError
        except (ValueError, httpx.InvalidURL):
            return {"status": "error", "error": "`url` must be a valid http:// or https:// URL."}
        if not isinstance(dest, str) or not dest.startswith("/") or "\x00" in dest:
            return {"status": "error", "error": "`dest` must be an absolute path inside the guest."}
        owner = session_owner()
        vm_type, err = await _running_guest(client, node, vmid)
        if err is not None:
            return err

        max_bytes = client._config.server.transfers_max_mb * 1024 * 1024
        staged = _staging_dir(client) / f"fetch-{uuid.uuid4().hex[:12]}"
        part = staged.with_name(staged.name + ".part")
        owned = None
        published = False
        started = time.monotonic()
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                owned = os.fstat(fd)
                error = await _fetch_to_file(source, fh, max_bytes, min(max(timeout, 1), _FETCH_MAX_TIMEOUT))
                if error:
                    return error
                fh.flush()
                owned = os.fstat(fd)
            if not transfers.same_staged_file(part.lstat(), owned):
                return {"status": "error", "error": "Staged file changed before publication."}
            if session_owner() != owner:
                raise PermissionError("The request identity changed during the download.")
            transfers.publish_noclobber(part, staged)
            published = True
            transfers.unlink_owned(part, owned)
            fetch_s = round(time.monotonic() - started, 2)
            result = await _push_staged(
                client, ssh_client, node, vmid, staged, dest, verify_checksum,
                expected_type=vm_type, expected=owned,
            )
        except (TimeoutError, httpx.TimeoutException):
            return {"status": "error", "error": "HTTP file download timed out."}
        except (httpx.HTTPError, httpx.InvalidURL):
            return {"status": "error", "error": "HTTP file download failed. Check the URL and the file server."}
        except _LocalTargetRefused as exc:
            return {"status": "error", "error": str(exc)}
        except FileExistsError:
            return {"status": "error", "error": "Temporary staging file already exists."}
        except PermissionError:
            raise
        except OSError:
            return {"status": "error", "error": "Could not stage the download."}
        finally:
            if owned is not None:
                transfers.unlink_owned(part, owned)
                if published:
                    transfers.unlink_owned(staged, owned)
        result["source_url"] = transfers.public_source_url(source)
        result["fetch_s"] = fetch_s
        return result

    @mcp.tool()
    def proxmox_storage_status(node: str = "") -> dict[str, Any]:
        """Get storage status across the cluster: usage, type, content types.

        Use to check disk space, storage health, or find available storage.
        Omit 'node' to list storage from all configured nodes.
        """
        nodes = [node] if node else client.configured_nodes
        return {"storage": storage_inventory(client, nodes)}

    @mcp.tool()
    def proxmox_network_config(node: str) -> dict[str, Any]:
        """Get network interface configuration of a Proxmox node."""
        data = client.get(node, f"nodes/{node}/network")
        if isinstance(data, dict) and "error" in data:
            return data
        if not isinstance(data, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("iface"), str) for row in data
        ):
            return {"node": node, "error": "Invalid network interface inventory."}

        interfaces = []
        for iface in data:
            interfaces.append({
                "name": iface.get("iface"),
                "type": iface.get("type"),
                "address": iface.get("address"),
                "netmask": iface.get("netmask"),
                "gateway": iface.get("gateway"),
                "bridge_ports": iface.get("bridge_ports"),
                "active": iface.get("active"),
                "method": iface.get("method"),
                "cidr": iface.get("cidr"),
            })
        return {"node": node, "interfaces": interfaces}

    def _start_async_qemu(session: ExecSession) -> None:
        node, vmid = session.node, session.vmid
        try:
            parts, os_hint = _guest_argv(client, node, vmid, session.command)
            if session_owner() != session.owner:
                raise PermissionError
            result = client.post(node, f"nodes/{node}/qemu/{vmid}/agent/exec", command=parts)
        except _ConflictingGuestOS:
            session.finish("failed", "Inconsistent guest OS report. Command was not sent.")
            return
        except PermissionError:
            session.finish("failed", "Request authorization expired before command dispatch.")
            return
        except Exception:
            session.finish("failed", "Could not start the guest command. Remote completion is unconfirmed.")
            return
        if isinstance(result, dict) and "error" in result:
            error = str(result["error"])
            if os_hint:
                error = f"{error} ({os_hint})"
            session.finish("failed", error)
            return
        pid = _agent_pid(result, node, vmid)
        if pid is None:
            session.finish("failed", "No valid guest PID returned. Remote completion is unconfirmed.")
            return
        session.pid = pid

    def _poll_session(session: ExecSession) -> dict[str, Any]:
        # guest-exec-status reaps a finished process and its output only once
        with session.poll_lock:
            if session.status != "running":
                return session.result()
            data = client.get(
                session.node,
                f"nodes/{session.node}/qemu/{session.vmid}/agent/exec-status",
                pid=session.pid,
            )
            exited = _agent_exited(data, session.node, session.vmid, session.pid)
            if exited:
                try:
                    session.stdout, session.stdout_truncated = _agent_stream(data, "out")
                    session.stderr, session.stderr_truncated = _agent_stream(data, "err")
                except ValueError:
                    session.finish("failed", "The guest returned invalid command output.")
                    return session.result()
                code = data.get("exitcode")
                if "signal" in data:
                    session.finish("failed", "The guest process terminated on a signal or exception.")
                elif type(code) is not int:
                    session.finish("failed", "The guest reported no valid exit code.")
                else:
                    session.exit_code = code
                    if code == 0:
                        session.finish("ok")
                    else:
                        session.finish("failed", f"Guest command exited with status {code}.")
            elif time.monotonic() - session.started_at >= _EXEC_TIMEOUT:
                session.finish("timeout", "Guest command monitoring timed out. Remote completion is unconfirmed.")
            elif exited is None:
                return {
                    "status": "error", "exec_id": session.exec_id,
                    "error": "Guest status unavailable. Retry the poll with this exec_id before running another command.",
                }
            return session.result()

    async def _read_session(session: ExecSession) -> dict[str, Any]:
        try:
            if session_owner() != session.owner:
                return _lost_wait_authorization(session.exec_id)
            result = await asyncio.to_thread(_poll_session, session)
            if session_owner() != session.owner:
                return _lost_wait_authorization(session.exec_id)
            return result
        except PermissionError:
            return _lost_wait_authorization(session.exec_id)

    def _lost_wait_authorization(exec_id: str) -> dict[str, Any]:
        return {
            "status": "error", "exec_id": exec_id,
            "error": (
                "Request authorization expired or was revoked while waiting. "
                "The command may still be running; poll with a valid token for the same client."
            ),
        }

    @mcp.tool()
    async def proxmox_run(
        node: str = "",
        vmid: int = 0,
        command: str = "",
        timeout: int = 60,
        wait: bool = True,
        exec_id: str = "",
    ) -> dict[str, Any]:
        """Run a command inside a VM (QEMU Guest Agent) or container (LXC pct exec).

        LXC requires SSH to the Proxmox node. Both routes work without
        inbound access to the guest.

        ``command`` is a shell command line in both cases: pipes, redirections,
        ``&&`` and quoting work. Linux/Unix VMs and containers run it with
        ``sh -c``; Windows VMs run it with ``cmd.exe /c`` (cmd syntax, not
        PowerShell; double quotes inside the command may not survive).

        Three call patterns:
        - **Sync** (default): pass ``node``, ``vmid``, ``command``. Blocks up to ``timeout`` seconds (max 600).
        - **Async start**: pass ``node``, ``vmid``, ``command``, ``wait=False``. Returns immediately.
        - **Poll existing**: pass ``exec_id`` only. Returns the current status/output for that session.
          Each output stream retains up to 256 KiB. Check ``stdout_truncated`` and ``stderr_truncated``.
        """
        def _format_ssh_result(xid: str, session) -> dict[str, Any]:
            result = session_to_result(xid, session)
            result.pop("host", None)
            return result

        if exec_id:
            with _exec_lock:
                _prune_exec_sessions()
                current = _exec_sessions.get(exec_id)
            if current and current.owner == session_owner():
                return await _read_session(current)
            if ssh_client and not current:
                ssh_session = ssh_client.get_session(exec_id)
                if ssh_session:
                    return _format_ssh_result(exec_id, ssh_session)
            return {"status": "error", "error": f"No command found with exec_id {exec_id!r}."}

        if not command:
            return {"status": "error", "error": "`command` is required when `exec_id` is not provided."}
        if not node or not vmid:
            return {"status": "error", "error": "`node` and `vmid` are required to start a command."}

        vm_type, err = await _running_guest(client, node, vmid, verb=None)
        if err is not None:
            return err

        max_timeout = min(max(timeout, 1), _EXEC_TIMEOUT)
        if vm_type == "lxc":
            if not ssh_client:
                return {"status": "error", "error": "LXC execution requires SSH access to the Proxmox node, but SSH is not configured."}
            try:
                lxc_cmd = f"pct exec {vmid} -- sh -c {shlex.quote(command)}"
                new_id = await ssh_client.exec_command_async(node, lxc_cmd)
            except Exception as exc:
                return {"status": "error", "error": str(exc)}
            if not wait:
                return {"status": "running", "exec_id": new_id, "elapsed_s": 0}
            try:
                ssh_session = await wait_for_session(ssh_client.get_session, new_id, max_timeout)
            except PermissionError:
                return _lost_wait_authorization(new_id)
            if ssh_session.status != "running":
                return _format_ssh_result(new_id, ssh_session)
            elapsed = int(time.time() - ssh_session.started_at)
        else:
            new_id = uuid.uuid4().hex
            session = ExecSession(
                exec_id=new_id, node=node, vmid=vmid,
                vm_type="qemu", command=command, owner=session_owner(),
            )
            if not _reserve_session(session):
                return {"status": "error", "error": "Guest command session limit reached. Wait for a running command to finish."}
            await asyncio.to_thread(_start_async_qemu, session)
            try:
                if session_owner() != session.owner:
                    return _lost_wait_authorization(new_id)
            except PermissionError:
                return _lost_wait_authorization(new_id)
            if session.status == "failed":
                return {"exec_id": new_id, "status": "failed", "error": session.error}
            if not wait:
                return {"status": "running", "exec_id": new_id, "elapsed_s": 0}
            try:
                async with asyncio.timeout(max_timeout):
                    while True:
                        result = await _read_session(session)
                        if result["status"] != "running":
                            return result
                        await asyncio.sleep(1)
            except TimeoutError:
                elapsed = int(time.monotonic() - session.started_at)

        return {
            "status": "running", "exec_id": new_id, "elapsed_s": elapsed,
            "hint": "Command still running. Call proxmox_run(exec_id=...) to poll.",
        }
