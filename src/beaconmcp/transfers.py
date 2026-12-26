"""One-shot transfer links: upload into, or download out of, a VM/CT over plain HTTP.

MCP tool arguments are JSON, so the only way to hand a binary file to a
tool is to base64 it into the call, which caps out long before a real file
does. Instead, ``proxmox_upload_link`` mints a short-lived capability URL
bound to one ``(node, vmid, dest)`` target. Whoever holds the URL streams
the raw bytes to it (``curl -T file <url>``); the server stages them under
``server.transfers_dir`` and pushes them into the guest with the same code
path as ``proxmox_upload_file``.

The token *is* the credential, so the route sits outside the bearer
middleware (like the slug-scoped DCR endpoints). It is 256 bits of
randomness, single-use (consumed as soon as a request presents it), bound
to one target chosen when the link was minted, and expires after a few
minutes. Links live in memory only: a restart voids every pending link.

``proxmox_download_link`` is the mirror image, see the "One-shot download
links" section below.
"""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import logging
import os
import re
import secrets
import stat
import sys
import threading
import time
import unicodedata
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlsplit

import anyio
import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from . import audit
from .ratelimit import client_ip
from .utils import session_owner

#: Path prefix of the upload route. The auth middleware lets it through.
UPLOAD_PATH_PREFIX = "/transfers/upload/"

#: Link lifetime bounds, in seconds.
DEFAULT_TTL = 600
MIN_TTL = 60
MAX_TTL = 3600

#: Pending links are capped so a looping model can't pile them up.
MAX_PENDING_LINKS = 50

#: Finished uploads are kept this long so ``proxmox_upload_link(link_id=...)``
#: can report the outcome when the HTTP reply got lost (proxy timeout, ...).
_RESULT_TTL = 3600

#: Set by the HTTP auth middleware to the externally visible base URL of the
#: in-flight request, so a tool can build an absolute link without a config
#: entry. Only a fallback: ``features.dashboard.public_url`` wins when set.
current_public_base: ContextVar[str | None] = ContextVar(
    "current_public_base", default=None,
)

# links issued by proxmox also bind the guest type and staged file identity
#: Registered by ``register_system_tools`` (it owns the Proxmox + SSH
#: clients); ``None`` when the tools were never registered.
Pusher = Callable[..., Awaitable[dict[str, Any]]]


@dataclass
class UploadLink:
    link_id: str
    token: str = field(repr=False)
    node: str
    vmid: int
    dest: str
    max_bytes: int
    staging_dir: Path
    verify_checksum: bool
    expires_at: float
    created_at: float = field(default_factory=time.time)
    owner: str | None = None
    vm_type: str | None = None
    _pusher: Pusher | None = field(default=None, repr=False)
    status: str = "pending"  # pending -> uploading -> success | error
    result: dict[str, Any] | None = None
    finished_at: float | None = None

    def public(self) -> dict[str, Any]:
        """Status view returned to tools. Never includes the token."""
        out: dict[str, Any] = {
            "link_id": self.link_id,
            "status": self.status,
            "node": self.node,
            "vmid": self.vmid,
            "dest": self.dest,
            "expires_at": int(self.expires_at),
        }
        if self.result is not None:
            out["result"] = self.result
        return out


class UploadLinkStore:
    """In-memory, thread-safe registry of upload links."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_token: dict[str, UploadLink] = {}
        self._by_id: dict[str, UploadLink] = {}

    def _prune(self, now: float) -> None:
        for link_id, link in list(self._by_id.items()):
            if link.status == "pending" and now >= link.expires_at:
                link.status = "expired"
                link.finished_at = now
                self._by_token.pop(link.token, None)
            if (
                link.finished_at is not None
                and now - link.finished_at > _RESULT_TTL
            ):
                del self._by_id[link_id]
                self._by_token.pop(link.token, None)

    def issue(
        self,
        *,
        node: str,
        vmid: int,
        dest: str,
        max_bytes: int,
        staging_dir: Path,
        verify_checksum: bool = True,
        ttl: int = DEFAULT_TTL,
        vm_type: str | None = None,
        pusher: Pusher | None = None,
    ) -> UploadLink:
        ttl = max(MIN_TTL, min(int(ttl), MAX_TTL))
        now = time.time()
        with self._lock:
            self._prune(now)
            pending = sum(1 for link in self._by_id.values() if link.status in ("pending", "uploading"))
            if pending >= MAX_PENDING_LINKS:
                raise RuntimeError(
                    f"Too many pending upload links ({pending}). Use or let "
                    "some expire before minting more."
                )
            link_id = new_link_id()
            if link_id in self._by_id:
                raise RuntimeError("Upload link ID already in use. Try again.")
            link = UploadLink(
                link_id=link_id,
                token=secrets.token_urlsafe(32),
                node=node,
                vmid=vmid,
                dest=dest,
                max_bytes=max_bytes,
                staging_dir=staging_dir,
                verify_checksum=verify_checksum,
                expires_at=now + ttl,
                owner=session_owner(),
                vm_type=vm_type,
                _pusher=pusher if pusher is not None else _pusher,
            )
            self._by_token[link.token] = link
            self._by_id[link.link_id] = link
            return link

    def claim(self, token: str) -> UploadLink | None:
        """Spend ``token``: return its link and mark it in use, at most once."""
        now = time.time()
        with self._lock:
            self._prune(now)
            link = self._by_token.pop(token, None)
            if link is None or link.status != "pending":
                return None
            link.status = "uploading"
            return link

    def finish(self, link: UploadLink, result: dict[str, Any]) -> None:
        with self._lock:
            link.status = "success" if result.get("status") == "success" else "error"
            link.result = result
            link.finished_at = time.time()

    def get(self, link_id: str) -> UploadLink | None:
        with self._lock:
            self._prune(time.time())
            link = self._by_id.get(link_id)
            return link if link is not None and link.owner == session_owner() else None


_store = UploadLinkStore()
_pusher: Pusher | None = None


def get_store() -> UploadLinkStore:
    return _store


def register_pusher(pusher: Pusher | None) -> None:
    global _pusher
    _pusher = pusher


def public_base_url(configured: str | None) -> str | None:
    """Base URL for upload links: the configured public URL, else the request's.

    A loopback request base (the dashboard chat's own MCP session runs over
    127.0.0.1) is no use to whoever uploads, so it counts as unknown.
    """
    configured = (configured or "").strip()
    if configured:
        return configured.rstrip("/")
    base = current_public_base.get()
    if not base or _is_loopback_url(base):
        return None
    return base.rstrip("/")


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def staged_name(link: UploadLink) -> str:
    return f"upload-{link.link_id}"


_INTERNAL_NAME = re.compile(r"(?:upload|fetch)-[0-9a-f]{12}(?:\.part)?|\.stage-[0-9a-f]{32}\.part")


def internal_name(name: str) -> bool:
    # a shared volume may ignore case or trailing dots and spaces
    folded = name.rstrip(" .").casefold()
    return folded in (DOWNLOAD_SUBDIR, CLIENT_SUBDIR) or _INTERNAL_NAME.fullmatch(folded) is not None


def same_staged_file(current: os.stat_result, original: os.stat_result) -> bool:
    # some filesystems reuse the same inode on the next create
    return stat.S_ISREG(current.st_mode) and stat.S_ISREG(original.st_mode) and os.path.samestat(current, original)


def unlink_owned(path: Path, info: os.stat_result) -> None:
    try:
        if same_staged_file(path.lstat(), info):
            path.unlink(missing_ok=True)
    except FileNotFoundError:
        pass


def publish_noclobber(part: Path, dest: Path) -> None:
    """Expose a complete file without replacing an existing destination.

    The caller owns cleanup of the partial path. If the filesystem refuses
    hard links, use the platform's atomic no-replace rename where available.
    A placeholder followed by replace is not equivalent: another writer could
    remove the placeholder and put its own file there before the replace.
    """
    try:
        os.link(part, dest)
    except OSError as exc:
        # Linux can report EPERM for filesystems without hard links.
        if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENOSYS):
            raise
        libc = ctypes.CDLL(None, use_errno=True)
        src, dst = os.fsencode(part), os.fsencode(dest)
        if sys.platform == "linux" and (rename := getattr(libc, "renameat2", None)) is not None:
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rc = rename(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        elif sys.platform == "darwin" and (rename := getattr(libc, "renamex_np", None)) is not None:
            rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            rc = rename(src, dst, 4)  # RENAME_EXCL
        else:
            raise
        if rc != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), str(dest)) from exc


def make_upload_endpoint(trusted_proxies: tuple[str, ...] = ()):
    """Build the ``PUT|POST /transfers/upload/{token}`` Starlette endpoint."""

    async def upload_endpoint(request: Request) -> JSONResponse:
        token = request.path_params.get("token", "")
        store = get_store()
        link = store.claim(token) if token else None
        if link is None:
            return JSONResponse(
                {
                    "status": "error",
                    "error": (
                        "Unknown, expired or already used upload link. "
                        "Mint a new one with proxmox_upload_link."
                    ),
                },
                status_code=404,
            )
        # The link is spent: settle it and audit it whatever happens, a
        # request cancelled by a restart included.
        result, status_code = _error("Upload interrupted (server shutting down)."), 500
        try:
            with anyio.fail_after(1800):
                result, status_code = await _receive_and_push(request, link)
        except TimeoutError:
            result, status_code = _error("Upload timed out; remote completion is unconfirmed."), 504
        except OSError:
            result, status_code = _error("Upload could not be staged or cleaned up."), 500
        finally:
            store.finish(link, result)
            audit.emit(
                "transfer.upload",
                link_id=link.link_id,
                node=link.node,
                vmid=link.vmid,
                dest=link.dest,
                status=result.get("status"),
                bytes=result.get("bytes"),
                ip=client_ip(request, trusted_proxies),
            )
        return JSONResponse(result, status_code=status_code, headers={"cache-control": "no-store"})

    return upload_endpoint


def _error(message: str) -> dict[str, Any]:
    return {"status": "error", "error": message}


async def _receive_and_push(request: Request, link: UploadLink) -> tuple[dict[str, Any], int]:
    """Stream the raw body into the staging dir, then push it into the guest."""
    if request.headers.get("content-type", "").strip().lower().startswith("multipart/form-data"):
        return _error(
            "Send the raw file as the request body (curl -T <file> <url>), "
            "not a multipart form."
        ), 415
    declared = request.headers.get("content-length")
    if declared is not None and not re.fullmatch(r"[0-9]{1,20}", declared):
        return _error("Invalid Content-Length."), 400
    if declared is not None and int(declared) > link.max_bytes:
        return _error(
            f"File is {declared} bytes, over the {link.max_bytes} byte transfer cap."
        ), 413
    if link._pusher is None or link._pusher is not _pusher:
        return _error("This upload target is no longer available. Request a new link."), 503

    link.staging_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    staged = link.staging_dir / staged_name(link)
    part = staged.with_name(staged.name + ".part")
    received = 0
    owned = None
    published = False
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            owned = os.fstat(fd)
            async for chunk in request.stream():
                received += len(chunk)
                if received > link.max_bytes:
                    return _error(
                        f"Upload exceeded the {link.max_bytes} byte transfer cap."
                    ), 413
                await anyio.to_thread.run_sync(fh.write, chunk)
            fh.flush()
            owned = os.fstat(fd)
        if received == 0:
            return _error("Empty request body."), 400
        if declared is not None and int(declared) != received:
            return _error("Upload length does not match Content-Length."), 400
        if received != owned.st_size or not same_staged_file(part.lstat(), owned):
            return _error("Upload staging file changed."), 500
        publish_noclobber(part, staged)
        published = True
        unlink_owned(part, owned)
        if link._pusher is not _pusher:
            return _error("The upload target changed. Request a new link."), 503
        binding = {"expected_type": link.vm_type, "expected": owned} if link.vm_type else {}
        result = await link._pusher(link.node, link.vmid, staged, link.dest, link.verify_checksum, **binding)
    except Exception:
        result = _error("Upload interrupted. Remote completion is unconfirmed.")
    finally:
        if owned is not None:
            unlink_owned(part, owned)
            if published:
                unlink_owned(staged, owned)

    result.setdefault("bytes", received)
    result["link_id"] = link.link_id
    return result, _status_code(result)


def _status_code(result: dict[str, Any]) -> int:
    """HTTP status for a finished transfer.

    Not 502: Cloudflare swaps an origin 502 for its own "error code: 502"
    page, so the uploader would never see why the push failed.
    """
    if result.get("status") == "success":
        return 200
    if result.get("timeout"):
        return 504
    if "guest_status" in result:
        return 409  # target stopped since the link was minted
    return 500


# ---------------------------------------------------------------------------
# One-shot download links (proxmox_download_link)
# ---------------------------------------------------------------------------
#
# The mirror image of the upload link: the file is first pulled out of the
# guest into ``server.transfers_dir`` (same code path as
# ``proxmox_download_file``), then handed to whoever holds a single-use
# ``GET /transfers/download/<token>`` URL. The staged copy is deleted once
# it was sent, when the link expires, or on the next start.

#: Path prefix of the download route. The auth middleware lets it through.
DOWNLOAD_PATH_PREFIX = "/transfers/download/"

#: Exactly the paths the auth middleware may let through without a bearer:
#: one verb, one token of the shape ``secrets.token_urlsafe(32)`` makes. A
#: looser prefix test would silently expose any future route under it.
_LINK_PATH_RE = re.compile(r"/transfers/(upload|download)/[A-Za-z0-9_-]{43}")


def is_link_path(path: str) -> bool:
    """True for ``/transfers/(upload|download)/<43-char token>``, nothing wider."""
    return _LINK_PATH_RE.fullmatch(path) is not None

#: Staged files live in this sub folder of ``server.transfers_dir``. The
#: transit tools only take plain basenames, so they cannot name anything in it.
DOWNLOAD_SUBDIR = ".dlinks"
CLIENT_SUBDIR = ".clients"
_CLIENT_DIR_RE = re.compile(r"^[0-9a-f]{64}$")

#: Staged files are named ``dlink-<link_id>``; nothing else is ever swept.
_STAGED_RE = re.compile(r"^dlink-[0-9a-f]{12}(\.part)?$")

#: A leftover is only an orphan once it is older than any live link can be
#: (a link lives at most MAX_TTL, then a transfer may run as long again),
#: plus a margin. Safe whichever process runs the sweep.
ORPHAN_AGE = 2 * MAX_TTL + 2 * 3600

_SEND_CHUNK = 256 * 1024
_SEND_TIMEOUT = MAX_TTL
_MAX_FILENAME = 200


@dataclass
class DownloadLink:
    link_id: str
    token: str = field(repr=False)
    node: str
    vmid: int
    source: str
    filename: str
    staged_path: Path
    size: int
    sha256: str | None
    expires_at: float
    _file_info: os.stat_result = field(repr=False)
    created_at: float = field(default_factory=time.time)
    owner: str | None = None
    status: str = "pending"  # pending -> downloading -> success | error | expired
    result: dict[str, Any] | None = None
    finished_at: float | None = None
    _timer: threading.Timer | None = field(default=None, repr=False)

    def matches(self, info: os.stat_result) -> bool:
        return (
            same_staged_file(info, self._file_info)
            and info.st_ctime_ns == self._file_info.st_ctime_ns
            and info.st_size == self.size
            and info.st_mtime_ns == self._file_info.st_mtime_ns
        )

    def public(self) -> dict[str, Any]:
        """Status view returned to tools. Never includes the token."""
        out: dict[str, Any] = {
            "link_id": self.link_id,
            "status": self.status,
            "node": self.node,
            "vmid": self.vmid,
            "source": self.source,
            "filename": self.filename,
            "size": self.size,
            "sha256": self.sha256,
            "expires_at": int(self.expires_at),
        }
        if self.result is not None:
            out["result"] = self.result
        return out


_ACCESS_PATH_RE = re.compile(r'(/(?:transfers/(?:upload|download)|mcp/c|oauth/register/c|as)/)[^\s?"]+')
_ACCESS_QUERY_RE = re.compile(r'\?[^\s"]*')


def public_source_url(url: httpx.URL) -> str:
    stripped = url.copy_with(username="", password="", query=None, fragment=None)
    return _ACCESS_PATH_RE.sub(r"\1<redacted>", str(stripped))


class RedactLinkTokens(logging.Filter):
    """Keep transfer tokens, registration slugs and OAuth queries out of access logs."""

    @staticmethod
    def _clean(value: Any) -> Any:
        if isinstance(value, httpx.URL):
            return public_source_url(value)
        if isinstance(value, str):
            if value.startswith("/"):
                value = value.partition("?")[0]
            else:
                value = _ACCESS_QUERY_RE.sub("?<redacted>", value)
            return _ACCESS_PATH_RE.sub(r"\1<redacted>", value)
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._clean(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._clean(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._clean(v) for k, v in record.args.items()}
        return True


def install_access_log_redaction() -> None:
    for name in ("uvicorn.access", "httpx"):
        access = logging.getLogger(name)
        if not any(isinstance(f, RedactLinkTokens) for f in access.filters):
            access.addFilter(RedactLinkTokens())


def new_link_id() -> str:
    return uuid.uuid4().hex[:12]


def download_staged_name(link_id: str) -> str:
    return f"dlink-{link_id}"


def sweep_orphan_downloads(transfers_dir: Path, now: float | None = None) -> int:
    """Delete staged download files that no live link can still own.

    Links live in memory, so after a restart no token reaches the files a
    previous process staged. The age test (``ORPHAN_AGE``) keeps this safe
    when another process, e.g. ``beaconmcp check-startup`` next to the running
    server, sweeps the same directory. Only exact ``dlink-<12 hex>[.part]``
    names inside ``DOWNLOAD_SUBDIR`` are touched.
    """
    now = time.time() if now is None else now
    removed = 0
    base = Path(transfers_dir).expanduser()
    roots = [base]
    try:
        clients = base / CLIENT_SUBDIR
        if not clients.is_symlink():
            roots.extend(path for path in clients.iterdir()
                         if _CLIENT_DIR_RE.fullmatch(path.name)
                         and not path.is_symlink() and path.is_dir())
    except OSError:
        pass
    for root in roots:
        directory = root / DOWNLOAD_SUBDIR
        if directory.is_symlink():
            continue
        try:
            entries = list(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not _STAGED_RE.fullmatch(entry.name):
                continue
            try:
                if not entry.is_symlink() and entry.is_file() and now - entry.stat().st_mtime > ORPHAN_AGE:
                    entry.unlink()
                    removed += 1
            except OSError:
                pass
    return removed


_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_WINDOWS_DEVICE = re.compile(r"con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³]")


def safe_filename(raw: Any) -> str:
    """A display name that cannot break out of a header or point at a path.

    Directory parts are dropped, control and invisible format characters
    removed, quotes and backslashes replaced. Never empty, never only dots.
    """
    name = re.split(r"[\\/]", str(raw))[-1]
    name = "".join(
        "_" if c in '<>:"\\|?*' else c
        for c in name
        if unicodedata.category(c) not in _HIDDEN_CATEGORIES
    )
    name = name.strip().strip(".").strip()
    if _WINDOWS_DEVICE.fullmatch(name.partition(".")[0].rstrip().casefold()):
        name = "_" + name
    return name[:_MAX_FILENAME].rstrip(" .") or "download"


def content_disposition(filename: str) -> str:
    """``attachment`` header: an ASCII fallback, plus RFC 5987 for the rest."""
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]", "_", filename)
    header = f'attachment; filename="{ascii_name}"'
    if ascii_name != filename:
        header += f"; filename*=UTF-8''{quote(filename, safe='')}"
    return header


class DownloadLinkStore:
    """In-memory, thread-safe registry of download links and their staged files."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        # The clock is injectable so tests move time without patching the
        # global ``time`` module.
        self._clock = clock
        self._lock = threading.Lock()
        self._by_token: dict[str, DownloadLink] = {}
        self._by_id: dict[str, DownloadLink] = {}

    # -- internals (lock held) ------------------------------------------------

    def _prune(self, now: float) -> None:
        for link_id, link in list(self._by_id.items()):
            if link.status == "pending" and now >= link.expires_at:
                link.status = "expired"
                link.finished_at = now
                self._by_token.pop(link.token, None)
                self._drop_file(link)
                # An unused link never reaches the route: say so in the audit.
                audit.emit(
                    "transfer.download",
                    link_id=link.link_id, node=link.node, vmid=link.vmid,
                    source=link.source, status="expired", bytes=0, ip=None,
                )
            elif link.status == "downloading" and now >= link.expires_at + MAX_TTL:
                # A client that stopped reading but keeps the connection open
                # must not hold the file and the byte budget for ever. (On
                # Unix the transfer already running keeps its open inode.)
                link.status = "error"
                link.result = _error("Download did not finish in time.")
                link.result["link_id"] = link.link_id
                link.finished_at = now
                self._drop_file(link)
                audit.emit(
                    "transfer.download", link_id=link.link_id, node=link.node, vmid=link.vmid,
                    source=link.source, status="error", bytes=None, ip=None,
                )
            if (
                link.finished_at is not None
                and now - link.finished_at > _RESULT_TTL
            ):
                del self._by_id[link_id]
                self._by_token.pop(link.token, None)

    @staticmethod
    def _drop_file(link: DownloadLink) -> None:
        if link._timer is not None:
            link._timer.cancel()
            link._timer = None
        try:
            if link.matches(link.staged_path.lstat()):
                link.staged_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _held(self) -> list[DownloadLink]:
        return [
            link for link in self._by_id.values()
            if link.status in ("pending", "downloading")
        ]

    def _check_count(self) -> None:
        pending = len(self._held())
        if pending >= MAX_PENDING_LINKS:
            raise RuntimeError(
                f"Too many pending download links ({pending}). Use or let "
                "some expire before minting more."
            )

    # -- public API -----------------------------------------------------------

    def pending_bytes(self) -> int:
        """Bytes currently staged for links that are pending or being sent."""
        with self._lock:
            self._prune(self._clock())
            return sum(link.size for link in self._held())

    def check_capacity(self) -> None:
        """Raise ``RuntimeError`` when no more links may be minted. Cheap:
        called before the file is moved, ``issue`` checks again after."""
        with self._lock:
            self._prune(self._clock())
            self._check_count()

    def issue(
        self,
        *,
        node: str,
        vmid: int,
        source: str,
        filename: str,
        staged_path: Path,
        size: int,
        sha256: str | None,
        max_total_bytes: int,
        link_id: str | None = None,
        expected: os.stat_result | None = None,
        ttl: int = DEFAULT_TTL,
    ) -> DownloadLink:
        """Register a link for a file already staged at ``staged_path``.

        On ``RuntimeError`` the caller still owns (and must delete) the file.
        """
        ttl = max(MIN_TTL, min(int(ttl), MAX_TTL))
        now = self._clock()
        with self._lock:
            self._prune(now)
            self._check_count()
            held = sum(link.size for link in self._held())
            if held + size > max_total_bytes:
                raise RuntimeError(
                    f"Pending download links already hold {held} staged bytes; "
                    f"{size} more would exceed the {max_total_bytes} byte cap "
                    "(server.transfers_max_mb counts every staged file). "
                    "Wait for a download to finish or expire before creating another."
                )
            link_id = link_id or new_link_id()
            if link_id in self._by_id:
                raise RuntimeError("Download link ID already in use. Try again.")
            try:
                info = staged_path.lstat()
            except OSError as exc:
                raise RuntimeError("The staged file is unavailable.") from exc
            if not stat.S_ISREG(info.st_mode) or info.st_size != size or (
                expected is not None and (
                    not os.path.samestat(info, expected) or info.st_mtime_ns != expected.st_mtime_ns
                )
            ):
                raise RuntimeError("The staged file changed before the download was issued.")
            link = DownloadLink(
                link_id=link_id,
                token=secrets.token_urlsafe(32),
                node=node,
                vmid=vmid,
                source=source,
                filename=safe_filename(filename),
                staged_path=staged_path,
                _file_info=info,
                size=size,
                sha256=sha256,
                expires_at=now + ttl,
                created_at=now,
                owner=session_owner(),
            )
            # No request may ever come: the timer drops the staged file at
            # expiry all the same.
            timer = threading.Timer(ttl + 1, self.sweep)
            timer.daemon = True
            timer.start()
            link._timer = timer
            self._by_token[link.token] = link
            self._by_id[link.link_id] = link
            return link

    def peek(self, token: str) -> DownloadLink | None:
        """The pending link behind ``token`` without spending it (HEAD)."""
        with self._lock:
            self._prune(self._clock())
            link = self._by_token.get(token)
            if link is None or link.status != "pending":
                return None
            return link

    def claim(self, token: str) -> DownloadLink | None:
        """Spend ``token``: return its link and mark it in use, at most once."""
        with self._lock:
            self._prune(self._clock())
            link = self._by_token.pop(token, None)
            if link is None or link.status != "pending":
                return None
            link.status = "downloading"
            if link._timer is not None:
                link._timer.cancel()
                link._timer = None
            return link

    def finish(self, link: DownloadLink, result: dict[str, Any]) -> bool:
        with self._lock:
            if link.status != "downloading":
                return False
            link.status = "success" if result.get("status") == "success" else "error"
            link.result = result
            link.finished_at = self._clock()
            self._drop_file(link)
            return True

    def sweep(self) -> None:
        """Expire links and delete their files (also run by the link's timer)."""
        with self._lock:
            self._prune(self._clock())

    def get(self, link_id: str) -> DownloadLink | None:
        with self._lock:
            self._prune(self._clock())
            link = self._by_id.get(link_id)
            return link if link is not None and link.owner == session_owner() else None


#: Every verb is routed to the endpoint so that a wrong one gets a 405 there,
#: not the 404 of the catch-all mount behind it.
DOWNLOAD_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

_download_store = DownloadLinkStore()


def get_download_store() -> DownloadLinkStore:
    return _download_store


def _download_headers(link: DownloadLink, length: int) -> dict[str, str]:
    return {
        "content-type": "application/octet-stream",
        "content-disposition": content_disposition(link.filename),
        "content-length": str(length),
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
    }


class _SettlingResponse(StreamingResponse):
    """Streams a file and settles its link once the response is over.

    ``settle`` runs whether the body went out, the client hung up or the
    request was cancelled, so the link never stays "downloading" and the
    staged file never outlives the transfer.
    """

    def __init__(self, *args: Any, settle: Callable[[int, bool], None], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._settle = settle

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        sent = 0
        complete = False

        async def send_and_count(message: dict[str, Any]) -> None:
            nonlocal sent, complete
            await send(message)
            if message["type"] == "http.response.body":
                sent += len(message.get("body", b""))
                complete = not message.get("more_body", False)

        try:
            with anyio.fail_after(_SEND_TIMEOUT):
                await super().__call__(scope, receive, send_and_count)
        finally:
            self._settle(sent, complete)


def make_download_endpoint(trusted_proxies: tuple[str, ...] = ()):
    """Build the ``GET|HEAD /transfers/download/{token}`` Starlette endpoint."""

    def not_found() -> Response:
        # One answer for unknown, spent and expired tokens: no detail.
        return Response(
            "Not found\n", status_code=404, media_type="text/plain",
            headers={"cache-control": "no-store", "x-content-type-options": "nosniff"},
        )

    async def download_endpoint(request: Request) -> Response:
        if request.method not in ("GET", "HEAD"):
            # Never touches the token: only a GET (or HEAD) concerns it.
            return Response(
                status_code=405,
                headers={"allow": "GET, HEAD", "cache-control": "no-store"},
            )
        token = request.path_params.get("token", "")
        store = get_download_store()
        if request.method == "HEAD":
            # Headers only; the token stays valid.
            peeked = store.peek(token) if token else None
            if peeked is None:
                return not_found()
            try:
                if not peeked.matches(peeked.staged_path.lstat()):
                    return not_found()
            except OSError:
                return not_found()
            return Response(status_code=200, headers=_download_headers(peeked, peeked.size))

        link = store.claim(token) if token else None
        if link is None:
            return not_found()

        ip = client_ip(request, trusted_proxies)
        fh = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(link.staged_path, flags)
            try:
                if link.matches(os.fstat(fd)):
                    fh = os.fdopen(fd, "rb")
            finally:
                if fh is None:
                    os.close(fd)
        except OSError:
            pass

        def settle(sent: int, complete: bool) -> None:
            if fh is not None:
                fh.close()
            if fh is not None and complete and sent == link.size:
                result: dict[str, Any] = {"status": "success"}
            elif fh is None:
                result = _error("Staged file is missing or changed.")
            else:
                result = _error("Download interrupted before the whole file was sent.")
            result["bytes"] = sent
            result["link_id"] = link.link_id
            if not store.finish(link, result):
                return
            audit.emit(
                "transfer.download",
                link_id=link.link_id,
                node=link.node,
                vmid=link.vmid,
                source=link.source,
                status=result.get("status"),
                bytes=result.get("bytes"),
                ip=ip,
            )

        if fh is None:
            settle(0, False)
            return not_found()

        async def body():
            remaining = link.size
            while remaining:
                chunk = await anyio.to_thread.run_sync(fh.read, min(remaining, _SEND_CHUNK))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

        return _SettlingResponse(
            body(), status_code=200, headers=_download_headers(link, link.size),
            settle=settle,
        )

    return download_endpoint
