from __future__ import annotations

import logging
import os
import re
import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

from proxmoxer import ProxmoxAPI
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError, ConnectTimeout, Timeout
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

from ..config import Config

_logger = logging.getLogger("beaconmcp.proxmox")

# Every Proxmox endpoint this server builds is an f-string with caller-supplied
# values spliced in as path segments (`.../snapshot/{snapname}/rollback`,
# `.../storage/{storage}/content`, ...). A value containing `/` or `..` would
# silently re-target the request at a different API endpoint than the tool
# advertises. Constrain each segment to the character set Proxmox itself
# allows for node names, storage ids, snapshot names and guest types.
#
# Deliberately excludes `/`, `..`, `.` and a leading `_` -- the latter because
# `api_call` walks the path with getattr() and proxmoxer's __getattr__ refuses
# (or, worse, resolves) dunder/private attribute names.
_SAFE_PATH_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]*$")


# pstart gains a ninth hex digit on long-running hosts
_UPID = re.compile(
    r"UPID:([A-Za-z0-9][A-Za-z0-9-]*):[A-Fa-f0-9]{8}:[A-Fa-f0-9]{8,9}:[A-Fa-f0-9]{8}:"
    r"[A-Za-z0-9._~+@!-]+:[A-Za-z0-9._~+@!-]*:[A-Za-z0-9._~+@!-]+:"
)


def valid_segment(value: Any) -> bool:
    return isinstance(value, str) and _SAFE_PATH_SEGMENT.fullmatch(value) is not None


def valid_upid(node: str, upid: Any) -> bool:
    match = _UPID.fullmatch(upid) if isinstance(upid, str) and len(upid) <= 512 else None
    return match is not None and match[1] == node


_T = TypeVar("_T")
_R = TypeVar("_R")
MAX_PARALLEL = 8


def parallel_map(fn: Callable[[_T], _R], items: list[_T]) -> list[_R]:
    if len(items) <= 1:
        return [fn(item) for item in items]
    with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL, len(items))) as pool:
        return list(pool.map(fn, items))


class UnsafePathSegmentError(ValueError):
    """Raised when a caller-supplied value would escape its path segment."""


def _split_api_path(path: str, *, task_node: str | None = None) -> list[str]:
    """Split an API path into segments, rejecting anything traversal-shaped.

    Raises :class:`UnsafePathSegmentError` with the offending segment so the
    caller can surface an actionable message instead of issuing a request
    against an endpoint nobody asked for.
    """
    parts = [p for p in path.strip("/").split("/")]
    for index, part in enumerate(parts):
        if (task_node and index == 3 and parts[:3] == ["nodes", task_node, "tasks"]
                and parts[4:] == ["status"] and valid_upid(task_node, part)):
            continue
        if not valid_segment(part):
            raise UnsafePathSegmentError(
                f"illegal Proxmox API path segment {part!r} in {path!r}: "
                "segments must match [A-Za-z0-9][A-Za-z0-9._@+-]* "
                "(no slashes, no '..')"
            )
    return parts

# Transient-error retry: Proxmox API over the wire frequently hiccups on
# momentary network blips (TCP reset during cluster sync, TLS renegotiation
# behind a reverse proxy, etc). One quick retry with a short backoff covers
# the overwhelming majority without turning sustained outages into slow
# failures. Keep the numbers small and obvious -- callers already get a
# descriptive error dict back if retries don't help.
_RETRY_ATTEMPTS = 2
_RETRY_BACKOFF_SECONDS = 0.5


class _CABundleAdapter(HTTPAdapter):
    """HTTPS adapter verifying against one CA bundle without X.509 strict mode.

    On Python 3.13+, urllib3 turns on ``VERIFY_X509_STRICT``, which rejects a
    CA certificate that has no keyUsage extension. The CA every Proxmox
    cluster generates (``/etc/pve/pve-root-ca.pem``) has none, so verifying
    against it would always fail with "CA cert does not include key usage
    extension". Chain and hostname checks are unchanged.
    """

    def __init__(self, ca_path: str) -> None:
        if os.path.isdir(ca_path):
            ctx = ssl.create_default_context(capath=ca_path)
        else:
            ctx = ssl.create_default_context(cafile=ca_path)
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self._ssl_context = ctx
        super().__init__()

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = self._ssl_context
        super().init_poolmanager(*args, **kwargs)


def _trust_ca_bundle(conn: ProxmoxAPI, ca_path: str) -> None:
    """Make ``conn`` verify the API certificate against ``ca_path``.

    proxmoxer already hands the path to requests as ``verify``; this only
    swaps in an SSL context that accepts the Proxmox CA (see
    :class:`_CABundleAdapter`).
    """
    session = getattr(conn, "_store", {}).get("session")
    if session is None:  # pragma: no cover - proxmoxer internals changed
        _logger.warning("could not install the Proxmox CA adapter; using requests defaults")
        return
    session.mount("https://", _CABundleAdapter(ca_path))


def _never_sent(exc: Exception) -> bool:
    """True when the TCP connection itself failed, so no request went out."""
    if isinstance(exc, ConnectTimeout):
        return True
    reason = getattr(exc.args[0], "reason", None) if exc.args else None
    return isinstance(reason, (NewConnectionError, ConnectTimeoutError))


class ProxmoxClient:
    """Manages connections to one or more Proxmox VE nodes via API tokens."""

    def __init__(self, config: Config) -> None:
        self._config = config
        # A ProxmoxAPI wraps a requests.Session, which is not thread-safe.
        # Sync tools now run on a worker-thread pool (see server._metric_tool),
        # so a shared cache would hand the same Session to several threads at
        # once. Each thread gets its own connection per node instead: no lock,
        # no shared mutable state, and full parallelism across nodes. Worker
        # threads are pooled and long-lived, so the cache still pays off.
        self._local = threading.local()

    def _cache(self) -> dict[str, ProxmoxAPI]:
        """Return the calling thread's node -> connection cache."""
        cache = getattr(self._local, "connections", None)
        if cache is None:
            cache = {}
            self._local.connections = cache
        return cache

    def _get_connection(self, node_name: str) -> ProxmoxAPI:
        cache = self._cache()
        conn = cache.get(node_name)
        if conn is not None:
            return conn

        pve_node = self._config.get_node(node_name)
        if not pve_node:
            raise NodeNotFoundError(node_name, [n.name for n in self._config.pve_nodes])

        conn = ProxmoxAPI(
            pve_node.host,
            user=pve_node.token_id.split("!")[0],
            token_name=pve_node.token_id.split("!")[1],
            token_value=pve_node.token_secret,
            verify_ssl=self._config.verify_ssl,
        )
        if isinstance(self._config.verify_ssl, str):
            _trust_ca_bundle(conn, self._config.verify_ssl)
        cache[node_name] = conn
        return conn

    def api_call(self, node_name: str, method: str, path: str, **kwargs: Any) -> Any:
        """Execute an API call against a Proxmox node.

        Returns the result or a dict with 'error' key on failure. Transient
        network errors get one quick retry; sustained unreachability returns
        the descriptive error message.
        """
        try:
            parts = _split_api_path(path, task_node=node_name if method == "get" else None)
        except UnsafePathSegmentError as e:
            _logger.warning("rejected Proxmox API call on %s: %s", node_name, e)
            return {"error": str(e)}

        last_exc: Exception | None = None
        for attempt in range(_RETRY_ATTEMPTS):
            try:
                conn = self._get_connection(node_name)
                obj = conn
                for part in parts:
                    obj = getattr(obj, part)
                return getattr(obj, method)(**kwargs)
            except NodeNotFoundError:
                raise
            except (ConnectionError, Timeout) as e:
                last_exc = e
                # A GET is safe to send twice. Anything else is retried only
                # when the request provably never reached the node: a read
                # timeout on vm_clone or snapshot_create may mean the task is
                # already running, and a second POST would start it again.
                if method != "get" and not _never_sent(e):
                    self._cache().pop(node_name, None)
                    what = "did not answer in time" if isinstance(e, Timeout) else (
                        "dropped the connection mid-request"
                    )
                    return {
                        "error": f"Node '{node_name}' {what}: {e}. "
                        "The request may still have been applied; check "
                        "proxmox_get_tasks before retrying."
                    }
                # Drop this thread's cached connection so the retry rebuilds
                # TLS state rather than re-using a half-broken socket. Other
                # threads keep their own healthy sessions.
                self._cache().pop(node_name, None)
                if attempt + 1 < _RETRY_ATTEMPTS:
                    _logger.warning(
                        "transient error on %s %s (attempt %d/%d): %s",
                        node_name, path, attempt + 1, _RETRY_ATTEMPTS, e,
                    )
                    time.sleep(_RETRY_BACKOFF_SECONDS)
                    continue
                return {
                    "error": f"Node '{node_name}' is unreachable: {e}. "
                    "Try ssh_run to access the host directly, "
                    "or bmc_health_status if the server may be physically down."
                }
            except Exception as e:
                return {"error": f"Proxmox API error on '{node_name}': {e}"}
        # Defensive fallback -- loop should always return above.
        return {"error": f"Node '{node_name}' is unreachable: {last_exc}"}

    def get(self, node_name: str, path: str, **kwargs: Any) -> Any:
        return self.api_call(node_name, "get", path, **kwargs)

    def post(self, node_name: str, path: str, **kwargs: Any) -> Any:
        return self.api_call(node_name, "post", path, **kwargs)

    def put(self, node_name: str, path: str, **kwargs: Any) -> Any:
        return self.api_call(node_name, "put", path, **kwargs)

    def delete(self, node_name: str, path: str, **kwargs: Any) -> Any:
        return self.api_call(node_name, "delete", path, **kwargs)

    @property
    def configured_nodes(self) -> list[str]:
        return [n.name for n in self._config.pve_nodes]


class NodeNotFoundError(Exception):
    def __init__(self, node: str, available: list[str]) -> None:
        self.node = node
        self.available = available
        super().__init__(
            f"Node '{node}' is not configured. "
            f"Available nodes: {', '.join(available)}. "
            f"Check your .env file."
        )
