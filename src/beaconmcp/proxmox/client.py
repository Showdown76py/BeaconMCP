from __future__ import annotations

import logging
import os
import re
import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from typing import Any, TypeVar

from proxmoxer import ProxmoxAPI, ResourceException
from requests import Response
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError, ConnectTimeout, SSLError, Timeout, TooManyRedirects
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

from ..config import Config
from ..utils import InactiveRequest, session_owner

_logger = logging.getLogger("beaconmcp.proxmox")

# validate each dynamic segment before interpolating it into an api path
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
        # each queued worker needs its own copy of the request grant
        jobs = [pool.submit(copy_context().run, fn, item) for item in items]
        return [job.result() for job in jobs]


class UnsafePathSegmentError(ValueError):
    """Raised when a caller-supplied value would escape its path segment."""


def _split_api_path(path: str, *, task_node: str | None = None) -> list[str]:
    parts = path.strip("/").split("/")
    for index, part in enumerate(parts):
        if (task_node and index == 3 and parts[:3] == ["nodes", task_node, "tasks"]
                and parts[4:] == ["status"] and valid_upid(task_node, part)):
            continue
        if not valid_segment(part):
            raise UnsafePathSegmentError(f"illegal Proxmox API path segment at position {index + 1}")
    return parts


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


def _reject_redirect(response: Response, **kwargs: Any) -> None:
    # requests can repeat a write on a 307 or 308
    if 300 <= response.status_code < 400:
        response.close()
        raise TooManyRedirects("Proxmox API redirects are disabled.")


def _api_error(exc: ResourceException) -> str:
    # proxmoxer may include raw response bodies and submitted values in errors
    code = exc.status_code
    if code == 401:
        return "HTTP 401. Check the Proxmox API token."
    if code == 403:
        return "HTTP 403. Check the Proxmox token's permissions."
    if code in (404, 500) and "does not exist" in str(exc.content).lower():
        return f"HTTP {code}. The requested resource does not exist."
    if code == 400 and isinstance(exc.errors, dict):
        unsupported = [key for key in ("count", "decode") if key in exc.errors]
        if unsupported:
            return f"HTTP 400. Check the parameters: {', '.join(unsupported)}."
    return f"HTTP {code}. Check the node's task history and API logs."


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
        session = conn._store["session"]
        session.hooks["response"].append(_reject_redirect)
        if isinstance(self._config.verify_ssl, str):
            session.mount("https://", _CABundleAdapter(self._config.verify_ssl))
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

        for attempt in range(_RETRY_ATTEMPTS):
            try:
                conn = self._get_connection(node_name)
                if method != "get":
                    session_owner()
                # string notation handles ids like "get" that shadow client methods
                result = getattr(conn("/".join(parts)), method)(**kwargs)
                if isinstance(result, dict) and isinstance(result.get("errors"), bytes):
                    return {"error": f"Node '{node_name}' returned an invalid JSON response."}
                return result
            except NodeNotFoundError:
                raise
            except InactiveRequest as exc:
                return exc.as_error()
            except ResourceException as exc:
                return {"error": f"Proxmox API error on '{node_name}': {_api_error(exc)}"}
            except TooManyRedirects:
                return {"error": f"Node '{node_name}' redirected the API call. Configure its direct HTTPS endpoint."}
            except (ConnectionError, Timeout) as exc:
                cached = self._cache().pop(node_name, None)
                if cached is not None:
                    cached._store["session"].close()
                if isinstance(exc, SSLError):
                    return {"error": f"TLS failed on '{node_name}'. Check the CA bundle and server name."}
                # a read timeout can mean the task is already running
                if method != "get" and not _never_sent(exc):
                    what = "did not answer in time" if isinstance(exc, Timeout) else (
                        "dropped the connection mid-request"
                    )
                    return {
                        "error": f"Node '{node_name}' {what}. "
                        "The request may still have been applied. Check "
                        "proxmox_get_tasks before retrying."
                    }
                if attempt + 1 < _RETRY_ATTEMPTS:
                    _logger.warning(
                        "transient %s on %s (attempt %d/%d)",
                        type(exc).__name__, node_name, attempt + 1, _RETRY_ATTEMPTS,
                    )
                    time.sleep(_RETRY_BACKOFF_SECONDS)
            except Exception as exc:
                return {"error": f"Proxmox API error on '{node_name}' ({type(exc).__name__})."}
        return {"error": f"Node '{node_name}' is unreachable. Check the endpoint and network."}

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
            "Check proxmox.nodes in the server configuration."
        )
