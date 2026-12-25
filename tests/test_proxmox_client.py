"""Tests for :class:`ProxmoxClient`'s connection cache.

A ProxmoxAPI wraps a requests.Session, which is not thread-safe. Sync Proxmox
tools now run on a worker-thread pool (see ``server._metric_tool``), so the
cache is per-thread: every thread gets its own connection object, and no two
threads are ever handed the same one.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest
import requests
from requests.exceptions import ConnectionError as RequestsConnectionError

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import beaconmcp.proxmox.client as client_mod
from beaconmcp.proxmox.client import NodeNotFoundError, ProxmoxClient


class _FakeNode:
    def __init__(self, name: str) -> None:
        self.name = name
        self.host = f"{name}.example.com"
        self.token_id = "root@pam!mytoken"
        self.token_secret = "secret"


class _FakeConfig:
    """Minimal stand-in exposing only what ProxmoxClient touches."""

    def __init__(self, node_names: list[str]) -> None:
        self.pve_nodes = [_FakeNode(n) for n in node_names]
        self.verify_ssl = False

    def get_node(self, name: str) -> _FakeNode | None:
        for n in self.pve_nodes:
            if n.name == name:
                return n
        return None


@pytest.fixture()
def fake_proxmox_api(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Replace ``ProxmoxAPI`` with a counting dummy.

    Returns the list of constructed dummies so a test can assert how many
    connections were built.
    """
    built: list[object] = []
    build_lock = threading.Lock()

    class _DummyAPI:
        def __init__(self, host: str, **kwargs: object) -> None:
            self.host = host
            self.kwargs = kwargs
            self._store = {"session": requests.Session()}
            with build_lock:
                built.append(self)

        def __call__(self, path):
            return getattr(self, path)

    monkeypatch.setattr(client_mod, "ProxmoxAPI", _DummyAPI)
    return built


def test_get_connection_caches_within_a_thread(fake_proxmox_api: list[object]) -> None:
    c = ProxmoxClient(_FakeConfig(["pve1"]))
    first = c._get_connection("pve1")
    second = c._get_connection("pve1")
    assert first is second
    assert len(fake_proxmox_api) == 1


def test_get_connection_unknown_node_raises(fake_proxmox_api: list[object]) -> None:
    c = ProxmoxClient(_FakeConfig(["pve1"]))
    with pytest.raises(NodeNotFoundError):
        c._get_connection("nope")


def test_each_thread_gets_its_own_connection(fake_proxmox_api: list[object]) -> None:
    """The point of the thread-local cache: no two threads share a ProxmoxAPI,
    and therefore never share a requests.Session."""
    c = ProxmoxClient(_FakeConfig(["pve1"]))

    n_threads = 20
    barrier = threading.Barrier(n_threads)
    results: list[object] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            conn = c._get_connection("pve1")
            # Within one thread the cache must still hold.
            assert c._get_connection("pve1") is conn
            with lock:
                results.append(conn)
        except Exception as e:
            with lock:
                errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"unexpected errors: {errors}"
    assert len({id(r) for r in results}) == n_threads
    assert len(fake_proxmox_api) == n_threads


def test_concurrent_get_connection_many_nodes(fake_proxmox_api: list[object]) -> None:
    """Threads hammering several distinct nodes always get the connection for
    the node they asked for."""
    node_names = [f"pve{i}" for i in range(8)]
    c = ProxmoxClient(_FakeConfig(node_names))

    barrier = threading.Barrier(len(node_names) * 4)
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker(name: str) -> None:
        barrier.wait()
        try:
            for _ in range(5):
                assert c._get_connection(name).host == f"{name}.example.com"
        except Exception as e:
            with lock:
                errors.append(e)

    threads = [
        threading.Thread(target=worker, args=(name,))
        for name in node_names
        for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"unexpected errors: {errors}"


class _DeadEndpoint:
    """Stands in for ``conn.nodes``; fails the way a dropped socket does."""

    def get(self, **_kwargs: object) -> None:
        raise RequestsConnectionError("socket died")


def test_transient_error_evicts_only_the_calling_thread(
    fake_proxmox_api: list[object],
) -> None:
    """A retry drops the failing thread's socket without yanking the
    connection out from under another thread that may be mid-request on it."""
    c = ProxmoxClient(_FakeConfig(["pve1"]))
    primed = threading.Event()
    main_done = threading.Event()
    seen: list[object] = []

    def worker() -> None:
        seen.append(c._get_connection("pve1"))
        primed.set()
        main_done.wait(timeout=10)
        seen.append(c._get_connection("pve1"))

    t = threading.Thread(target=worker)
    t.start()
    assert primed.wait(timeout=10)

    c._get_connection("pve1").nodes = _DeadEndpoint()  # type: ignore[attr-defined]
    assert "error" in c.api_call("pve1", "get", "nodes")

    main_done.set()
    t.join(timeout=10)

    # The worker's connection survived the main thread's eviction.
    assert len(seen) == 2
    assert seen[1] is seen[0]


class _Endpoint:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc
        self.calls = 0

    def _raise(self, **kwargs: object) -> object:
        self.calls += 1
        raise self.exc

    get = post = _raise


def _client_with(monkeypatch: pytest.MonkeyPatch, endpoint: _Endpoint) -> ProxmoxClient:
    c = ProxmoxClient(_FakeConfig(["pve1"]))
    monkeypatch.setattr(c, "_get_connection", lambda name: lambda path: endpoint)
    monkeypatch.setattr(client_mod, "_RETRY_BACKOFF_SECONDS", 0)
    return c


def test_post_is_not_resent_after_a_read_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    # The node may already be cloning: a second POST would start it twice.
    from requests.exceptions import ReadTimeout

    ep = _Endpoint(ReadTimeout("read timed out"))
    result = _client_with(monkeypatch, ep).post("pve1", "nodes")
    assert ep.calls == 1
    assert "proxmox_get_tasks" in result["error"]


def test_post_is_retried_when_the_connection_never_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    from requests.exceptions import ConnectTimeout

    ep = _Endpoint(ConnectTimeout("connect timed out"))
    _client_with(monkeypatch, ep).post("pve1", "nodes")
    assert ep.calls == 2


def test_get_is_retried_after_a_read_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from requests.exceptions import ReadTimeout

    ep = _Endpoint(ReadTimeout("read timed out"))
    _client_with(monkeypatch, ep).get("pve1", "nodes")
    assert ep.calls == 2


def test_a_dropped_write_is_not_called_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(RequestsConnectionError("Connection aborted: RemoteDisconnected"))
    result = _client_with(monkeypatch, ep).post("pve1", "nodes")
    assert ep.calls == 1
    assert "dropped the connection mid-request" in result["error"]


def _synthetic_http(monkeypatch, status=200, content=b'{"data":[]}', location=None, reason="OK"):
    sent = []

    def send(self, request, **kwargs):
        sent.append((request.method, request.url))
        reply = requests.Response()
        reply._content_consumed = True
        reply._content = content
        reply.url = request.url
        reply.status_code = status
        reply.reason = reason
        if location and len(sent) == 1:
            reply.headers["Location"] = location
        return reply

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return sent


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_redirect_is_never_followed_after_submitting_an_action(monkeypatch, code):
    calls = _synthetic_http(monkeypatch, status=code, location="https://node.example.invalid/other")
    result = ProxmoxClient(_FakeConfig(["pve1"])).post("pve1", "nodes/pve1/qemu/101/status/start")
    assert len(calls) == 1
    assert "redirect" in result["error"].lower()


def test_resource_named_like_http_verb_is_an_ordinary_path_segment(monkeypatch):
    calls = _synthetic_http(monkeypatch)
    result = ProxmoxClient(_FakeConfig(["pve1"])).get("pve1", "nodes/pve1/storage/get/status")
    assert result == []
    assert calls == [("GET", "https://pve1.example.com:8006/api2/json/nodes/pve1/storage/get/status")]


def test_malformed_success_response_never_returns_raw_bytes(monkeypatch):
    _synthetic_http(monkeypatch, content=b"synthetic-upstream-content")
    result = ProxmoxClient(_FakeConfig(["pve1"])).get("pve1", "nodes")
    assert "error" in result
    assert "synthetic-upstream-content" not in str(result)


def test_api_errors_omit_upstream_values_but_keep_compatibility_keys(monkeypatch):
    calls = _synthetic_http(
        monkeypatch, status=400,
        content=b'{"errors":{"count":"unknown key","other":"synthetic-content"}}',
        reason="synthetic-detail",
    )
    result = ProxmoxClient(_FakeConfig(["pve1"])).get("pve1", "nodes/pve1/qemu/101/agent/file-read")
    assert len(calls) == 1
    assert "400" in result["error"] and "count" in result["error"]
    assert "synthetic" not in str(result)


def test_absent_guest_signal_survives_error_filtering(monkeypatch):
    _synthetic_http(monkeypatch, status=500, reason="Configuration file 'nodes/pve1/qemu/100.conf' does not exist")
    result = ProxmoxClient(_FakeConfig(["pve1"])).get("pve1", "nodes/pve1/qemu/100/status/current")
    assert "does not exist" in result["error"]


def test_transport_errors_omit_request_details_and_release_evicted_sessions(monkeypatch, caplog):
    closed = []
    calls = []

    def send(self, request, **kwargs):
        calls.append(request)
        raise requests.exceptions.ConnectionError("synthetic-content")

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    monkeypatch.setattr(requests.Session, "close", lambda session: closed.append(session))
    monkeypatch.setattr(client_mod, "_RETRY_BACKOFF_SECONDS", 0)
    client = ProxmoxClient(_FakeConfig(["pve1"]))
    result = client.get("pve1", "nodes")
    assert len(calls) == len(closed) == 2
    assert closed[0] is not closed[1]
    assert "synthetic-content" not in str(result) + caplog.text


def test_tls_errors_do_not_retry_or_claim_the_node_is_down(monkeypatch):
    ep = _Endpoint(requests.exceptions.SSLError("synthetic-content"))
    result = _client_with(monkeypatch, ep).get("pve1", "nodes")
    assert ep.calls == 1
    assert "TLS" in result["error"]
    assert "synthetic-content" not in result["error"]


@pytest.mark.parametrize("code", [401, 403, 500])
def test_upstream_error_data_is_not_part_of_the_tool_result(monkeypatch, code):
    _synthetic_http(monkeypatch, status=code, content=b"synthetic-content", reason="synthetic-detail")
    result = ProxmoxClient(_FakeConfig(["pve1"])).get("pve1", "nodes")
    assert str(code) in result["error"] and "synthetic" not in str(result)
