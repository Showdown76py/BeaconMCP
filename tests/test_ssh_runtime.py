from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from beaconmcp.config import Config, FeaturesConfig, PVENode, ServerConfig, SSHConfig, SSHHost
from beaconmcp.ssh import client as ssh
from beaconmcp.ssh import tools as ssh_tools


def _client(*hosts: SSHHost, template: str | None = None) -> ssh.SSHClient:
    config = Config(
        server=ServerConfig(),
        pve_nodes=[],
        bmc_devices=[],
        ssh=SSHConfig(hosts=list(hosts), vmid_to_ip=template),
        features=FeaturesConfig(),
        verify_ssl=True,
        infrastructure={},
    )
    return ssh.SSHClient(config)


def _host(name="lab", address="192.0.2.111", user="operator"):
    return SSHHost(name, address, user, password="synthetic")


def test_missing_node_and_tool_help_identify_the_lxc_ssh_target():
    client = _client(_host())
    client._config.pve_nodes.append(PVENode("node1", "192.0.2.1", "lab@pve!api", "fixture"))
    tools = {}
    ssh_tools.register_ssh_tools(
        SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn)),
        client,
    )
    with pytest.raises(ssh.SSHHostResolutionError) as exc:
        client.resolve("node1")
    for hint in (str(exc.value), tools["ssh_run"].__doc__):
        assert "LXC" in hint and "SSH to the Proxmox node" in hint
        assert "proxmox_run" in hint and "QEMU Guest Agent" in hint


@pytest.mark.parametrize("target", ["192.0.2.111", "111"])
def test_ambiguous_address_needs_an_explicit_declaration(target):
    a = _host()
    b = _host("observer", user="observer")
    client = _client(a, b, template="192.0.2.{id}")
    assert client.resolve("lab") is a and client.resolve("observer") is b
    with pytest.raises(ssh.SSHHostResolutionError, match="multiple"):
        client.resolve(target)


@pytest.mark.parametrize(
    "template", ["192.0.2.111", "192.0.2.{", "192.0.2.{vmid}", 111]
)
def test_invalid_vmid_template_never_choses_a_default_target(template):
    client = _client(_host(), template=template)
    with pytest.raises(ssh.SSHHostResolutionError, match="template"):
        client.resolve("112")


def test_numeric_name_precedes_the_template_and_a_disabled_host_is_unavailable():
    a = _host()
    b = _host("111", address="192.0.2.112")
    client = _client(a, b, template="192.0.2.{id}")
    assert client.resolve("111") is b
    assert client.resolve("112") is b
    assert client.resolve("192.0.2.111") is a
    client._config.features.ssh_enabled = False
    with pytest.raises(ssh.SSHNotConfiguredError):
        client.resolve("lab")


@pytest.fixture
def connections(monkeypatch):
    opened = []

    async def connect(spec, policy):
        closed = asyncio.Event()
        conn = SimpleNamespace(
            host=spec.host,
            closed=closed,
            close=closed.set,
            is_closed=closed.is_set,
        )
        opened.append(conn)
        return conn

    monkeypatch.setattr(ssh, "_connect_to_host", connect)
    return opened


async def test_new_config_does_not_inherit_the_previous_connection(connections):
    a = _client(_host())
    b = _client(_host(address="192.0.2.112", user="observer"))
    first = await a._get_connection("lab")
    other = await b._get_connection("lab")
    assert first is await a._get_connection("192.0.2.111")
    assert other is not first and other.host == "192.0.2.112"
    assert len(connections) == 2


async def test_idle_socket_closes_without_another_request(connections, monkeypatch):
    monkeypatch.setattr(ssh, "_CONNECTION_TTL", 0.01)
    client = _client(_host(name="idle"))
    async with client._use_connection("idle") as conn:
        await asyncio.sleep(0.03)
        assert not conn.closed.is_set()
    await asyncio.wait_for(conn.closed.wait(), timeout=0.25)
    assert await client._get_connection("idle") is not conn


async def test_rejected_async_target_never_mints_an_exec_id(monkeypatch):
    monkeypatch.setattr(ssh, "_ssh_sessions", {})
    client = _client(_host())
    with pytest.raises(ssh.SSHHostResolutionError):
        await client.exec_command_async("unconfigured", "diagnostic")
    assert client.list_sessions() == []


class FixtureConnection:
    def __init__(self):
        self.started = asyncio.Event()
        self.closed = asyncio.Event()
        self.release = asyncio.Event()
        self.exit_status = 0
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.stdout.feed_data(b"synthetic-output")
        self.stderr.feed_data(b"note")
        self.stdout.feed_eof()
        self.stderr.feed_eof()

    def is_closed(self):
        return False

    async def create_process(self, command, **options):
        self.started.set()
        return self

    async def wait_closed(self):
        await self.release.wait()

    def close(self):
        self.closed.set()

    async def run(self, *args, **kwargs):
        self.started.set()
        await self.release.wait()
        return SimpleNamespace(
            exit_status=self.exit_status,
            stdout="synthetic-output",
            stderr="note",
        )


@pytest.fixture
async def runtime(monkeypatch):
    conn = FixtureConnection()

    async def connect(*args):
        return conn

    monkeypatch.setattr(ssh, "_connect_to_host", connect)
    monkeypatch.setattr(ssh, "_ssh_sessions", {})
    monkeypatch.setattr(ssh, "_ssh_tasks", set())
    tools = {}
    client = _client(_host("runtime"))
    ssh_tools.register_ssh_tools(
        SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn)),
        client,
    )
    return client, conn, tools["ssh_run"]


async def test_command_timeout_includes_the_connection(runtime, monkeypatch):
    client, conn, _ = runtime
    conn.release.set()

    async def slow_connect(*args):
        await asyncio.sleep(0.06)
        return conn

    monkeypatch.setattr(ssh, "_connect_to_host", slow_connect)
    reply = await client.exec_command("runtime", "diagnostic", timeout=0.01)
    assert reply["status"] == "timeout"
    assert not conn.started.is_set()


async def test_timeout_closes_the_channel_and_reports_an_unknown_remote_outcome(
    runtime,
):
    client, conn, _ = runtime
    reply = await client.exec_command("runtime", "diagnostic", timeout=0.01)
    assert reply["status"] == "timeout" and conn.closed.is_set()
    assert "unconfirmed" in reply["error"]


@pytest.mark.parametrize("before_start", [True, False])
async def test_cancelled_async_task_is_never_left_running(runtime, before_start):
    client, conn, run = runtime
    key = await client.exec_command_async("runtime", "diagnostic")
    (task,) = ssh._ssh_tasks
    if not before_start:
        await conn.started.wait()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    result = await run(exec_id=key)
    assert result["status"] == "failed"
    assert "unconfirmed" in result["error"]
    assert not ssh._ssh_tasks
    if not before_start:
        assert conn.closed.is_set()


@pytest.mark.parametrize("code", [None, 42])
async def test_missing_status_and_nonzero_exit_are_reported_as_failures(runtime, code):
    client, conn, run = runtime
    conn.exit_status = code
    conn.release.set()
    result = await run("runtime", "diagnostic")
    assert result["status"] == "failed" and result["exit_code"] == code
    assert result["error"] and result["stderr"] == "note"
    assert (await run(exec_id=result["exec_id"])) == result
    assert client.list_sessions()[0]["status"] == "failed"


async def test_clipped_output_is_explicit_and_an_immediate_result_wakes_the_waiter(
    runtime, monkeypatch
):
    _, conn, run = runtime
    monkeypatch.setattr(ssh, "_SSH_STREAM_LIMIT", 4, raising=False)
    conn.release.set()
    result = await asyncio.wait_for(run("runtime", "diagnostic"), 0.25)
    assert result["status"] == "ok" and result["stdout"] == "synt"
    assert result["stderr"] == "note"
    assert result["stdout_truncated"] and not result["stderr_truncated"]
    assert (await run(exec_id=result["exec_id"])) == result


async def test_session_limit_never_removes_active_work(runtime, monkeypatch):
    client, conn, run = runtime
    monkeypatch.setattr(ssh, "_SSH_SESSION_LIMIT", 1, raising=False)
    first = await run("runtime", "diagnostic", wait=False)
    await conn.started.wait()
    try:
        second = await run("runtime", "second", wait=False)
        assert second["status"] == "error" and "limit" in second["error"]
        assert client.get_session(first["exec_id"]).status == "running"
    finally:
        conn.release.set()
        await asyncio.gather(*ssh._ssh_tasks)
    assert (await run("runtime", "third"))["status"] == "ok"
    assert client.get_session(first["exec_id"]) is None


async def test_session_lost_before_dispatch_does_not_run(runtime, monkeypatch):
    from beaconmcp import auth

    client, conn, run = runtime
    owner = ["operator"]
    monkeypatch.setattr(auth, "current_client_id", lambda: owner[0])
    token = auth.current_bearer_token.set("fixture")
    try:
        conn.release.set()
        key = await client.exec_command_async("runtime", "diagnostic")
        owner[0] = None
        await asyncio.gather(*ssh._ssh_tasks)
        assert not conn.started.is_set()
        owner[0] = "operator"
        assert (await run(exec_id=key))["status"] == "failed"
    finally:
        auth.current_bearer_token.reset(token)


async def test_poll_and_listing_require_the_original_owner(runtime, monkeypatch):
    from beaconmcp import auth

    client, conn, run = runtime
    owner = ["operator"]
    monkeypatch.setattr(auth, "current_client_id", lambda: owner[0])
    registry = {}
    ssh_tools.register_ssh_tools(
        SimpleNamespace(tool=lambda: lambda fn: registry.setdefault(fn.__name__, fn)),
        client,
    )
    reply = await run("runtime", "diagnostic", wait=False)
    await conn.started.wait()
    key = reply["exec_id"]
    assert (await run(exec_id=key))["status"] == "running"
    assert registry["ssh_list_sessions"]()["total"] == 1
    owner[0] = "observer"
    assert registry["ssh_list_sessions"]()["total"] == 0
    assert (await run(exec_id=key))["status"] == "error"
    conn.release.set()
    await asyncio.gather(*ssh._ssh_tasks)
    assert (await run(exec_id=key))["status"] == "error"
    owner[0] = "operator"
    assert (await run(exec_id=key))["stdout"] == "synthetic-output"


async def test_ssh_wait_returns_a_resumable_id_and_a_stable_end_time(runtime):
    _, conn, run = runtime
    pending = await run("runtime", "diagnostic", timeout=1)
    assert pending["status"] == "running" and "exec_id" in pending
    conn.release.set()
    await asyncio.gather(*ssh._ssh_tasks)
    finished = await run(exec_id=pending["exec_id"])
    assert finished["status"] == "ok" and finished["duration_s"] >= 1
    await asyncio.sleep(0.11)
    assert await run(exec_id=pending["exec_id"]) == finished
