from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from beaconmcp.config import Config, FeaturesConfig, ServerConfig, SSHConfig, SSHHost
from beaconmcp.ssh import client as ssh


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
