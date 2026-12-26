import asyncio
import ssl
import threading
from unittest.mock import AsyncMock, MagicMock

import hpilo
import pytest

from beaconmcp.bmc import BMCTunnelError
from beaconmcp.bmc.hp_ilo import HPILOBackend
from beaconmcp.config import BMCDevice, SSHHost


def backend(jump=True, verify_tls=True, host="ilo.example.invalid"):
    device = BMCDevice(
        id="rack",
        type="hp_ilo",
        host=host,
        user="reader",
        password="dummy",
        jump_host="ssh-a" if jump else None,
        verify_tls=verify_tls,
    )
    config = MagicMock()
    config.get_ssh_host.return_value = SSHHost(
        name="ssh-a", host="jump.example.invalid", user="reader", password="dummy"
    )
    return HPILOBackend(device, config)


@pytest.fixture()
def tunnel(monkeypatch):
    listener = MagicMock()
    listener.get_port.return_value = 45678
    listener.wait_closed = AsyncMock()
    conn = MagicMock()
    conn.is_closed.return_value = False
    conn.forward_local_port = AsyncMock(return_value=listener)
    conn.wait_closed = AsyncMock()
    connect = AsyncMock(return_value=conn)
    monkeypatch.setattr("beaconmcp.bmc.hp_ilo._connect_to_host", connect)
    monkeypatch.setattr("beaconmcp.bmc.hp_ilo.host_key_policy", MagicMock())
    return connect, conn, listener


def assert_closed(*resources):
    for resource in resources:
        resource.close.assert_called_once()
        resource.wait_closed.assert_awaited_once()


@pytest.mark.parametrize("failure", ["connect", "forward", "port", "disconnect"])
async def test_partial_tunnel_setup_and_disconnect_do_not_leak(
    tunnel, monkeypatch, failure
):
    connect, conn, listener = tunnel
    device = backend()
    ilo = MagicMock()
    ilo.get_host_power_status.return_value = "ON"
    monkeypatch.setattr(hpilo, "Ilo", MagicMock(return_value=ilo))
    if failure == "connect":
        connect.side_effect = RuntimeError("private connection detail")
    elif failure == "forward":
        conn.forward_local_port.side_effect = RuntimeError("private address")
    elif failure == "port":
        listener.get_port.side_effect = RuntimeError("private port")
    elif failure == "disconnect":
        conn.is_closed.return_value = True
    with pytest.raises(BMCTunnelError) as caught:
        await device.power_off()
    assert "private" not in str(caught.value)
    assert "jump.example.invalid" not in str(caught.value)
    ilo.press_pwr_btn.assert_not_called()
    if failure != "connect":
        assert_closed(conn)
    if failure in ("port", "disconnect"):
        assert_closed(listener)


@pytest.mark.parametrize(
    ("state", "force", "action"),
    [
        ("ON", False, "press_pwr_btn"),
        ("ON", True, "set_host_power"),
        ("OFF", True, None),
    ],
)
async def test_ilo_power_off_uses_one_tunnel_and_only_the_requested_action(
    tunnel, monkeypatch, state, force, action
):
    connect, conn, listener = tunnel
    ilo = MagicMock()
    ilo.get_host_power_status.return_value = state
    monkeypatch.setattr(hpilo, "Ilo", MagicMock(return_value=ilo))
    result = await backend().power_off(force)
    assert result["result"] == ("requested" if action else "already_off")
    assert [call[0] for call in ilo.method_calls] == ["get_host_power_status"] + (
        [action] if action else []
    )
    if force and action:
        ilo.set_host_power.assert_called_once_with(host_power=False)
    connect.assert_awaited_once()
    assert_closed(conn, listener)


async def test_ilo_cancelled_forward_is_closed(tunnel):
    _, conn, _ = tunnel
    started = asyncio.Event()

    async def hold(*args):
        started.set()
        await asyncio.Event().wait()

    conn.forward_local_port.side_effect = hold
    task = asyncio.create_task(backend().power_status())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert_closed(conn)


async def test_ilo_disallows_concurrent_power_actions(tunnel, monkeypatch):
    _, conn, listener = tunnel
    first = asyncio.Event()
    finish = threading.Event()
    loop = asyncio.get_running_loop()
    ilo = MagicMock()

    def hold():
        loop.call_soon_threadsafe(first.set)
        finish.wait(timeout=2)

    ilo.reset_server.side_effect = hold
    monkeypatch.setattr(hpilo, "Ilo", MagicMock(return_value=ilo))
    device = backend()
    task = asyncio.create_task(device.power_reset())
    try:
        await first.wait()
        assert (await asyncio.wait_for(device.power_on(), 0.25))["code"] == "busy"
    finally:
        finish.set()
        result = await task
    assert result["state"] == "requested"
    ilo.set_host_power.assert_not_called()
    assert_closed(conn, listener)


@pytest.mark.parametrize(
    "error,code",
    [
        (hpilo.IloLoginFailed("private login"), "authentication"),
        (hpilo.IloPermissionError("private user"), "permission"),
        (ssl.SSLError("private certificate"), "tls"),
        (TimeoutError("private timeout"), "timeout"),
        (OSError("private network"), "unreachable"),
        (ValueError("private data"), "invalid_response"),
    ],
)
async def test_ilo_errors_are_classified_and_cleaned_up(
    tunnel, monkeypatch, error, code
):
    _, conn, listener = tunnel
    monkeypatch.setattr(hpilo, "Ilo", MagicMock(side_effect=error))
    result = await backend().health()
    assert result.get("code") == code
    assert "private" not in str(result)
    assert_closed(conn, listener)


async def test_ilo_localhost_still_uses_https(monkeypatch):
    factory = MagicMock()
    factory.return_value.get_host_power_status.return_value = "ON"
    monkeypatch.setattr(hpilo, "Ilo", factory)
    assert (await backend(jump=False, host="localhost").power_status())[
        "power_status"
    ] == "ON"
    assert factory.call_args.kwargs["protocol"] == hpilo.ILO_HTTP
    assert 0 < factory.call_args.kwargs["timeout"] <= 15


@pytest.mark.parametrize("configured, host, port", [
    ("ilo.example.invalid:8443", "ilo.example.invalid", 8443),
    ("[2001:db8::1]:9443", "2001:db8::1", 9443),
    ("2001:db8::1", "2001:db8::1", 443),
])
async def test_controller_port_and_tls_name_match_on_direct_and_jump_paths(
    configured, host, port, tunnel, monkeypatch,
):
    direct = backend(jump=False, host=configured)
    assert await direct._resolve_endpoint() == (host, port)
    _, connection, listener = tunnel
    factory = MagicMock()
    factory.return_value.get_host_power_status.return_value = "ON"
    monkeypatch.setattr(hpilo, "Ilo", factory)
    context = MagicMock()
    monkeypatch.setattr(ssl, "create_default_context", lambda: context)
    assert (await backend(host=configured).power_status())["power_status"] == "ON"
    connection.forward_local_port.assert_awaited_once_with("127.0.0.1", 0, host, port)
    tls = factory.call_args.kwargs["ssl_context"]
    sock = MagicMock()
    tls.wrap_socket(sock, server_hostname="127.0.0.1")
    context.wrap_socket.assert_called_once_with(sock, server_hostname=host)
    assert_closed(connection, listener)


async def test_ilo_coalesces_identity_reads(tunnel, monkeypatch):
    _, conn, listener = tunnel
    factory = MagicMock()
    ilo = factory.return_value
    fw = {"firmware_version": "1"}
    ilo.call_delayed.return_value = ["model", "host", fw]
    monkeypatch.setattr(hpilo, "Ilo", factory)
    result = await backend().server_info()
    assert result == {"product_name": "model", "server_name": "host", "firmware": fw}
    factory.assert_called_once()
    assert factory.call_args.kwargs["delayed"] is True
    assert [call[0] for call in ilo.method_calls] == [
        "get_product_name",
        "get_server_name",
        "get_fw_version",
        "call_delayed",
    ]
    assert_closed(conn, listener)


@pytest.mark.parametrize(
    ("name", "response"),
    [
        ("health", None),
        ("health", []),
        ("power_status", "not available"),
        ("event_log", {"bad": True}),
        ("server_info", ["only one"]),
    ],
)
async def test_ilo_rejects_bad_payloads(name, response):
    device = backend(jump=False)
    device._call = AsyncMock(return_value=response)
    assert (await getattr(device, name)()).get("code") == "invalid_response"


async def test_ilo_event_limit_keeps_controller_order():
    device = backend(jump=False)
    device._call = AsyncMock(return_value=[{"id": n} for n in range(220)])
    result = await device.event_log(500)
    assert result["total"] == len(result["events"]) == 200
    assert result["events"][0] == {"id": 0}


async def test_ilo_stops_active_read_on_deadline(tunnel, monkeypatch):
    from beaconmcp.bmc import hp_ilo

    _, conn, listener = tunnel
    finished = threading.Event()
    started = threading.Event()
    sock = MagicMock()
    sock.shutdown.side_effect = lambda _: finished.set()
    captured = []

    def make_client(*args, **kwargs):
        tls = kwargs["ssl_context"]
        captured.append(tls)

        def read():
            tls._socket = sock
            started.set()
            finished.wait(timeout=2)
            return "ON"

        return MagicMock(get_host_power_status=read)

    monkeypatch.setattr(hpilo, "Ilo", make_client)
    monkeypatch.setattr(hp_ilo, "_OPERATION_TIMEOUT", 0.2)
    result = await backend().power_status()
    assert result.get("code") == "timeout"
    assert started.is_set() and finished.is_set()
    sock.shutdown.assert_called_once()
    assert_closed(conn, listener)
    with pytest.raises(TimeoutError):
        captured[0].wrap_socket(MagicMock(), server_hostname="127.0.0.1")


async def test_lost_jump_host_stops_the_operation():
    device = backend()
    device._config.get_ssh_host.return_value = None
    with pytest.raises(BMCTunnelError, match="missing"):
        await device.power_status()


async def test_no_forwarded_port_closes_partial_tunnel(tunnel):
    _, conn, listener = tunnel
    listener.get_port.return_value = 0
    with pytest.raises(BMCTunnelError):
        await backend().power_status()
    assert_closed(conn, listener)


async def test_ilo_power_acknowledgement_and_unknown_outcome():
    device = backend(jump=False)
    device._call = AsyncMock(side_effect=[None, TimeoutError()])
    first = await device.power_on()
    assert first["state"] == "requested"
    device._call.assert_awaited_once_with("set_host_power", host_power=True)
    failed = await device.power_reset()
    assert failed["code"] == "timeout" and failed["state"] == "unknown"


async def test_ilo_empty_log_and_healthy_device():
    device = backend(jump=False)
    payload = {"health_at_a_glance": {"fans": {"status": "Ok"}}}
    device._call = AsyncMock(side_effect=[{}, payload, ["test", "server", None]])
    assert await device.event_log() == {"events": [], "total": 0}
    assert await device.health() == payload
    assert (await device.server_info())["code"] == "invalid_response"
