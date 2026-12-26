"""Unit tests for the generic IPMI backend (mocked subprocess)."""

from __future__ import annotations

import asyncio
import sys
from unittest.mock import AsyncMock, patch

import pytest

from beaconmcp.bmc.ipmi import GenericIPMIBackend
from beaconmcp.config import (
    BMCDevice,
    Config,
    FeaturesConfig,
    PVENode,
    ServerConfig,
)


def _cfg() -> Config:
    return Config(
        server=ServerConfig(),
        pve_nodes=[
            PVENode(
                name="pve1",
                host="pve1.example.com",
                token_id="root@pam!beaconmcp",
                token_secret="x",
            )
        ],
        bmc_devices=[],
        ssh=None,
        features=FeaturesConfig(),
        verify_ssl=False,
        infrastructure={},
    )


def _backend() -> GenericIPMIBackend:
    device = BMCDevice(
        id="rack1-ipmi",
        type="ipmi",
        host="10.0.0.11",
        user="admin",
        password="pw",
    )
    return GenericIPMIBackend(device, _cfg())


class _FakeProc:
    def __init__(self, stdout: bytes, stderr: bytes = b"", rc: int = 0) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = rc
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_data(stdout)
        self.stdout.feed_eof()

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    async def wait(self):
        return self.returncode


@pytest.mark.asyncio
async def test_power_on_calls_ipmitool_with_correct_argv() -> None:
    backend = _backend()
    fake_proc = _FakeProc(b"Chassis Power Control: Up/On\n")
    mock = AsyncMock(return_value=fake_proc)

    with patch("asyncio.create_subprocess_exec", mock):
        result = await backend.power_on()

    mock.assert_awaited_once()
    assert mock.await_args is not None
    argv = mock.await_args.args
    assert argv[0] == "ipmitool"
    assert "-H" in argv and "10.0.0.11" in argv
    assert "-U" in argv and "admin" in argv
    assert argv[-3:] == ("chassis", "power", "on")
    assert result["action"] == "power_on"
    assert result["result"] == "success"


@pytest.mark.asyncio
async def test_password_never_appears_in_argv() -> None:
    """The BMC password must travel via IPMI_PASSWORD, not `-P` on argv.

    argv is readable by every local user through /proc/<pid>/cmdline.
    """
    backend = _backend()
    mock = AsyncMock(return_value=_FakeProc(b"Chassis Power is on\n"))

    with patch("asyncio.create_subprocess_exec", mock):
        await backend.power_status()

    argv = mock.await_args.args
    assert "-P" not in argv
    assert "pw" not in argv
    assert "-E" in argv
    assert mock.await_args.kwargs["env"]["IPMI_PASSWORD"] == "pw"


@pytest.mark.parametrize("configured, host, port", [
    ("ipmi.example.invalid:1623", "ipmi.example.invalid", "1623"),
    ("[2001:db8::1]:1623", "2001:db8::1", "1623"),
    ("2001:db8::1", "2001:db8::1", None),
])
async def test_ipmi_passes_the_host_and_custom_port_separately(configured, host, port):
    device = BMCDevice("lab", "ipmi", configured, "reader", "dummy")
    backend = GenericIPMIBackend(device, _cfg())
    mock = AsyncMock(return_value=_FakeProc(b"Chassis Power is on\n"))
    with patch("asyncio.create_subprocess_exec", mock):
        assert (await backend.power_status())["power_status"] == "on"
    argv = mock.await_args.args
    assert argv[argv.index("-H") + 1] == host
    if port:
        assert argv[argv.index("-p") + 1] == port
    else:
        assert "-p" not in argv
    assert "dummy" not in argv


@pytest.mark.asyncio
async def test_power_status_parses_on_off() -> None:
    backend = _backend()
    fake_proc = _FakeProc(b"Chassis Power is on\n")
    with patch(
        "asyncio.create_subprocess_exec",
        AsyncMock(return_value=fake_proc),
    ):
        result = await backend.power_status()
    assert result["power_status"] == "on"

    fake_proc = _FakeProc(b"Chassis Power is off\n")
    with patch(
        "asyncio.create_subprocess_exec",
        AsyncMock(return_value=fake_proc),
    ):
        result = await backend.power_status()
    assert result["power_status"] == "off"


@pytest.mark.asyncio
async def test_missing_ipmitool_binary_returns_error() -> None:
    backend = _backend()
    with patch(
        "asyncio.create_subprocess_exec",
        AsyncMock(side_effect=FileNotFoundError()),
    ):
        result = await backend.power_on()
    assert "error" in result
    assert "ipmitool" in result["error"]


@pytest.mark.asyncio
async def test_event_log_limits_output() -> None:
    backend = _backend()
    lines = "\n".join(f"event {i}" for i in range(60)).encode()
    fake_proc = _FakeProc(lines)
    with patch(
        "asyncio.create_subprocess_exec",
        AsyncMock(return_value=fake_proc),
    ):
        result = await backend.event_log(limit=10)
    assert result["total"] == 10
    assert result["events"][0] == "event 50"
    assert result["events"][-1] == "event 59"


async def test_ipmi_isolates_the_configured_password(monkeypatch):
    monkeypatch.setenv("IPMITOOL_PASSWORD", "conflicting")
    monkeypatch.setenv("OTHER_CREDENTIAL", "unrelated")
    proc = AsyncMock(return_value=_FakeProc(b"Chassis Power is on"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", proc)
    await _backend().power_status()
    options = proc.await_args.kwargs
    assert options["env"]["IPMI_PASSWORD"] == "pw"
    assert "IPMITOOL_PASSWORD" not in options["env"]
    assert "OTHER_CREDENTIAL" not in options["env"]
    assert options["stdin"] == asyncio.subprocess.DEVNULL


@pytest.mark.parametrize(
    "text", [b"", b"Power is on hold", b"Chassis Power is off\nChassis Power is on"]
)
async def test_incomplete_or_conflicting_power_state_is_not_a_reading(
    monkeypatch, text
):
    proc = AsyncMock(return_value=_FakeProc(text))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", proc)
    result = await _backend().power_status()
    assert result["code"] == "invalid_response"
    assert result["power_status"] == "unknown"


@pytest.mark.parametrize(
    ("cmd", "args", "expected"),
    [
        ("power_off", (), ("chassis", "power", "soft")),
        ("power_off", (True,), ("chassis", "power", "off")),
        ("power_on", (), ("chassis", "power", "on")),
        ("power_reset", (), ("chassis", "power", "reset")),
        ("health", (), ("sdr", "elist")),
        ("server_info", (), ("fru", "list")),
        ("event_log", (5,), ("sel", "list", "last", "5")),
        ("event_log", (0,), ("sel", "list", "last", "1")),
        ("event_log", (999,), ("sel", "list", "last", "200")),
    ],
)
async def test_ipmi_subcommands(monkeypatch, cmd, args, expected):
    proc = AsyncMock(return_value=_FakeProc(b"synthetic response"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", proc)
    result = await getattr(_backend(), cmd)(*args)
    assert "error" not in result
    assert proc.await_args.args[-len(expected) :] == expected
    if cmd.startswith("power"):
        assert result["state"] == "requested"


async def test_ipmi_errors_omit_backend_output(monkeypatch):
    failed = _FakeProc(b"private stdout", b"private stderr", rc=1)
    proc = AsyncMock(side_effect=[failed, OSError("private detail")])
    monkeypatch.setattr(asyncio, "create_subprocess_exec", proc)
    for _ in range(2):
        result = await _backend().power_reset()
        assert "error" in result
        assert "private" not in str(result)


@pytest.mark.parametrize("failure", ["cancel", "timeout", "too_large"])
async def test_ipmi_reaps_local_child_on_interruption(monkeypatch, failure):
    import beaconmcp.bmc.ipmi as ipmi

    started = asyncio.Event()
    spawn = asyncio.create_subprocess_exec
    children = []
    job = (
        "print('x' * 200000)"
        if failure == "too_large"
        else "import time; time.sleep(0.5)"
    )

    async def synthetic_child(*args, **kwargs):
        proc = await spawn(sys.executable, "-c", job, **kwargs)
        children.append(proc)
        started.set()
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", synthetic_child)
    monkeypatch.setattr(
        ipmi, "_TIMEOUT", 0.1 if failure == "timeout" else 3, raising=False
    )
    monkeypatch.setattr(ipmi, "_MAX_OUTPUT", 1024, raising=False)
    task = asyncio.create_task(_backend().health())
    try:
        await asyncio.wait_for(started.wait(), 2)
        if failure == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            result = await asyncio.wait_for(task, 4)
            assert result.get("code") == failure
        assert children[0].returncode is not None
    finally:
        for child in children:
            if child.returncode is None:
                child.kill()
                await child.communicate()


async def test_ipmi_rejects_overlapping_power_actions():
    backend = _backend()
    started = asyncio.Event()
    finish = asyncio.Event()

    async def hold(*args):
        started.set()
        await finish.wait()
        return {"stdout": "acknowledged"}

    backend._run = AsyncMock(side_effect=hold)
    task = asyncio.create_task(backend.power_on())
    try:
        await started.wait()
        assert (await asyncio.wait_for(backend.power_reset(), 1))["code"] == "busy"
    finally:
        finish.set()
        await task
    backend._run.assert_awaited_once_with("chassis", "power", "on")
    assert (await backend.power_reset())["state"] == "requested"
