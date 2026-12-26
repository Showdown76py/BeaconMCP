import asyncio
import base64
import time
from types import SimpleNamespace

import pytest

from beaconmcp import auth, transfers
from beaconmcp.proxmox import system
from beaconmcp.ssh.client import SSHExecSession


class FixtureGuest:
    def __init__(self):
        self.qemu = {"status": "running", "vmid": 100}
        self.lxc = {"status": "running", "vmid": 100}
        self.start = {"pid": 42}
        self.responses = [{"exited": 1, "exitcode": 0, "out-data": "ok"}]
        self.observed = []
        self.pause = 0

    def get(self, node, path, **params):
        self.observed.append(path)
        if path.endswith("/status/current"):
            return self.qemu if "/qemu/" in path else self.lxc
        if path.endswith("/agent/get-osinfo"):
            return {"result": {"id": "debian"}}
        assert path.endswith("/agent/exec-status") and params["pid"] == 42
        if self.pause:
            time.sleep(self.pause)
        return self.responses.pop(0) if self.responses else {"error": "already reaped"}

    def post(self, node, path, **params):
        self.observed.append(path)
        assert path.endswith("/agent/exec")
        return self.start


@pytest.fixture
def fixture(monkeypatch):
    guest = FixtureGuest()
    tools = {}
    registry = SimpleNamespace(
        tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn)
    )
    calls = []

    async def start(host, command):
        calls.append((host, command))
        return "fixture-key"

    ssh = SimpleNamespace(
        exec_command_async=start,
        get_session=lambda key: SSHExecSession(
            key, "p1", "diagnostic", status="completed", exit_code=0
        ),
    )
    monkeypatch.setattr(transfers, "_pusher", None)
    monkeypatch.setattr(system, "_exec_sessions", {})
    system.register_system_tools(registry, guest, ssh)
    return SimpleNamespace(
        guest=guest,
        tools=tools,
        run=tools["proxmox_run"],
        calls=calls,
    )


@pytest.mark.parametrize(
    "reply",
    [
        {"error": "node offline"},
        {"status": "stopped"},
        {"status": "running", "vmid": 101},
        {"status": "running", "type": "lxc"},
        {"status": "running", "node": "p2"},
        {},
        None,
    ],
)
async def test_guest_must_be_verified_running_before_dispatch(fixture, reply):
    fixture.guest.qemu = reply
    result = await fixture.run("p1", 100, "diagnostic", wait=False)
    assert result["status"] == "error"
    assert fixture.guest.observed == ["nodes/p1/qemu/100/status/current"]
    assert not fixture.calls and not system._exec_sessions


async def test_verified_container_uses_ssh_and_keeps_command_together(fixture):
    fixture.guest.qemu = {"error": "Configuration file does not exist"}
    result = await fixture.run("p1", 100, "fixture check")
    assert result["status"] == "ok" and "host" not in result
    assert fixture.calls == [("p1", "pct exec 100 -- sh -c 'fixture check'")]


@pytest.mark.parametrize(
    "reply", [
        None, {}, {"pid": 0}, {"pid": -1}, {"pid": True}, {"pid": "42"},
        {"pid": 42, "errors": ["failed"]}, {"pid": 42, "partial": True},
        {"pid": 42, "node": "p2"}, {"pid": 42, "vmid": 101}, {"pid": 42, "type": "lxc"},
    ]
)
async def test_no_running_session_without_a_valid_pid(fixture, reply):
    fixture.guest.start = reply
    result = await fixture.run("p1", 100, "diagnostic", wait=False)
    assert result["status"] == "failed" and "unconfirmed" in result["error"]
    assert (await fixture.run(exec_id=result["exec_id"]))["status"] == "failed"
    assert not any(path.endswith("exec-status") for path in fixture.guest.observed)


async def test_consistent_guest_and_pid_metadata_preserves_the_receipt(fixture):
    identity = {"node": "p1", "vmid": "100", "type": "qemu", "pid": 42, "errors": []}
    fixture.guest.start = identity
    fixture.guest.responses = [{**identity, "exited": True, "exitcode": 0, "out-data": "ok"}]
    result = await fixture.run("p1", 100, "diagnostic")
    assert result["status"] == "ok" and result["stdout"] == "ok"


@pytest.mark.parametrize(
    "reply", [
        None, {}, {"exited": "0"}, {"error": "node offline"},
        {"exited": 1, "exitcode": 0, "pid": 43},
        {"exited": 1, "exitcode": 0, "errors": ["failed"]},
        {"exited": 1, "exitcode": 0, "partial": True},
        {"exited": 1, "exitcode": 0, "vmid": 101},
        {"exited": 1, "exitcode": 0, "node": "p2"},
    ]
)
async def test_poll_failure_is_retryable_without_resubmitting_the_command(
    fixture, reply
):
    fixture.guest.responses.insert(0, reply)
    start = await fixture.run("p1", 100, "diagnostic", wait=False)
    failed = await fixture.run(exec_id=start["exec_id"])
    assert failed["status"] == "error" and failed["exec_id"] == start["exec_id"]
    assert "poll" in failed["error"] and "stdout" not in failed
    assert (await fixture.run(exec_id=start["exec_id"]))["status"] == "ok"
    assert fixture.guest.observed.count("nodes/p1/qemu/100/agent/exec") == 1


@pytest.mark.parametrize(
    "reply",
    [
        {},
        {"signal": 15},
        {"exitcode": 7},
        {"exitcode": False},
        {"exitcode": 0, "signal": 15},
        {"exitcode": 0, "out-data": "%%%", "out-data-encoding": "base64"},
        {"exitcode": 0, "err-data": {"detail": "unknown"}},
    ],
)
async def test_invalid_or_unsuccessful_exit_is_terminal(fixture, reply):
    fixture.guest.responses = [{"exited": True, **reply}]
    result = await fixture.run("p1", 100, "diagnostic")
    assert result["status"] == "failed" and result["error"]
    assert (await fixture.run(exec_id=result["exec_id"])) == result


async def test_simultaneous_polls_reap_exactly_once_and_preserve_both_streams(fixture):
    fixture.guest.pause = 0.02
    fixture.guest.responses = [
        {
            "exited": True,
            "exitcode": 0,
            "out-data": "message",
            "err-data": base64.b64encode(b"notice").decode(),
            "err-data-encoding": "base64",
            "err-truncated": 1,
        }
    ]
    start = await fixture.run("p1", 100, "diagnostic", wait=False)
    replies = await asyncio.gather(
        *(fixture.run(exec_id=start["exec_id"]) for _ in range(6))
    )
    assert fixture.guest.observed.count("nodes/p1/qemu/100/agent/exec-status") == 1
    assert all(r == replies[0] for r in replies)
    result = replies[0]
    assert result["stdout"] == "message" and result["stderr"] == "notice"
    assert result["stderr_truncated"] and not result["stdout_truncated"]


async def test_completion_returned_on_the_last_poll_wins_over_timeout(fixture):
    start = await fixture.run("p1", 100, "diagnostic", wait=False)
    system._exec_sessions[start["exec_id"]].started_at -= 601
    result = await fixture.run(exec_id=start["exec_id"])
    assert result["status"] == "ok"
    assert (await fixture.run(exec_id=start["exec_id"])) == result


async def test_abandoned_running_sessions_are_pruned(fixture):
    start = await fixture.run("p1", 100, "diagnostic", wait=False)
    system._exec_sessions[start["exec_id"]].started_at -= system._EXEC_SESSION_TTL + 1
    system._prune_exec_sessions()
    assert start["exec_id"] not in system._exec_sessions


async def test_command_limit_is_checked_before_any_post_and_freed_on_completion(
    fixture, monkeypatch
):
    monkeypatch.setattr(system, "_EXEC_SESSION_LIMIT", 1)
    first = await fixture.run("p1", 100, "diagnostic", wait=False)
    denied = await fixture.run("p1", 100, "diagnostic", wait=False)
    assert denied["status"] == "error" and "limit" in denied["error"]
    assert fixture.guest.observed.count("nodes/p1/qemu/100/agent/exec") == 1
    assert (await fixture.run(exec_id=first["exec_id"]))["status"] == "ok"
    assert (await fixture.run("p1", 100, "diagnostic", wait=False))[
        "status"
    ] == "running"
    assert first["exec_id"] not in system._exec_sessions


async def test_monitoring_timeout_does_not_claim_to_have_stopped_the_guest_process(
    fixture,
):
    fixture.guest.responses = [{"exited": 0}, {"exited": 0}]
    start = await fixture.run("p1", 100, "diagnostic", wait=False)
    assert (await fixture.run(exec_id=start["exec_id"]))["status"] == "running"
    system._exec_sessions[start["exec_id"]].started_at -= 601
    result = await fixture.run(exec_id=start["exec_id"])
    assert result["status"] == "timeout" and "unconfirmed" in result["error"]


async def test_large_guest_command_outputs_report_local_truncation(
    fixture, monkeypatch
):
    monkeypatch.setattr(system, "_EXEC_STREAM_LIMIT", 4)
    fixture.guest.responses = [{"exited": 1, "exitcode": 0, "out-data": "contents"}]
    reply = await fixture.run("p1", 100, "diagnostic")
    assert reply["status"] == "ok" and reply["stdout"] == "cont"
    assert reply["stdout_truncated"] and not reply["stderr_truncated"]


async def test_auth_expiring_while_a_status_read_is_in_flight_hides_the_result(
    fixture, monkeypatch
):
    owner = ["operator"]
    original = fixture.guest.get

    def expire(node, path, **params):
        result = original(node, path, **params)
        if path.endswith("exec-status"):
            owner[0] = None
        return result

    monkeypatch.setattr(fixture.guest, "get", expire)
    monkeypatch.setattr(auth, "current_client_id", lambda: owner[0])
    token = auth.current_bearer_token.set("fixture")
    try:
        result = await fixture.run("p1", 100, "diagnostic")
        assert result["status"] == "error" and result["exec_id"]
        assert "stdout" not in result and "command" not in result
        owner[0] = "operator"
        assert (await fixture.run(exec_id=result["exec_id"]))["stdout"] == "ok"
    finally:
        auth.current_bearer_token.reset(token)
