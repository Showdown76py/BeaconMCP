import errno
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from beaconmcp import auth, transfers
from beaconmcp.proxmox.system import _publish_staged
from beaconmcp.ssh import client as ssh
from beaconmcp.ssh import tools as ssh_tools


def test_session_and_link_status_are_owner_scoped(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(ssh, "_ssh_sessions", {
        "one": ssh.SSHExecSession("one", "host", "command", owner="alice"),
        "two": ssh.SSHExecSession("two", "host", "command", owner="bob"),
    })
    monkeypatch.setattr(auth, "current_client_id", lambda: "alice")
    assert [row["exec_id"] for row in ssh.SSHClient.list_sessions()] == ["one"]
    store = transfers.UploadLinkStore()
    link = store.issue(node="p1", vmid=1, dest="/dummy", max_bytes=1024, staging_dir=tmp_path)
    assert store.get(link.link_id) is link
    assert ssh.SSHClient.get_session("one").owner == "alice"
    monkeypatch.setattr(auth, "current_client_id", lambda: "bob")
    assert [row["exec_id"] for row in ssh.SSHClient.list_sessions()] == ["two"]
    assert ssh.SSHClient.get_session("one") is None
    assert store.get(link.link_id) is None


def test_publish_no_overwrite(tmp_path: Path):
    dest = tmp_path / "existing"
    dest.write_bytes(b"old")
    part = tmp_path / "part"
    part.write_bytes(b"new")
    with pytest.raises(FileExistsError):
        _publish_staged(part, dest, False)
    assert dest.read_bytes() == b"old"
    _publish_staged(part, dest, True)
    assert dest.read_bytes() == b"new"


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="requires the Linux or macOS atomic no-replace API")
def test_no_hard_links_preserves_atomic_no_replace(monkeypatch, tmp_path: Path):
    part = tmp_path / "part"
    part.write_bytes(b"complete contents")
    dest = tmp_path / "dest"
    dest.write_bytes(b"existing")

    def refuse_hard_link(*args):
        raise OSError(errno.ENOTSUP, "hard links unsupported")

    monkeypatch.setattr(os, "link", refuse_hard_link)
    with pytest.raises(FileExistsError):
        _publish_staged(part, dest, False)
    assert part.read_bytes() == b"complete contents"
    assert dest.read_bytes() == b"existing"

    dest.unlink()
    _publish_staged(part, dest, False)
    assert not part.exists()
    assert dest.read_bytes() == b"complete contents"
    assert dest.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("at_deadline", [False, True])
async def test_ssh_wait_retains_id_but_no_output_when_authorization_expires(monkeypatch, at_deadline):
    owner = ["alice"]
    monkeypatch.setattr(auth, "current_client_id", lambda: owner[0])
    session = ssh.SSHExecSession("new-id", "test-host", "dummy", stdout="sensitive-output", owner="alice")
    monkeypatch.setattr(ssh, "_ssh_sessions", {"new-id": session})
    now = [time.time()]
    monkeypatch.setattr(ssh_tools, "time", SimpleNamespace(time=lambda: now[0]))

    async def start(host, command):
        return session.exec_id

    async def expire(seconds):
        owner[0] = None
        session.status = "completed"
        session.exit_code = 0
        if at_deadline:
            now[0] += 2

    monkeypatch.setattr(ssh_tools, "asyncio", SimpleNamespace(sleep=expire))
    registered = {}

    def tool():
        def register(fn):
            registered[fn.__name__] = fn
            return fn
        return register

    ssh_tools.register_ssh_tools(SimpleNamespace(tool=tool), SimpleNamespace(exec_command_async=start))
    run = registered["ssh_run"]
    token = auth.current_bearer_token.set("synthetic-token")
    try:
        result = await run(host="test-host", command="dummy", timeout=1)
        assert result["status"] == "error" and result["exec_id"] == "new-id"
        assert "same client" in result["error"]
        assert "stdout" not in result and "command" not in result and "host" not in result
        with pytest.raises(PermissionError):
            await run(exec_id="new-id")
        owner[0] = "bob"
        assert (await run(exec_id="new-id"))["status"] == "error"
        owner[0] = "alice"
        resumed = await run(exec_id="new-id")
        assert resumed["status"] == "ok" and resumed["stdout"] == "sensitive-output"
    finally:
        auth.current_bearer_token.reset(token)
