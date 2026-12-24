import errno
import os
import sys
from pathlib import Path

import pytest

from beaconmcp import auth, transfers
from beaconmcp.proxmox.system import _publish_staged
from beaconmcp.ssh import client as ssh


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


@pytest.mark.skipif(sys.platform != "linux", reason="exercises Linux atomic rename")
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
