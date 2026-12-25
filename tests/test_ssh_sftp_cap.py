"""SSHClient.sftp_get with max_bytes: the read stops one byte past the cap.

The source can change between a size check and the copy (a regular file
swapped for a symlink to /dev/zero), so the cap has to hold during the read
itself, not only in a stat beforehand.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from beaconmcp.ssh import client as ssh_client
from beaconmcp.ssh.client import SFTPTooLarge, SSHClient


class FakeRemoteFile:
    def __init__(self, data: bytes | None) -> None:
        self._data = data  # None: endless zeros, like /dev/zero
        self._pos = 0
        self.bytes_read = 0
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        assert size > 0, "an unbounded read() would follow /dev/zero forever"
        if self._data is None:
            chunk = b"\0" * size
        else:
            chunk = self._data[self._pos:self._pos + size]
            self._pos += len(chunk)
        self.bytes_read += len(chunk)
        return chunk

    async def __aenter__(self) -> FakeRemoteFile:
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.closed = True


class FakeSFTP:
    def __init__(self, data: bytes | None) -> None:
        self.file = FakeRemoteFile(data)
        self.data = data
        self.gets: list[tuple[str, str]] = []
        self.opened: list[tuple[str, str]] = []

    def open(self, path: str, mode: str) -> FakeRemoteFile:
        self.opened.append((path, mode))
        return self.file

    async def get(self, remote: str, local: str) -> None:
        self.gets.append((remote, local))
        Path(local).write_bytes(self.data or b"")


class FakeConn:
    def __init__(self, sftp: FakeSFTP) -> None:
        self._sftp = sftp

    @asynccontextmanager
    async def start_sftp_client(self):
        yield self._sftp


def _client(sftp: FakeSFTP) -> SSHClient:
    client = SSHClient.__new__(SSHClient)

    @asynccontextmanager
    async def use(identifier: str):
        yield FakeConn(sftp)

    client._use_connection = use  # type: ignore[method-assign]
    return client


async def test_an_endless_source_stops_one_chunk_past_the_cap(tmp_path: Path) -> None:
    sftp = FakeSFTP(None)
    cap = 3 * ssh_client._SFTP_CHUNK + 5
    dest = tmp_path / "out.part"
    with pytest.raises(SFTPTooLarge) as err:
        await _client(sftp).sftp_get("h", "/dev/zero", str(dest), max_bytes=cap)
    assert err.value.limit == cap and err.value.path == "/dev/zero"
    assert sftp.file.bytes_read == cap + 1
    assert dest.stat().st_size <= cap  # nothing past the cap reaches the disk
    assert sftp.file.closed and sftp.gets == []


@pytest.mark.parametrize("extra", [0, 1])
async def test_the_cap_is_inclusive(tmp_path: Path, extra: int) -> None:
    cap = 2 * ssh_client._SFTP_CHUNK + 7
    data = bytes(range(256)) * (cap // 256 + 1)
    data = data[: cap + extra]
    sftp = FakeSFTP(data)
    dest = tmp_path / "out.part"
    if extra:
        with pytest.raises(SFTPTooLarge):
            await _client(sftp).sftp_get("h", "/f", str(dest), max_bytes=cap)
    else:
        await _client(sftp).sftp_get("h", "/f", str(dest), max_bytes=cap)
        assert dest.read_bytes() == data  # byte for byte, exactly cap bytes


async def test_an_empty_file_under_a_zero_cap_is_fine(tmp_path: Path) -> None:
    sftp = FakeSFTP(b"")
    dest = tmp_path / "out.part"
    await _client(sftp).sftp_get("h", "/f", str(dest), max_bytes=0)
    assert dest.read_bytes() == b""


async def test_without_a_cap_the_plain_parallel_get_is_kept(tmp_path: Path) -> None:
    sftp = FakeSFTP(b"abc")
    dest = tmp_path / "out"
    await _client(sftp).sftp_get("h", "/f", str(dest))
    assert sftp.gets == [("/f", str(dest))] and sftp.opened == []
    assert dest.read_bytes() == b"abc"


async def test_capped_get_does_not_follow_a_replaced_local_file(tmp_path):
    dest = tmp_path / "out.part"
    original = tmp_path / "original"
    original.write_bytes(b"unchanged")
    dest.symlink_to(original)
    with pytest.raises(OSError):
        await _client(FakeSFTP(b"new")).sftp_get("h", "/f", str(dest), max_bytes=8)
    assert original.read_bytes() == b"unchanged"


class FixtureUpload:
    def __init__(self):
        self.payload = bytearray()
        self.modes = []
        self.on_write = lambda: None

    @asynccontextmanager
    async def open(self, path, mode, **kwargs):
        self.modes.append(mode)
        yield self

    async def write(self, chunk):
        self.payload.extend(chunk)
        self.on_write()
        return len(chunk)


async def test_upload_checks_the_file_identity_before_opening_the_destination(tmp_path):
    path = tmp_path / "src"
    path.write_bytes(b"old")
    expected = path.lstat()
    replacement = tmp_path / "new"
    replacement.write_bytes(b"new")
    replacement.replace(path)
    remote = FixtureUpload()
    with pytest.raises(OSError):
        await _client(remote).sftp_put("h", str(path), "/f", expected=expected)
    assert not remote.modes


async def test_growing_upload_never_sends_new_bytes(tmp_path):
    src = tmp_path / "src"
    initial = b"x" * (ssh_client._SFTP_PUT_CHUNK + 1)
    src.write_bytes(initial)
    remote = FixtureUpload()

    def grow():
        with src.open("ab") as file:
            file.write(b"more")

    remote.on_write = grow
    with pytest.raises(OSError):
        await _client(remote).sftp_put("h", str(src), "/f", expected=src.lstat())
    assert remote.payload == initial


async def test_failed_node_reservation_does_not_cleanup_someone_elses_path():
    class Collision:
        async def mkdir(self, path, attrs):
            raise FileExistsError

        async def remove(self, path):
            pytest.fail("the existing file is not ours")

        async def rmdir(self, path):
            pytest.fail("the existing directory is not ours")

    with pytest.raises(FileExistsError):
        async with _client(Collision()).staging_file("h"):
            pytest.fail("the directory reservation failed")


async def test_stalled_remote_cleanup_has_a_deadline(monkeypatch):
    import asyncio

    monkeypatch.setattr(ssh_client, "_SSH_CLEANUP_TIMEOUT", 0.01, raising=False)
    removed = []

    class Stalled:
        async def mkdir(self, path, attrs):
            assert attrs.permissions == 0o700

        async def remove(self, path):
            removed.append(path)
            await asyncio.sleep(10)

    async with asyncio.timeout(0.5):
        async with _client(Stalled()).staging_file("h") as path:
            assert path.startswith("/tmp/beaconmcp-")
    assert removed == [path]
