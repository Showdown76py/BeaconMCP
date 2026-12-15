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
    assert sftp.file.bytes_read <= cap + ssh_client._SFTP_CHUNK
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
