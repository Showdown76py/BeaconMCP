"""One-shot download links (``proxmox_download_link``).

Mirror image of ``test_upload_links.py``: the fake SSH client serves "guest"
files from memory, so the pull path (``pct exec .. head -c`` + SFTP for a CT,
SFTP for a VM), the size cap and the checksum run for real without a guest.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.routing import Route

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp import audit, transfers  # noqa: E402
from beaconmcp.proxmox import system  # noqa: E402
from beaconmcp.ssh.client import SFTPTooLarge  # noqa: E402

NODE = "pve1"
CT = 201
STOPPED_CT = 202
VM = 300  # a QEMU VM reached over SSH
SRC = "/root/shot.png"
PAYLOAD = bytes(range(256)) * 40  # 10 KiB, every byte value


class FakeMCP:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


class FakeProxmox:
    def __init__(self, tmp_path: Path, max_mb: int = 1, public_url: str | None = "https://beacon.example") -> None:
        self._config = SimpleNamespace(
            server=SimpleNamespace(transfers_dir=tmp_path / "staging", transfers_max_mb=max_mb),
            features=SimpleNamespace(dashboard=SimpleNamespace(public_url=public_url)),
        )

    def get(self, node: str, path: str, **_: Any) -> dict[str, Any]:
        if path == f"nodes/{node}/lxc/{CT}/status/current":
            return {"status": "running"}
        if path == f"nodes/{node}/lxc/{STOPPED_CT}/status/current":
            return {"status": "stopped"}
        if path == f"nodes/{node}/qemu/{VM}/status/current":
            return {"status": "running"}
        return {"error": "Configuration file does not exist"}


class FakeSSH:
    """Serves files out of ``guest_files`` (CT) and ``vm_files`` (VM)."""

    def __init__(self) -> None:
        self.guest_files: dict[str, bytes] = {SRC: PAYLOAD}
        self.vm_files: dict[str, bytes] = {SRC: PAYLOAD}
        self.node_files: dict[str, bytes] = {}
        self.pulls = 0  # data movements: copy out of a CT + SFTP out of a VM
        self.sftp_gets = 0
        self.commands: list[str] = []
        self.symlinks: dict[str, str] = {}  # guest path -> target path
        self.kinds: dict[str, str] = {}  # guest path -> `stat %F` (default: regular file)
        self.lie_size: dict[str, int] = {}  # what a pre-flight stat claims
        self.staging_dir: Path | None = None
        self.peak_staged = 0  # most bytes ever on disk in the staging folder
        self.peak_node = 0  # biggest copy ever written to the node's /tmp
        self.peak_read = 0  # most bytes one SFTP read took out of its source
        self.sftp_caps: list[int | None] = []  # max_bytes of every sftp_get
        self.sftp_delay = 0.0

    def resolve(self, host: str) -> str:
        if host != str(VM):
            raise KeyError(host)
        return "192.0.2.30"

    async def sftp_get(
        self, host: str, remote_path: str, local_path: str, max_bytes: int | None = None,
        *, expected: os.stat_result | None = None,
    ) -> None:
        # Same contract as SSHClient.sftp_get: with max_bytes, the read stops
        # one byte past the cap and raises, leaving the partial file behind.
        self.sftp_gets += 1
        self.sftp_caps.append(max_bytes)
        files = self.vm_files if host == str(VM) else self.node_files
        data = files[self.symlinks.get(remote_path, remote_path) if host == str(VM) else remote_path]
        if max_bytes is not None and len(data) > max_bytes:
            data = data[: max_bytes + 1]
            self.peak_read = max(self.peak_read, len(data))
            Path(local_path).write_bytes(data)
            raise SFTPTooLarge(remote_path, max_bytes)
        self.peak_read = max(self.peak_read, len(data))
        Path(local_path).write_bytes(data)
        if self.staging_dir is not None:
            on_disk = sum(f.stat().st_size for f in self.staging_dir.rglob("*") if f.is_file())
            self.peak_staged = max(self.peak_staged, on_disk)
        if self.sftp_delay:
            await asyncio.sleep(self.sftp_delay)  # let a parallel mint run

    async def sftp_remove(self, host: str, remote_path: str) -> None:
        self.node_files.pop(remote_path, None)

    @asynccontextmanager
    async def staging_file(self, host):
        remote_path = f"/tmp/beaconmcp-{uuid.uuid4().hex}/payload"
        try:
            yield remote_path
        finally:
            await self.sftp_remove(host, remote_path)

    def _stat(self, files: dict[str, bytes], argv: list[str]) -> dict[str, Any]:
        # Like GNU stat: without -L a symlink reports itself, with -L its target.
        follow = "-L" in argv
        path = argv[-1]
        if path in self.symlinks and not follow:
            return {"exit_code": 0, "stdout": f"{len(self.symlinks[path])} symbolic link\n"}
        path = self.symlinks.get(path, path) if follow else path
        if path not in files:
            return {"exit_code": 1, "stderr": "No such file"}
        size = self.lie_size.get(path, len(files[path]))
        if "%s %F" not in argv:  # plain `stat -c %s`
            return {"exit_code": 0, "stdout": f"{size}\n"}
        return {"exit_code": 0, "stdout": f"{size} {self.kinds.get(path, 'regular file')}\n"}

    async def exec_command(self, host: str, command: str, timeout: int = 60) -> dict[str, Any]:
        argv = shlex.split(command)
        self.commands.append(command)
        if argv[:6] == ["umask", "077", "&&", "set", "-C", "&&"]:
            argv = argv[6:]
        if argv[:2] == ["pct", "pull"]:
            self.pulls += 1
            src = self.symlinks.get(argv[3], argv[3])
            self.node_files[argv[4]] = self.guest_files[src]
            self.peak_node = max(self.peak_node, len(self.node_files[argv[4]]))
            return {"exit_code": 0, "stdout": "", "stderr": ""}
        if argv[:2] == ["pct", "exec"] and argv[4:6] == ["head", "-c"] and argv[-2] == ">":
            # pct exec <vmid> -- head -c <n> -- <src> > <node file>
            self.pulls += 1
            src = self.symlinks.get(argv[8], argv[8])
            if src not in self.guest_files:
                return {"exit_code": 1, "stdout": "", "stderr": "head: cannot open"}
            self.node_files[argv[-1]] = self.guest_files[src][: int(argv[6])]
            self.peak_node = max(self.peak_node, len(self.node_files[argv[-1]]))
            return {"exit_code": 0, "stdout": "", "stderr": ""}
        if argv[0] == "stat" and host == NODE:  # a file the node itself holds
            return self._stat(self.node_files, argv)
        if argv[:2] == ["pct", "exec"]:
            files, rest = self.guest_files, argv[4:]
        elif host == str(VM):
            files, rest = self.vm_files, argv
        else:
            return {"exit_code": 1, "stderr": f"unexpected command: {command}"}
        if rest[0] == "stat":
            return self._stat(files, rest)
        if rest[:2] == ["sh", "-c"]:
            data = files[self.symlinks.get(rest[-1], rest[-1])][: int(rest[-2])]
            return {"exit_code": 0, "stdout": f"{hashlib.sha256(data).hexdigest()}  -\n"}
        return {"exit_code": 1, "stderr": f"unexpected command: {command}"}


class FakeClock:
    """The store's injectable clock: tests move time, nothing global is patched."""

    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _app(trusted: tuple[str, ...] = ()) -> Starlette:
    return Starlette(routes=[
        Route(
            transfers.DOWNLOAD_PATH_PREFIX + "{token}",
            transfers.make_download_endpoint(trusted),
            methods=transfers.DOWNLOAD_METHODS,
        ),
    ])


@pytest.fixture
def make_env(tmp_path: Path):
    created: list[SimpleNamespace] = []

    def build(max_mb: int = 1) -> SimpleNamespace:
        clock = FakeClock()
        transfers._download_store = transfers.DownloadLinkStore(clock=clock)
        mcp, proxmox, ssh = FakeMCP(), FakeProxmox(tmp_path, max_mb=max_mb), FakeSSH()
        system.register_system_tools(mcp, proxmox, ssh)
        app = _app()
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://beacon.example")
        ssh.staging_dir = tmp_path / "staging"
        env = SimpleNamespace(
            tools=mcp.tools, ssh=ssh, http=http, app=app,
            staging=tmp_path / "staging", proxmox=proxmox, clock=clock,
        )
        created.append(env)
        return env

    yield build
    transfers.register_pusher(None)


@pytest.fixture
def env(make_env):
    return make_env()


def _staged(env) -> list[str]:
    d = env.staging / transfers.DOWNLOAD_SUBDIR
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


async def _mint(env, **kw: Any) -> dict[str, Any]:
    args = {"node": NODE, "vmid": CT, "source": SRC, **kw}
    return await env.tools["proxmox_download_link"](**args)


def _token_of(res: dict[str, Any]) -> str:
    return res["url"].rsplit("/", 1)[1]


# --- link store --------------------------------------------------------------


def _issue(store, tmp_path: Path, **kw: Any):
    staged = tmp_path / f"dlink-{len(list(tmp_path.iterdir())):012x}"
    staged.write_bytes(b"x" * kw.pop("size", 10))
    args = dict(
        node=NODE, vmid=CT, source=SRC, filename="a.png", staged_path=staged,
        size=staged.stat().st_size, sha256=None, max_total_bytes=1 << 20,
    )
    args.update(kw)
    return store.issue(**args)


def test_claim_is_single_use(tmp_path: Path) -> None:
    store = transfers.DownloadLinkStore()
    link = _issue(store, tmp_path)
    assert store.claim(link.token) is link
    assert store.claim(link.token) is None


def test_expired_link_cannot_be_claimed_and_its_file_goes(tmp_path: Path) -> None:
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=60)
    assert link.staged_path.exists()
    clock.advance(61)
    assert store.claim(link.token) is None
    assert store.get(link.link_id).status == "expired"
    assert not link.staged_path.exists()


def test_sweep_removes_expired_files_without_any_request(tmp_path: Path) -> None:
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=60)
    assert link._timer is not None and link._timer.daemon
    link._timer.cancel()
    clock.advance(61)
    store.sweep()
    assert not link.staged_path.exists()
    assert store.get(link.link_id).status == "expired"


def test_the_expiry_timer_is_armed_at_mint_and_runs_the_sweep(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # An unused link must lose its file at the TTL even if nobody ever calls
    # the store again: the timer armed by issue() is what does it.
    armed: list[Any] = []

    class FakeTimer:
        def __init__(self, interval: float, function: Any) -> None:
            self.interval, self.function, self.daemon, self.started = interval, function, False, False
            armed.append(self)

        def start(self) -> None:
            self.started = True

        def cancel(self) -> None:
            self.started = False

    monkeypatch.setattr(transfers.threading, "Timer", FakeTimer)
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=120)
    (timer,) = armed
    assert timer.started and timer.daemon and timer.interval == 121
    clock.advance(121)
    timer.function()  # what the real timer does when it fires
    assert not link.staged_path.exists()
    assert store.get(link.link_id).status == "expired"


def test_a_stalled_download_expires_and_frees_its_budget(tmp_path: Path) -> None:
    # A client that keeps the connection open but stops reading must not hold
    # the file and the byte budget for ever.
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=60, size=500)
    assert store.claim(link.token) is link
    clock.advance(60 + transfers.MAX_TTL - 1)
    assert store.get(link.link_id).status == "downloading"
    assert link.staged_path.exists() and store.pending_bytes() == 500
    clock.advance(2)
    assert store.get(link.link_id).status == "error"
    assert not link.staged_path.exists()
    assert store.pending_bytes() == 0


def test_late_completion_cannot_replace_the_stalled_download_result(tmp_path):
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=60)
    assert store.claim(link.token) is link
    clock.advance(61 + transfers.MAX_TTL)
    store.sweep()
    store.finish(link, {"status": "success"})
    assert store.get(link.link_id).status == "error"
    assert store.pending_bytes() == 0


def test_active_zero_length_download_still_uses_a_slot(tmp_path, monkeypatch):
    monkeypatch.setattr(transfers, "MAX_PENDING_LINKS", 1)
    store = transfers.DownloadLinkStore()
    link = _issue(store, tmp_path, size=0)
    assert store.claim(link.token) is link
    try:
        with pytest.raises(RuntimeError, match="pending download links"):
            store.check_capacity()
    finally:
        store.finish(link, {"status": "success"})
    store.check_capacity()


def test_link_id_collision_cannot_replace_another_staged_file(tmp_path):
    store = transfers.DownloadLinkStore()
    first = _issue(store, tmp_path)
    with pytest.raises(RuntimeError, match="link ID"):
        _issue(store, tmp_path, link_id=first.link_id)
    assert store.get(first.link_id) is first
    assert store.claim(first.token) is first
    store.finish(first, {"status": "success"})


def test_expiry_is_audited_without_the_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(audit, "emit", lambda event, **kw: events.append((event, kw)))
    clock = FakeClock()
    store = transfers.DownloadLinkStore(clock=clock)
    link = _issue(store, tmp_path, ttl=60)
    store.sweep()
    assert events == []  # still pending
    clock.advance(61)
    store.sweep()
    store.sweep()  # only once
    assert [(e, kw["status"], kw["link_id"]) for e, kw in events] == [
        ("transfer.download", "expired", link.link_id),
    ]
    assert link.token not in json.dumps(events, default=str)


def test_ttl_is_clamped(tmp_path: Path) -> None:
    store = transfers.DownloadLinkStore()
    link = _issue(store, tmp_path, ttl=10**9)
    assert link.expires_at - link.created_at <= transfers.MAX_TTL + 1
    link2 = _issue(store, tmp_path, ttl=1)
    assert link2.expires_at - link2.created_at >= transfers.MIN_TTL - 1


def test_pending_links_are_capped(tmp_path: Path) -> None:
    store = transfers.DownloadLinkStore()
    for _ in range(transfers.MAX_PENDING_LINKS):
        _issue(store, tmp_path)
    with pytest.raises(RuntimeError, match="pending download links"):
        _issue(store, tmp_path)
    with pytest.raises(RuntimeError, match="pending download links"):
        store.check_capacity()


def test_pending_bytes_are_capped(tmp_path: Path) -> None:
    store = transfers.DownloadLinkStore()
    _issue(store, tmp_path, size=600, max_total_bytes=1000)
    assert store.pending_bytes() == 600
    with pytest.raises(RuntimeError, match="staged"):
        _issue(store, tmp_path, size=600, max_total_bytes=1000)


def test_public_view_never_leaks_the_token(tmp_path: Path) -> None:
    link = _issue(transfers.DownloadLinkStore(), tmp_path)
    assert link.token not in repr(link.public())
    assert link.token not in repr(link)


# --- filename sanitizing ------------------------------------------------------


def test_safe_filename_strips_hostile_characters() -> None:
    name = transfers.safe_filename('a"\r\nX: y.png')
    assert name.isascii() and '"' not in name and "\r" not in name and "\n" not in name
    assert name.endswith("y.png")


def test_safe_filename_drops_invisible_and_bidi_characters() -> None:
    # U+202E would make `invoice<RLO>gnp.exe` display as `invoiceexe.png`.
    name = transfers.safe_filename("invoice\u202egnp.exe\u200b\u2028\u2029")
    assert name == "invoicegnp.exe"
    assert transfers.safe_filename("caf\u00e9 \u2603.png") == "caf\u00e9 \u2603.png"  # real text stays


@pytest.mark.parametrize("raw", ["", ".", "..", "/", "...", "\x00\x01", "\u202e\u200b"])
def test_safe_filename_never_empty_or_dots(raw: str) -> None:
    assert transfers.safe_filename(raw) == "download"


def test_safe_filename_drops_directories() -> None:
    assert transfers.safe_filename("../../etc/passwd") == "passwd"
    assert transfers.safe_filename("C:\\x\\shot.png") == "shot.png"


@pytest.mark.parametrize(("raw", "name"), [
    ("A\ud800\x85B.txt", "AB.txt"),
    ("a:b?.bin", "a_b_.bin"),
    ("PRN", "_PRN"),
    ("cOn.txt", "_cOn.txt"),
    ("Lpt1.zip", "_Lpt1.zip"),
    ("conduit.txt", "conduit.txt"),
])
def test_attachment_name_is_portable_and_header_safe(raw, name):
    cleaned = transfers.safe_filename(raw)
    assert cleaned == name
    assert transfers.content_disposition(cleaned) == f'attachment; filename="{name}"'


# --- proxmox_download_link + HTTP route ---------------------------------------


async def test_mint_then_get_returns_exact_bytes_once(env) -> None:
    res = await _mint(env)
    assert res["status"] == "success"
    assert res["url"].startswith("https://beacon.example/transfers/download/")
    assert res["size"] == len(PAYLOAD)
    assert res["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    assert res["filename"] == "shot.png"
    assert res["link_id"] and res["expires_at"]
    assert len(_staged(env)) == 1  # staged under the link, not the source name

    resp = await env.http.get(res["url"])
    assert resp.status_code == 200
    assert resp.content == PAYLOAD
    assert resp.headers["content-type"] == "application/octet-stream"
    assert resp.headers["content-length"] == str(len(PAYLOAD))
    assert resp.headers["content-disposition"].startswith('attachment; filename="shot.png"')
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["cache-control"] == "no-store"

    # Spent: a second request gets the same 404 as an unknown token.
    again = await env.http.get(res["url"])
    assert again.status_code == 404
    assert _staged(env) == []  # the staged copy is gone after the send

    status = await env.tools["proxmox_download_link"](link_id=res["link_id"])
    assert status["status"] == "success"
    assert status["result"]["bytes"] == len(PAYLOAD)


async def test_get_handles_a_multi_chunk_file(make_env) -> None:
    env = make_env(max_mb=4)
    big = b"\xab\xcd" * (1_300_000)  # 2.6 MB, several chunks
    env.ssh.guest_files[SRC] = big
    res = await _mint(env)
    resp = await env.http.get(res["url"])
    assert resp.status_code == 200
    assert resp.content == big
    assert resp.headers["content-length"] == str(len(big))


async def test_qemu_vm_download(env) -> None:
    res = await _mint(env, vmid=VM)
    assert res["status"] == "success"
    resp = await env.http.get(res["url"])
    assert resp.content == PAYLOAD


async def test_head_does_not_consume_the_token(env) -> None:
    res = await _mint(env)
    head = await env.http.head(res["url"])
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-length"] == str(len(PAYLOAD))
    assert head.headers["content-disposition"].startswith("attachment;")
    # Still pending, still downloadable.
    assert (await env.tools["proxmox_download_link"](link_id=res["link_id"]))["status"] == "pending"
    assert (await env.http.get(res["url"])).content == PAYLOAD
    # HEAD on a spent token is the same 404.
    assert (await env.http.head(res["url"])).status_code == 404


async def test_other_methods_are_405_and_keep_the_token(env) -> None:
    res = await _mint(env)
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        resp = await env.http.request(method, res["url"], content=b"x")
        assert resp.status_code == 405, method
    assert (await env.http.get(res["url"])).content == PAYLOAD


async def test_unknown_token_is_404_without_detail(env) -> None:
    resp = await env.http.get(transfers.DOWNLOAD_PATH_PREFIX + "nope")
    assert resp.status_code == 404
    assert resp.headers["cache-control"] == "no-store"
    assert "nope" not in resp.text
    unknown = resp.text
    # Spent and expired links answer with the very same body.
    res = await _mint(env)
    await env.http.get(res["url"])
    assert (await env.http.get(res["url"])).text == unknown


async def test_expired_token_is_404_and_the_staged_file_is_gone(env) -> None:
    res = await _mint(env, expires_in=60)
    assert len(_staged(env)) == 1
    env.clock.advance(61)
    resp = await env.http.get(res["url"])
    assert resp.status_code == 404
    assert _staged(env) == []
    status = await env.tools["proxmox_download_link"](link_id=res["link_id"])
    assert status["status"] == "expired"


async def test_too_big_source_is_refused_before_any_transfer(env) -> None:
    env.ssh.guest_files[SRC] = b"x" * (2 * 1024 * 1024)  # cap is 1 MB
    res = await _mint(env)
    assert res["status"] == "error"
    assert "transfers_max_mb" in res["error"]
    assert env.ssh.pulls == 0 and env.ssh.sftp_gets == 0
    assert _staged(env) == []


async def test_too_big_vm_source_is_refused_before_any_transfer(env) -> None:
    env.ssh.vm_files[SRC] = b"x" * (2 * 1024 * 1024)
    res = await _mint(env, vmid=VM)
    assert res["status"] == "error"
    assert env.ssh.sftp_gets == 0
    assert _staged(env) == []


async def test_pending_link_cap_refuses_before_any_transfer(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transfers, "MAX_PENDING_LINKS", 2)
    for _ in range(2):
        assert (await _mint(env))["status"] == "success"
    pulls = env.ssh.pulls
    res = await _mint(env)
    assert res["status"] == "error"
    assert "pending download links" in res["error"]
    assert env.ssh.pulls == pulls
    assert len(_staged(env)) == 2


async def test_cumulative_staged_bytes_are_capped(env) -> None:
    env.ssh.guest_files[SRC] = b"y" * 600_000  # cap is 1 MiB
    assert (await _mint(env))["status"] == "success"
    pulls = env.ssh.pulls
    res = await _mint(env)  # 600 KB more would exceed 1 MiB in total
    assert res["status"] == "error"
    assert "staged" in res["error"]
    assert env.ssh.pulls == pulls  # refused before moving the data
    assert len(_staged(env)) == 1


async def test_budget_comes_back_once_a_link_is_used(env) -> None:
    env.ssh.guest_files[SRC] = b"y" * 600_000
    first = await _mint(env)
    assert (await _mint(env))["status"] == "error"
    await env.http.get(first["url"])
    assert (await _mint(env))["status"] == "success"


async def test_status_by_link_id_has_no_token(env) -> None:
    res = await _mint(env)
    status = await env.tools["proxmox_download_link"](link_id=res["link_id"])
    assert status["status"] == "pending"
    assert status["link_id"] == res["link_id"]
    assert _token_of(res) not in json.dumps(status)
    unknown = await env.tools["proxmox_download_link"](link_id="nope")
    assert unknown["status"] == "error"


async def test_hostile_filename_is_sanitized_in_the_header(env) -> None:
    hostile = '/tmp/a"\r\nX: y.png'
    env.ssh.guest_files[hostile] = PAYLOAD
    res = await _mint(env, source=hostile)
    assert res["status"] == "success"
    assert '"' not in res["filename"] and "\r" not in res["filename"] and "\n" not in res["filename"]
    resp = await env.http.get(res["url"])
    assert resp.status_code == 200
    disp = resp.headers["content-disposition"]
    assert "\r" not in disp and "\n" not in disp
    assert "x" not in {k.lower() for k in resp.headers}  # no injected header
    assert disp.count('"') == 2
    assert disp.startswith("attachment; filename=")


async def test_mint_validates_arguments(env) -> None:
    assert (await _mint(env, source="relative.png"))["status"] == "error"
    assert (await env.tools["proxmox_download_link"](node="", vmid=0, source=SRC))["status"] == "error"
    assert (await _mint(env, vmid=999))["status"] == "error"
    stopped = await _mint(env, vmid=STOPPED_CT)
    assert stopped["status"] == "error" and "stopped" in stopped["error"]
    # A download pulls from the guest: the message must not talk about pushing.
    assert "pulled from a running guest" in stopped["error"] and "pushed" not in stopped["error"]
    missing = await _mint(env, source="/nope")
    assert missing["status"] == "error"
    assert _staged(env) == []


async def test_mint_needs_ssh(tmp_path: Path) -> None:
    transfers._download_store = transfers.DownloadLinkStore()
    mcp = FakeMCP()
    system.register_system_tools(mcp, FakeProxmox(tmp_path), None)
    res = await mcp.tools["proxmox_download_link"](node=NODE, vmid=CT, source=SRC)
    assert res["status"] == "error" and "SSH" in res["error"]


async def test_mint_falls_back_to_a_relative_url_with_a_warning(tmp_path: Path) -> None:
    transfers._download_store = transfers.DownloadLinkStore()
    mcp, ssh = FakeMCP(), FakeSSH()
    system.register_system_tools(mcp, FakeProxmox(tmp_path, public_url=None), ssh)
    res = await mcp.tools["proxmox_download_link"](node=NODE, vmid=CT, source=SRC)
    assert res["url"].startswith("/transfers/download/")
    assert "Public URL unknown" in res["warning"]


async def test_checksum_can_be_skipped(env) -> None:
    res = await _mint(env, verify_checksum=False)
    assert res["status"] == "success"
    assert res["sha256"] is None
    assert (await env.http.get(res["url"])).content == PAYLOAD


async def test_interrupted_send_spends_the_link_and_cleans_up(make_env) -> None:
    env = make_env(max_mb=4)
    env.ssh.guest_files[SRC] = b"z" * 3_000_000
    res = await _mint(env)
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        await asyncio.sleep(3600)  # nothing more from the client; no busy loop
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if message["type"] == "http.response.body" and len(sent) > 2:
            raise OSError("client went away")

    scope = {
        "type": "http", "method": "GET", "path": "/transfers/download/" + _token_of(res),
        "raw_path": b"", "query_string": b"", "headers": [], "scheme": "https",
        "server": ("beacon.example", 443), "client": ("203.0.113.9", 4444),
        "http_version": "1.1", "root_path": "",
    }
    try:  # a vanished client ends the ASGI call one way or another
        await env.app(scope, receive, send)
    except Exception:  # noqa: BLE001
        pass

    status = await env.tools["proxmox_download_link"](link_id=res["link_id"])
    assert status["status"] == "error"
    assert status["result"]["bytes"] == transfers._SEND_CHUNK
    assert _staged(env) == []
    assert (await env.http.get(res["url"])).status_code == 404


@pytest.mark.parametrize("failure", ["first-body", "final-body", "stall"])
async def test_delivery_success_requires_the_last_send_to_finish(env, failure, monkeypatch):
    monkeypatch.setattr(transfers, "_SEND_TIMEOUT", 0.02, raising=False)
    result = await _mint(env)
    scope = {
        "type": "http", "method": "GET", "path": httpx.URL(result["url"]).path,
        "headers": [], "scheme": "https", "asgi": {"spec_version": "2.4"},
        "client": ("192.0.2.1", 1234), "server": ("fixture.invalid", 443),
        "http_version": "1.1", "query_string": b"",
    }

    async def receive():
        await asyncio.sleep(10)

    async def send(message):
        if message["type"] != "http.response.body":
            return
        if failure == "stall":
            await asyncio.sleep(10)
        if failure == "first-body" or not message.get("more_body"):
            raise OSError("receiver went away")

    try:
        async with asyncio.timeout(0.5) as deadline:
            await env.app(scope, receive, send)
    except Exception:
        pass
    assert not deadline.expired()
    status = await env.tools["proxmox_download_link"](link_id=result["link_id"])
    assert status["status"] == "error"
    assert status["result"]["bytes"] == (len(PAYLOAD) if failure == "final-body" else 0)
    assert not _staged(env)
    assert transfers.get_download_store().pending_bytes() == 0


@pytest.mark.parametrize("change", ["different-file", "changed-size", "symlink"])
async def test_download_refuses_a_replaced_or_changed_file_without_deleting_a_replacement(env, tmp_path, change):
    result = await _mint(env)
    link = transfers.get_download_store().get(result["link_id"])
    staged = link.staged_path
    if change == "different-file":
        replacement = tmp_path / "replacement"
        replacement.write_bytes(b"x" * len(PAYLOAD))
        replacement.replace(staged)
    elif change == "symlink":
        replacement = tmp_path / "other"
        replacement.write_bytes(b"x" * len(PAYLOAD))
        staged.unlink()
        staged.symlink_to(replacement)
    else:
        staged.write_bytes(b"short")
    assert (await env.http.head(result["url"])).status_code == 404
    assert (await env.http.get(result["url"])).status_code == 404
    assert link.status == "error"
    assert link.result["bytes"] == 0
    if change != "changed-size":
        assert staged.read_bytes() == b"x" * len(PAYLOAD)


async def test_audit_event_has_no_token(env, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(audit, "emit", lambda event, **kw: events.append((event, kw)))
    res = await _mint(env)
    await env.http.get(res["url"])
    dl = [kw for ev, kw in events if ev == "transfer.download"]
    assert len(dl) == 1
    assert dl[0]["status"] == "success" and dl[0]["bytes"] == len(PAYLOAD)
    assert dl[0]["link_id"] == res["link_id"] and dl[0]["source"] == SRC
    assert _token_of(res) not in json.dumps(events, default=str)


def _age(path: Path, seconds: float) -> None:
    t = time.time() - seconds
    os.utime(path, (t, t))


def test_sweep_requires_the_exact_orphan_name(tmp_path):
    directory = tmp_path / transfers.DOWNLOAD_SUBDIR
    directory.mkdir()
    unrelated = directory / "dlink-0123456789ab\n"
    unrelated.write_bytes(PAYLOAD)
    _age(unrelated, transfers.ORPHAN_AGE + 60)
    assert transfers.sweep_orphan_downloads(tmp_path) == 0
    assert unrelated.read_bytes() == PAYLOAD


def test_startup_sweep_removes_only_old_orphans_and_spares_live_files(tmp_path: Path) -> None:
    # check-startup imports the server module (and so runs this sweep) next to
    # a live server: a recent file may belong to a pending link and must live.
    d = tmp_path / transfers.DOWNLOAD_SUBDIR
    d.mkdir()
    old = d / "dlink-0123456789ab"
    old_part = d / "dlink-0123456789ac.part"
    fresh = d / "dlink-0123456789ad"
    fresh_part = d / "dlink-0123456789ae.part"
    odd = d / "dlink-notes.txt"  # not our naming: never touched
    for f in (old, old_part, fresh, fresh_part, odd):
        f.write_bytes(b"x")
    for f in (old, old_part, odd):
        _age(f, transfers.ORPHAN_AGE + 60)
    assert transfers.sweep_orphan_downloads(tmp_path) == 2
    assert sorted(p.name for p in d.iterdir()) == sorted([fresh.name, fresh_part.name, odd.name])
    assert transfers.sweep_orphan_downloads(tmp_path / "missing") == 0


async def test_registering_the_tools_spares_a_live_staged_file(tmp_path: Path) -> None:
    d = tmp_path / "staging" / transfers.DOWNLOAD_SUBDIR
    d.mkdir(parents=True)
    live, stale = d / "dlink-0123456789ab", d / "dlink-0123456789ac"
    live.write_bytes(b"x")
    stale.write_bytes(b"x")
    _age(stale, transfers.ORPHAN_AGE + 60)
    system.register_system_tools(FakeMCP(), FakeProxmox(tmp_path), FakeSSH())
    assert live.exists() and not stale.exists()


async def test_staged_files_live_out_of_reach_of_the_transit_tools(env) -> None:
    res = await _mint(env)
    name = _staged(env)[0]
    assert (env.staging / transfers.DOWNLOAD_SUBDIR / name).is_file()
    listed = env.tools["proxmox_list_transfers"]()
    assert listed["files"] == []  # the sub folder is not a transit file
    gone = env.tools["proxmox_delete_transfer"](name=name)
    assert gone["status"] == "error"
    # A caller cannot overwrite the sub folder or a staged name through dest.
    clobber = await env.tools["proxmox_download_file"](
        node=NODE, vmid=CT, source=SRC, dest=transfers.DOWNLOAD_SUBDIR, overwrite=True,
    )
    assert clobber["status"] == "error"
    assert (await env.http.get(res["url"])).content == PAYLOAD


@pytest.mark.parametrize("name", [
    ".DLINKS", ".CLIENTS", "Upload-0123456789AB", "fETCH-0123456789AB.PART",
    ".STAGE-" + "0" * 32 + ".PART",
])
async def test_staging_reserves_case_variants_on_all_volumes(env, name):
    result = await env.tools["proxmox_download_file"](NODE, VM, SRC, name, overwrite=True)
    assert result["status"] == "error" and "reserved" in result["error"]
    assert not env.staging.exists() or not list(env.staging.iterdir())


async def test_cleanup_after_rename_preserves_a_recreated_partial_path(env, monkeypatch):
    replacements = []

    def publish(part, dest):
        part.rename(dest)
        part.write_bytes(b"other writer")
        replacements.append(part)

    monkeypatch.setattr(transfers, "publish_noclobber", publish)
    result = await env.tools["proxmox_download_file"](NODE, VM, SRC, "final")
    assert result["status"] == "success"
    assert (env.staging / "final").read_bytes() == PAYLOAD
    assert replacements[0].read_bytes() == b"other writer"


# --- which paths skip the bearer ------------------------------------------------


@pytest.mark.parametrize("path", [
    "/transfers/download/" + "A" * 43,
    "/transfers/upload/" + "a-_9" * 10 + "xyz",
])
def test_link_path_matcher_accepts_exactly_a_token_path(path: str) -> None:
    assert transfers.is_link_path(path)


@pytest.mark.parametrize("path", [
    "/transfers/download/a/b",
    "/transfers/download/" + "A" * 43 + "/more",
    "/transfers/download/" + "A" * 42,
    "/transfers/download/" + "A" * 44,
    "/transfers/download/" + "A" * 42 + "%",
    "/transfers/download/",
    "/transfers/download",
    "/transfers/other/" + "A" * 43,
    "/x/transfers/download/" + "A" * 43,
])
def test_link_path_matcher_rejects_everything_wider(path: str) -> None:
    assert not transfers.is_link_path(path)


def test_both_minted_tokens_have_the_shape_the_matcher_expects(tmp_path: Path) -> None:
    link = _issue(transfers.DownloadLinkStore(), tmp_path)
    up = transfers.UploadLinkStore().issue(node=NODE, vmid=CT, dest="/x", max_bytes=1, staging_dir=tmp_path)
    assert transfers.is_link_path(transfers.DOWNLOAD_PATH_PREFIX + link.token)
    assert transfers.is_link_path(transfers.UPLOAD_PATH_PREFIX + up.token)


# --- access log never carries a live token -----------------------------------------


@pytest.fixture
def access_log_filter():
    transfers.install_access_log_redaction()
    yield
    lg = logging.getLogger("uvicorn.access")
    for f in list(lg.filters):
        if isinstance(f, transfers.RedactLinkTokens):
            lg.removeFilter(f)


def _access(logger: logging.Logger, method: str, path: str, status: int) -> None:
    # The very call shape uvicorn uses for its access line.
    logger.info('%s - "%s %s HTTP/%s" %d', "203.0.113.9:4444", method, path, "1.1", status)


def test_access_log_hides_link_tokens(access_log_filter, caplog: pytest.LogCaptureFixture) -> None:
    token = "A" * 43
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        lg = logging.getLogger("uvicorn.access")
        _access(lg, "HEAD", f"/transfers/download/{token}", 200)
        _access(lg, "GET", f"/transfers/upload/{token}?x=1", 405)
        _access(lg, "GET", "/health", 200)
    text = caplog.text
    assert token not in text
    assert "HEAD /transfers/download/<redacted> HTTP/1.1" in text
    assert "/transfers/upload/<redacted>" in text
    assert "GET /health HTTP/1.1" in text  # other lines are untouched


def test_access_log_filter_installs_once(access_log_filter) -> None:
    transfers.install_access_log_redaction()
    lg = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, transfers.RedactLinkTokens) for f in lg.filters) == 1


# --- parallel mints share one byte budget ----------------------------------------


async def test_parallel_mints_never_stage_more_than_the_cap(env) -> None:
    env.ssh.guest_files[SRC] = b"y" * 600_000  # cap is 1 MiB: only one fits
    env.ssh.sftp_delay = 0.05
    results = await asyncio.gather(*[_mint(env) for _ in range(5)])
    assert [r["status"] for r in results].count("success") == 1
    assert env.ssh.peak_staged <= 1024 * 1024
    assert len(_staged(env)) == 1


async def test_parallel_mints_within_the_budget_all_succeed(make_env) -> None:
    env = make_env(max_mb=4)
    env.ssh.sftp_delay = 0.02
    results = await asyncio.gather(*[_mint(env) for _ in range(5)])
    assert all(r["status"] == "success" for r in results)
    assert len({r["link_id"] for r in results}) == 5
    assert len(_staged(env)) == 5


# --- a cancelled mint leaves nothing behind -------------------------------------


class _Gate:
    """Make an SSH call block until released, to cancel a mint in mid-air."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def hold(self) -> None:
        self.entered.set()
        await self.release.wait()


async def _cancel_mint_during(env, op: str, **kw: Any) -> None:
    gate = _Gate()
    real = getattr(env.ssh, op)

    async def held(*a: Any, **k: Any) -> Any:
        if op == "sftp_get":
            await real(*a, **k)  # the partial file exists when the call is cut
        await gate.hold()
        return await real(*a, **k)

    setattr(env.ssh, op, held)
    task = asyncio.ensure_future(_mint(env, **kw))
    await asyncio.wait_for(gate.entered.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_cancelled_mint_during_the_sftp_leaves_no_file_on_either_side(env) -> None:
    await _cancel_mint_during(env, "sftp_get")
    assert _staged(env) == []
    assert env.ssh.node_files == {}
    assert transfers.get_download_store().pending_bytes() == 0


async def test_cancelled_vm_mint_leaves_no_part_file(env) -> None:
    await _cancel_mint_during(env, "sftp_get", vmid=VM)
    assert _staged(env) == []


async def test_cancelled_guest_copy_leaves_nothing_on_the_node(env) -> None:
    real = env.ssh.exec_command

    async def slow_pull(host: str, command: str, timeout: int = 60) -> dict[str, Any]:
        res = await real(host, command, timeout)
        if " -- head -c " in command:
            await asyncio.sleep(3600)
        return res

    env.ssh.exec_command = slow_pull
    task = asyncio.ensure_future(_mint(env))
    for _ in range(100):
        if env.ssh.node_files:
            break
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert env.ssh.node_files == {} and _staged(env) == []


async def test_a_mint_cancelled_after_the_pull_still_cleans_the_staged_file(env, monkeypatch: pytest.MonkeyPatch) -> None:
    def cancelled(self, **kw: Any):
        assert kw["staged_path"].exists()  # the pull is done: a real file to clean
        raise asyncio.CancelledError

    monkeypatch.setattr(transfers.DownloadLinkStore, "issue", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await _mint(env)
    assert _staged(env) == []


async def test_a_mint_that_loses_the_race_deletes_its_file(env, monkeypatch: pytest.MonkeyPatch) -> None:
    def lost(self, **kw: Any):
        raise RuntimeError("Too many pending download links (50).")

    monkeypatch.setattr(transfers.DownloadLinkStore, "issue", lost)
    res = await _mint(env)
    assert res["status"] == "error" and "pending download links" in res["error"]
    assert _staged(env) == []


# --- source checks (symlinks, special files, sizes that lie) -------------------


async def test_symlink_to_a_big_file_is_refused_before_any_transfer(env) -> None:
    env.ssh.guest_files["/root/big.iso"] = b"x" * (2 * 1024 * 1024)  # cap is 1 MB
    env.ssh.symlinks["/root/link"] = "/root/big.iso"
    res = await _mint(env, source="/root/link")
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert env.ssh.pulls == 0
    assert any("stat -L" in c for c in env.ssh.commands)
    assert _staged(env) == []


async def test_vm_symlink_to_a_big_file_is_refused_before_any_transfer(env) -> None:
    env.ssh.vm_files["/root/big.iso"] = b"x" * (2 * 1024 * 1024)  # cap is 1 MB
    env.ssh.symlinks["/root/link"] = "/root/big.iso"
    res = await _mint(env, vmid=VM, source="/root/link")
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert env.ssh.sftp_gets == 0
    assert any("stat -L" in c for c in env.ssh.commands)
    assert _staged(env) == []


async def test_a_hung_sftp_times_out_cleans_up_and_frees_the_mint_lock(env, monkeypatch: pytest.MonkeyPatch) -> None:
    real = env.ssh.sftp_get

    async def hang(*a: Any, **k: Any) -> None:
        await real(*a, **k)  # the partial file exists when the call is cut
        await asyncio.sleep(3600)

    monkeypatch.setattr(system, "_PULL_TIMEOUT", 0.2)
    env.ssh.sftp_get = hang
    for vmid in (CT, VM):
        res = await asyncio.wait_for(_mint(env, vmid=vmid), 5)
        assert res["status"] == "error" and "timed out" in res["error"]
        assert _staged(env) == []
        assert env.ssh.node_files == {}
    assert transfers.get_download_store().pending_bytes() == 0
    env.ssh.sftp_get = real  # the next mint must not wait on a stuck lock
    res = await asyncio.wait_for(_mint(env), 5)
    assert res["status"] == "success"


async def test_symlink_to_a_small_regular_file_is_followed(env) -> None:
    env.ssh.symlinks["/root/link"] = SRC
    res = await _mint(env, source="/root/link")
    assert res["status"] == "success" and res["size"] == len(PAYLOAD)


@pytest.mark.parametrize("kind", ["character special file", "fifo", "directory", "socket"])
async def test_special_files_are_refused(env, kind: str) -> None:
    env.ssh.guest_files["/dev/odd"] = b""
    env.ssh.kinds["/dev/odd"] = kind
    for vmid in (CT, VM):
        env.ssh.vm_files["/dev/odd"] = b""
        res = await _mint(env, vmid=vmid, source="/dev/odd")
        assert res["status"] == "error" and "regular file" in res["error"]
    assert env.ssh.pulls == 0 and env.ssh.sftp_gets == 0
    assert _staged(env) == []


async def test_an_empty_regular_file_is_fine(env) -> None:
    env.ssh.guest_files["/root/empty"] = b""
    env.ssh.kinds["/root/empty"] = "regular empty file"
    res = await _mint(env, source="/root/empty")
    assert res["status"] == "success" and res["size"] == 0


async def test_node_copy_is_measured_after_the_pull(env) -> None:
    # The pre-flight stat said "small", the pull produced a big file.
    env.ssh.guest_files[SRC] = b"x" * (2 * 1024 * 1024)
    env.ssh.lie_size[SRC] = 10
    res = await _mint(env)
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert env.ssh.sftp_gets == 0  # never streamed to the server
    assert env.ssh.node_files == {}  # the node's /tmp copy is gone
    assert _staged(env) == []


async def test_a_vm_file_that_grew_is_refused_after_the_transfer(env) -> None:
    env.ssh.vm_files[SRC] = b"x" * (2 * 1024 * 1024)
    env.ssh.lie_size[SRC] = 10
    res = await _mint(env, vmid=VM)
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert _staged(env) == []


# A source swapped between the pre-flight `stat -L` and the copy (say, for a
# symlink to /dev/zero) passes the size check. The copy itself must then stop
# one byte past the cap instead of running until the pull timeout.
CAP = 1024 * 1024  # make_env's transfers_max_mb=1
ENDLESS = b"\0" * (3 * CAP)  # stands in for /dev/zero: far more than the cap


async def test_a_ct_source_that_grows_after_the_stat_is_cut_at_the_cap(env) -> None:
    env.ssh.guest_files[SRC] = ENDLESS
    env.ssh.lie_size[SRC] = 10
    res = await _mint(env)
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert "grew past" in res["error"]
    assert env.ssh.peak_node <= CAP + 1  # never more than the cap on the node
    assert not any(c.startswith("pct pull") for c in env.ssh.commands)
    assert env.ssh.node_files == {} and _staged(env) == []


async def test_a_vm_source_that_grows_after_the_stat_is_cut_at_the_cap(env) -> None:
    env.ssh.vm_files[SRC] = ENDLESS
    env.ssh.lie_size[SRC] = 10
    res = await _mint(env, vmid=VM)
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert "grew past" in res["error"]
    assert env.ssh.peak_read <= CAP + 1  # the SFTP read stopped at the cap
    assert _staged(env) == []


async def test_download_file_cuts_a_growing_source_at_the_cap_too(env) -> None:
    env.ssh.guest_files[SRC] = ENDLESS
    env.ssh.vm_files[SRC] = ENDLESS
    env.ssh.lie_size[SRC] = 10
    for vmid in (CT, VM):
        res = await env.tools["proxmox_download_file"](node=NODE, vmid=vmid, source=SRC, dest="z.bin")
        assert res["status"] == "error" and "grew past" in res["error"]
        assert not (env.staging / "z.bin").exists()
        assert not (env.staging / "z.bin.part").exists()
    assert env.ssh.peak_node <= CAP + 1 and env.ssh.peak_read <= CAP + 1


async def test_every_sftp_read_carries_the_cap(env) -> None:
    for vmid in (CT, VM):
        res = await _mint(env, vmid=vmid)
        assert res["status"] == "success"
    assert len(env.ssh.sftp_caps) == 2
    assert all(cap is not None and cap <= CAP for cap in env.ssh.sftp_caps)


async def test_the_guest_copy_is_byte_for_byte_and_at_most_cap_plus_one(env) -> None:
    res = await _mint(env)
    assert res["status"] == "success" and res["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    copy = next(c for c in env.ssh.commands if " -- head -c " in c)
    assert copy.startswith("umask 077 && set -C && ")
    argv = shlex.split(copy)[6:]
    assert argv[:4] == ["pct", "exec", str(CT), "--"]
    assert argv[4:9] == ["head", "-c", str(CAP + 1), "--", SRC]


async def test_download_file_checks_the_size_after_the_transfer_too(env) -> None:
    env.ssh.vm_files[SRC] = b"x" * (2 * 1024 * 1024)
    env.ssh.lie_size[SRC] = 10
    res = await env.tools["proxmox_download_file"](node=NODE, vmid=VM, source=SRC, dest="big.bin")
    assert res["status"] == "error" and "transfers_max_mb" in res["error"]
    assert not (env.staging / "big.bin").exists()
    assert not (env.staging / "big.bin.part").exists()


async def test_download_file_refuses_a_too_big_source_and_special_files(env) -> None:
    env.ssh.guest_files[SRC] = b"x" * (2 * 1024 * 1024)
    big = await env.tools["proxmox_download_file"](node=NODE, vmid=CT, source=SRC, dest="big.bin")
    assert big["status"] == "error" and env.ssh.pulls == 0
    env.ssh.guest_files["/dev/odd"] = b""
    env.ssh.kinds["/dev/odd"] = "character special file"
    odd = await env.tools["proxmox_download_file"](node=NODE, vmid=CT, source="/dev/odd", dest="odd.bin")
    assert odd["status"] == "error" and "regular file" in odd["error"]


async def test_download_file_cleans_the_part_file_after_a_checksum_error(env) -> None:
    real = env.ssh.exec_command

    async def lying_sha(host: str, command: str, timeout: int = 60) -> dict[str, Any]:
        if "sha256sum" in command:
            return {"exit_code": 0, "stdout": "0" * 64 + "  x\n"}
        return await real(host, command, timeout)

    env.ssh.exec_command = lying_sha
    res = await env.tools["proxmox_download_file"](node=NODE, vmid=CT, source=SRC, dest="shot-copy.png")
    assert res["status"] == "error" and "Checksum mismatch" in res["error"]
    assert sorted(p.name for p in env.staging.iterdir() if p.is_file()) == []
    assert env.ssh.node_files == {}


async def test_download_file_still_works_after_the_refactor(env) -> None:
    res = await env.tools["proxmox_download_file"](node=NODE, vmid=CT, source=SRC, dest="shot-copy.png")
    assert res["status"] == "success"
    assert (env.staging / "shot-copy.png").read_bytes() == PAYLOAD
    assert res["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    assert res["checksum_verified"] is True


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_bounded_guest_checksum(env, vmid, tmp_path):
    if not shutil.which("sha256sum"):
        pytest.skip("requires sha256sum")
    res = await _mint(env, vmid=vmid)
    assert res["checksum_verified"]
    argv = shlex.split(next(c for c in env.ssh.commands if "sha256sum" in c))
    if vmid == CT:
        assert argv[:4] == ["pct", "exec", str(CT), "--"]
        argv = argv[4:]
    assert argv[-2:] == [str(CAP + 1), SRC]
    path = tmp_path / "source ' $x"
    path.write_bytes(b"x" * (CAP + 2))
    argv[-1] = str(path)
    digest = subprocess.check_output(argv, timeout=5).split()[0]
    assert digest.decode() == hashlib.sha256(b"x" * (CAP + 1)).hexdigest()
    path.unlink()
    assert subprocess.check_output(argv, timeout=5).startswith(b"read-error")


async def test_node_copy_is_private_even_with_permissive_umask(env, tmp_path):
    await _mint(env)
    copy = next(c for c in env.ssh.commands if " -- head -c " in c)
    target = tmp_path / "copy"
    command = copy.rsplit(" > ", 1)[0] + " > " + shlex.quote(str(target))
    script = "umask 000; pct() { printf data; }; " + command
    subprocess.run(["sh", "-c", script], check=True)
    assert target.read_bytes() == b"data"
    assert target.stat().st_mode & 0o777 == 0o600
    assert subprocess.run(["sh", "-c", script]).returncode != 0


@pytest.mark.parametrize('vmid', [CT, VM])
@pytest.mark.parametrize('suffix', ['', '.part'])
async def test_mint_cleanup_preserves_preexisting_staging_file(env, monkeypatch, vmid, suffix):
    monkeypatch.setattr(transfers, 'new_link_id', lambda: '0123456789ab')
    directory = env.staging / transfers.DOWNLOAD_SUBDIR
    directory.mkdir(parents=True, exist_ok=True)
    existing = directory / ('dlink-0123456789ab' + suffix)
    existing.write_bytes(b'preexisting')
    result = await _mint(env, vmid=vmid)
    assert result['status'] == 'error'
    assert existing.read_bytes() == b'preexisting'
    assert list(directory.iterdir()) == [existing]


async def test_authenticated_staging_separate_from_other_clients_and_stdio(env, monkeypatch):
    from beaconmcp import auth

    env.staging.mkdir(parents=True, exist_ok=True)
    (env.staging / 'legacy').write_bytes(b'legacy')
    list_files = env.tools['proxmox_list_transfers']
    delete = env.tools['proxmox_delete_transfer']
    download = env.tools['proxmox_download_file']
    monkeypatch.setattr(auth, 'current_client_id', lambda: 'alice')
    assert list_files()['files'] == []
    assert (await download(node=NODE, vmid=VM, source=SRC, dest='same'))['status'] == 'success'
    alice = Path(list_files()['transfers_dir'])
    assert alice.name == hashlib.sha256(b'alice').hexdigest()
    assert [row['name'] for row in list_files()['files']] == ['same']
    monkeypatch.setattr(auth, 'current_client_id', lambda: 'bob')
    assert list_files()['files'] == []
    assert delete(name='same')['status'] == 'error'
    assert (await download(node=NODE, vmid=VM, source=SRC, dest='same'))['status'] == 'success'
    assert delete(name='same')['status'] == 'success'
    assert (alice / 'same').exists()
    monkeypatch.setattr(auth, 'current_client_id', lambda: None)
    assert [row['name'] for row in list_files()['files']] == ['legacy']
    assert delete(name=transfers.CLIENT_SUBDIR)['status'] == 'error'


def test_sweep_checks_authenticated_staging_namespaces(tmp_path):
    owner_dir = tmp_path / transfers.CLIENT_SUBDIR / hashlib.sha256(b'alice').hexdigest()
    downloads = owner_dir / transfers.DOWNLOAD_SUBDIR
    downloads.mkdir(parents=True)
    old = downloads / 'dlink-0123456789ab.part'
    old.write_bytes(b'old')
    when = time.time() - transfers.ORPHAN_AGE - 1
    os.utime(old, (when, when))
    assert transfers.sweep_orphan_downloads(tmp_path) == 1
    assert not old.exists()

async def test_download_on_mount_without_hard_links(env, monkeypatch):
    import errno
    import os
    import sys

    if sys.platform not in ("linux", "darwin"):
        pytest.skip("requires the Linux or macOS atomic no-replace API")

    def refuse_hard_link(*args):
        raise OSError(errno.ENOTSUP, "hard links unsupported")

    monkeypatch.setattr(os, "link", refuse_hard_link)
    result = await env.tools["proxmox_download_file"](node=NODE, vmid=VM, source=SRC, dest="result.bin")
    assert result["status"] == "success"
    assert (env.staging / "result.bin").is_file()
    assert not (env.staging / "result.bin.part").exists()


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_download_file_publication_oserror_returns_safe_result(env, monkeypatch, vmid):
    import errno

    def refuse_publication(part, dest):
        raise OSError(errno.ENOTSUP, "atomic publication unsupported", "/private/staging/path")

    monkeypatch.setattr(transfers, "publish_noclobber", refuse_publication)
    result = await env.tools["proxmox_download_file"](node=NODE, vmid=vmid, source=SRC, dest="result.bin")
    assert result["status"] == "error"
    assert "Could not stage the download" in result["error"]
    assert "/private/staging/path" not in result["error"]
    assert not list(env.staging.iterdir())
    assert not env.ssh.node_files


async def test_download_file_preserves_permission_failure(env, monkeypatch):
    from beaconmcp import auth

    monkeypatch.setattr(auth, "current_client_id", lambda: None)
    token = auth.current_bearer_token.set("expired-test-token")
    try:
        with pytest.raises(PermissionError):
            await env.tools["proxmox_download_file"](node=NODE, vmid=VM, source=SRC, dest="result.bin")
    finally:
        auth.current_bearer_token.reset(token)
    assert env.ssh.sftp_gets == 0


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_download_file_does_not_replace_concurrent_destination(env, monkeypatch, vmid):
    publish = transfers.publish_noclobber

    def concurrent_publication(part, dest):
        dest.write_bytes(b"existing")
        publish(part, dest)

    monkeypatch.setattr(transfers, "publish_noclobber", concurrent_publication)
    result = await env.tools["proxmox_download_file"](node=NODE, vmid=vmid, source=SRC, dest="result.bin")
    assert result["status"] == "error" and "already exists" in result["error"]
    assert (env.staging / "result.bin").read_bytes() == b"existing"
    assert [p.name for p in env.staging.iterdir()] == ["result.bin"]
    assert not env.ssh.node_files


@pytest.mark.parametrize("vmid", [CT, VM])
@pytest.mark.parametrize("failed", [
    {"exit_code": 1, "stderr": "checksum command failed"},
    {"exit_code": None, "status": "timeout"},
    {"exit_code": 0, "stdout": "  "},
])
async def test_failed_checksums_never_fall_back_to_an_unverified_download(env, vmid, failed, monkeypatch):
    original = env.ssh.exec_command

    async def checksum(host, command, timeout):
        if "sha256sum" in command:
            return failed
        return await original(host, command, timeout)

    monkeypatch.setattr(env.ssh, "exec_command", checksum)
    result = await _mint(env, vmid=vmid)
    assert result["status"] == "error" and "checksum" in result["error"].lower()
    assert env.ssh.sftp_gets == 0 and not _staged(env)


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_missing_checksum_utility_is_reported_as_unverified(env, vmid, monkeypatch):
    original = env.ssh.exec_command

    async def missing(host, command, timeout):
        if "sha256sum" in command:
            return {"exit_code": 127}
        return await original(host, command, timeout)

    monkeypatch.setattr(env.ssh, "exec_command", missing)
    result = await _mint(env, vmid=vmid)
    assert result["status"] == "success" and not result["checksum_verified"]
    assert "sha256sum" in result["warning"]
    assert (await env.http.get(result["url"])).content == PAYLOAD


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_short_copy_never_publishes_even_with_checksums_off(env, vmid, monkeypatch):
    async def short(host, remote_path, local_path, **kwargs):
        Path(local_path).write_bytes(b"partial")

    monkeypatch.setattr(env.ssh, "sftp_get", short)
    result = await _mint(env, vmid=vmid, verify_checksum=False)
    assert result["status"] == "error"
    assert not _staged(env) and not env.ssh.node_files


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_active_part_is_hidden_and_unavailable_to_transit_tools(env, vmid, monkeypatch):
    original = env.ssh.sftp_get
    observations = []

    async def during(host, remote_path, local_path, **kwargs):
        await original(host, remote_path, local_path, **kwargs)
        name = Path(local_path).name
        listing = env.tools["proxmox_list_transfers"]()
        deletion = env.tools["proxmox_delete_transfer"](name)
        observations.append((listing["files"], deletion["status"]))

    monkeypatch.setattr(env.ssh, "sftp_get", during)
    result = await env.tools["proxmox_download_file"](NODE, vmid, SRC, "final")
    assert observations == [([], "error")]
    assert result["status"] == "success"
    assert (env.staging / "final").read_bytes() == PAYLOAD


@pytest.mark.parametrize("vmid", [CT, VM])
async def test_publication_failure_is_safe_for_minted_links(env, vmid, monkeypatch):
    def fail(part, dest):
        raise OSError("private-local-path")

    monkeypatch.setattr(transfers, "publish_noclobber", fail)
    result = await _mint(env, vmid=vmid)
    assert result["status"] == "error" and "private-local-path" not in repr(result)
    assert not _staged(env) and not env.ssh.node_files


async def test_guest_checked_only_once_inside_the_mint_lock(env, monkeypatch):
    calls = []
    original = env.proxmox.get

    def track(node, path, **params):
        calls.append(path)
        return original(node, path, **params)

    monkeypatch.setattr(env.proxmox, "get", track)
    result = await _mint(env)
    assert (await env.http.get(result["url"])).content == PAYLOAD
    assert calls == [f"nodes/{NODE}/qemu/{CT}/status/current", f"nodes/{NODE}/lxc/{CT}/status/current"]


async def test_replaced_partial_is_neither_published_nor_deleted(env, monkeypatch, tmp_path):
    replacement = tmp_path / "replacement"
    replacement.write_bytes(PAYLOAD)
    new_path = []

    async def switched(host, remote, local, **kwargs):
        replacement.replace(local)
        new_path.append(Path(local))

    monkeypatch.setattr(env.ssh, "sftp_get", switched)
    result = await _mint(env, vmid=VM, verify_checksum=False)
    assert result["status"] == "error"
    assert new_path[0].read_bytes() == PAYLOAD
    assert transfers.get_download_store().pending_bytes() == 0


async def test_expired_request_never_publishes_or_issues_a_link(env, monkeypatch):
    from beaconmcp import auth

    identity = ["operator"]
    original = env.ssh.sftp_get

    async def expire(*args, **kwargs):
        await original(*args, **kwargs)
        identity[0] = None

    monkeypatch.setattr(auth, "current_client_id", lambda: identity[0])
    monkeypatch.setattr(env.ssh, "sftp_get", expire)
    context = auth.current_bearer_token.set("fixture")
    try:
        with pytest.raises(PermissionError):
            await _mint(env)
        assert not any(path.is_file() for path in env.staging.rglob("*"))
        assert transfers.get_download_store().pending_bytes() == 0
    finally:
        auth.current_bearer_token.reset(context)


def test_cleanup_refuses_a_recycled_inode_of_a_different_type(tmp_path, monkeypatch):
    staged = tmp_path / "staged"
    staged.write_text("fixture")
    owned = staged.stat()
    staged.unlink()
    replacement = tmp_path / "other"
    replacement.write_text("replacement")
    staged.symlink_to(replacement)
    # ext4 can immediately reuse the old regular file's inode
    monkeypatch.setattr(os.path, "samestat", lambda *_: True)
    transfers.unlink_owned(staged, owned)
    assert staged.is_symlink() and staged.read_bytes() == b"replacement"


async def test_download_will_not_remove_a_substituted_regular_file(env, tmp_path, monkeypatch):
    result = await _mint(env)
    link = transfers.get_download_store().get(result["link_id"])
    path = link.staged_path
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"replacement")
    replacement.replace(path)
    monkeypatch.setattr(os.path, "samestat", lambda *_: True)
    assert (await env.http.get(result["url"])).status_code == 404
    assert path.read_bytes() == b"replacement"
