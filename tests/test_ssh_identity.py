from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest

from beaconmcp.config import SSHHost
from beaconmcp.ssh import client as ssh
from beaconmcp.ssh.client import (
    HostKeyPolicy,
    SSHHostResolutionError,
    _connect_to_host,
    _pinned_keys,
    _TofuClient,
)


@pytest.fixture
def ssh_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    home = tmp_path / ".ssh"
    home.mkdir(mode=0o700)
    return home


async def _connection_options(*, config=(), **kwargs):
    # use asyncssh.connect defaults without opening a socket
    return await asyncssh.SSHClientConnectionOptions.construct(None, config=config, **kwargs)


@pytest.mark.parametrize("auth", ["password", "key"])
async def test_declared_ssh_target_and_auth_ignore_local_defaults(monkeypatch, ssh_home, auth):
    (ssh_home / "config").write_text("Host target.invalid\n  HostName other.invalid\n  ForwardAgent yes\n")
    monkeypatch.setenv("SSH_AUTH_SOCK", str(ssh_home / "agent"))
    key = ssh_home / "declared"
    asyncssh.generate_private_key("ssh-ed25519").write_private_key(key)
    spec = SSHHost(
        name="endpoint", host="target.invalid", port=2222, user="operator",
        password="fixture" if auth == "password" else None,
        key_file=str(key) if auth == "key" else None,
    )

    monkeypatch.setattr(asyncssh, "connect", _connection_options)
    options = await _connect_to_host(spec, HostKeyPolicy("system"))
    assert (options.host, options.port, options.username) == (spec.host, spec.port, spec.user)
    assert not options.agent_path and not options.agent_forward_path
    assert options.gss_host is None


@pytest.mark.parametrize("auth", ["password", "key"])
async def test_loopback_auth_uses_only_declared_credential(ssh_home: Path, auth):
    default_key = asyncssh.generate_private_key("ssh-ed25519")
    default_key.write_private_key(ssh_home / "id_ed25519")
    declared = asyncssh.generate_private_key("ssh-ed25519")
    declared.write_private_key(ssh_home / "declared")
    uses = set()

    class Server(asyncssh.SSHServer):
        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            uses.add("key" if key == declared.convert_to_public() else "undeclared")
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            uses.add("password")
            return username == "operator" and password == "fixture"

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    async with asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[host_key], server_factory=Server,
    ) as listener:
        port = listener.get_port()
        (ssh_home / "known_hosts").write_bytes(
            f"[127.0.0.1]:{port} ".encode() + host_key.export_public_key()
        )
        spec = SSHHost(
            name="endpoint", host="127.0.0.1", port=port, user="operator",
            password="fixture" if auth == "password" else None,
            key_file="~/.ssh/declared" if auth == "key" else None,
        )
        async with await _connect_to_host(spec, HostKeyPolicy("system")):
            assert uses == {auth}


async def test_encrypted_ssh_key_never_falls_back_to_another_identity(ssh_home, monkeypatch):
    private = asyncssh.generate_private_key("ssh-ed25519")
    private.write_private_key(ssh_home / "declared", "pkcs8-pem", passphrase="fixture")
    private.write_private_key(ssh_home / "id_ed25519")
    spec = SSHHost(name="endpoint", host="127.0.0.1", user="operator", key_file="~/.ssh/declared")

    monkeypatch.setattr(asyncssh, "connect", _connection_options)
    with pytest.raises(asyncssh.KeyImportError):
        await _connect_to_host(spec, HostKeyPolicy("system"))


async def test_loopback_rejects_an_unchallenged_login(ssh_home):
    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    async with asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[host_key], server_factory=Server,
    ) as listener:
        spec = SSHHost(
            name="endpoint", host="127.0.0.1", port=listener.get_port(),
            user="operator", password="fixture",
        )
        with pytest.raises(asyncssh.PermissionDenied):
            async with await _connect_to_host(spec, HostKeyPolicy("tofu", str(ssh_home / "managed"))):
                pass


@pytest.mark.parametrize("record", [
    "node.invalid ssh-ed25519",
    "node.invalid ssh-ed25519 truncated",
    "@revoked node.invalid ssh-ed25519 unsupported",
    "|1|unrecognized|hash ssh-ed25519 unsupported",
])
def test_unreadable_managed_pin_is_never_first_contact(ssh_home, record):
    path = ssh_home / "managed"
    path.write_text(record)
    checker = _TofuClient(str(path), "node.invalid", 22)
    with pytest.raises(SSHHostResolutionError, match="managed SSH"):
        checker.validate_host_public_key("node.invalid", "", 22, asyncssh.generate_private_key("ssh-ed25519"))
    assert path.read_text() == record


@pytest.mark.parametrize("kind", ["symlink", "writable", "hardlink"])
def test_unsafe_managed_store_cannot_receive_pins(ssh_home, kind):
    path = ssh_home / "managed"
    existing = ssh_home / "existing"
    existing.touch(mode=0o600)
    if kind == "symlink":
        path.symlink_to(existing)
    elif kind == "hardlink":
        path.hardlink_to(existing)
    else:
        path.touch()
        path.chmod(0o660)
    checker = _TofuClient(str(path), "node.invalid", 22)
    with pytest.raises(SSHHostResolutionError, match="managed SSH"):
        checker.validate_host_public_key("node.invalid", "", 22, asyncssh.generate_private_key("ssh-ed25519"))
    assert existing.read_bytes() == path.read_bytes() == b""


def test_pin_append_preserves_a_complete_line_without_final_newline(ssh_home):
    path = ssh_home / "managed"
    first = asyncssh.generate_private_key("ssh-ed25519").convert_to_public()
    second = asyncssh.generate_private_key("ssh-ed25519").convert_to_public()
    path.write_bytes(b"# retained\nnode.invalid " + first.export_public_key().strip())
    checker = _TofuClient(str(path), "other.invalid", 2222)
    assert checker.validate_host_public_key("other.invalid", "", 2222, second)
    assert _pinned_keys(str(path), "node.invalid", 22) == [first]
    assert _pinned_keys(str(path), "other.invalid", 2222) == [second]
    assert _pinned_keys(str(path), "other.invalid", 22) == []


def test_managed_pin_uses_dns_case_insensitive_matching(ssh_home):
    path = ssh_home / "managed"
    first = asyncssh.generate_private_key("ssh-ed25519").convert_to_public()
    changed = asyncssh.generate_private_key("ssh-ed25519").convert_to_public()
    path.write_bytes(b"NODE.invalid " + first.export_public_key())
    checker = _TofuClient(str(path), "node.invalid", 22)
    assert not checker.validate_host_public_key("node.invalid", "", 22, changed)
    assert checker.changed
    assert len(path.read_bytes().splitlines()) == 1


def test_busy_managed_file_never_accepts_an_uncommitted_pin(ssh_home, monkeypatch):
    def locked(fd, operation):
        assert operation == 3
        raise BlockingIOError

    path = ssh_home / "managed"
    monkeypatch.setattr(ssh, "fcntl", SimpleNamespace(LOCK_EX=1, LOCK_NB=2, flock=locked))
    checker = _TofuClient(str(path), "node.invalid", 22)
    with pytest.raises(SSHHostResolutionError, match="managed SSH"):
        checker.validate_host_public_key("node.invalid", "", 22, asyncssh.generate_private_key("ssh-ed25519"))
    assert path.read_bytes() == b""
