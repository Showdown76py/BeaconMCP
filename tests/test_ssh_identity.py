from pathlib import Path

import asyncssh
import pytest

from beaconmcp.config import SSHHost
from beaconmcp.ssh.client import HostKeyPolicy, _connect_to_host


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
