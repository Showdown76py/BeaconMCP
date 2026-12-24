"""Coverage for the init wizard YAML projection helpers."""

from __future__ import annotations

from pathlib import Path

from beaconmcp.wizard import ConfigDraft, load_yaml_into_draft, render_yaml


def test_render_yaml_emits_trusted_proxies() -> None:
    draft = ConfigDraft()
    draft.server.trusted_proxies = ["127.0.0.1", "::1", "cloudflare"]

    yaml_text = render_yaml(draft)

    assert "trusted_proxies:" in yaml_text
    assert "- 127.0.0.1" in yaml_text
    assert '- "::1"' in yaml_text
    assert "- cloudflare" in yaml_text


def test_load_yaml_into_draft_reads_trusted_proxies(tmp_path: Path) -> None:
    cfg = tmp_path / "beaconmcp.yaml"
    cfg.write_text(
        """
version: 1
server:
  trusted_proxies:
    - 127.0.0.1
    - ::1
    - cloudflare
""".lstrip(),
        encoding="utf-8",
    )

    draft = load_yaml_into_draft(cfg)

    assert draft.server.trusted_proxies == ["127.0.0.1", "::1", "cloudflare"]


def test_render_yaml_round_trips_host_key_and_server_paths(tmp_path: Path) -> None:
    from beaconmcp.wizard import SSHHostDraft

    draft = ConfigDraft()
    draft.server.tokens_db = "/var/lib/beaconmcp/tokens.db"
    draft.server.audit_log = "-"
    draft.ssh.known_hosts = "/etc/beaconmcp/known_hosts"
    draft.ssh.strict_host_key_checking = "true"
    draft.ssh.defaults.key_file = "~/.ssh/beaconmcp"
    draft.ssh.hosts.append(SSHHostDraft(
        name="vps",
        host="198.51.100.10",
        user="root",
        password_env="VPS_PW",
        known_hosts="/etc/beaconmcp/vps_known_hosts",
        strict_host_key_checking="false",
    ))

    yaml_text = render_yaml(draft)
    # A bare "-" must be quoted or it parses as a sequence entry.
    assert 'audit_log: "-"' in yaml_text

    cfg = tmp_path / "beaconmcp.yaml"
    cfg.write_text(yaml_text, encoding="utf-8")
    reloaded = load_yaml_into_draft(cfg)

    assert reloaded.server.tokens_db == "/var/lib/beaconmcp/tokens.db"
    assert reloaded.server.audit_log == "-"
    assert reloaded.ssh.known_hosts == "/etc/beaconmcp/known_hosts"
    assert reloaded.ssh.strict_host_key_checking == "true"
    host = reloaded.ssh.hosts[0]
    assert host.known_hosts == "/etc/beaconmcp/vps_known_hosts"
    assert host.strict_host_key_checking == "false"
    # Stable round-trip: saving again must not drop or reorder anything.
    assert render_yaml(reloaded) == yaml_text


def test_load_yaml_defaults_host_key_fields_to_inherit(tmp_path: Path) -> None:
    cfg = tmp_path / "beaconmcp.yaml"
    cfg.write_text(
        """
version: 1
ssh:
  hosts:
    - name: vps1
      host: 198.51.100.10
      user: root
      key_file: ~/.ssh/id_ed25519
""".lstrip(),
        encoding="utf-8",
    )

    draft = load_yaml_into_draft(cfg)

    assert draft.ssh.known_hosts == ""
    assert draft.ssh.strict_host_key_checking == ""
    assert draft.ssh.hosts[0].known_hosts == ""
    assert draft.ssh.hosts[0].strict_host_key_checking == ""


def test_named_token_ttl_zero_round_trips(tmp_path: Path) -> None:
    cfg = tmp_path / "beaconmcp.yaml"
    cfg.write_text(
        """
version: 1
server:
  named_token_ttl: 0
""".lstrip(),
        encoding="utf-8",
    )
    draft = load_yaml_into_draft(cfg)
    # 0 means "never expires" -- it must not be dropped as falsy.
    assert draft.server.named_token_ttl == "0"
    assert "named_token_ttl: 0" in render_yaml(draft)


def test_render_yaml_round_trips_verify_ssl_ca_and_explicit_strict_false(
    tmp_path: Path,
) -> None:
    from beaconmcp.wizard import PVENodeDraft

    draft = ConfigDraft()
    draft.pve_nodes.append(PVENodeDraft(
        name="pve1", host="10.0.0.1", token_id="root@pam!t", token_secret_env="PVE1",
    ))
    draft.verify_ssl_ca = "/etc/beaconmcp/pve-root-ca.pem"
    # An explicit opt-out must survive a save: unset now means "pin on first use".
    draft.ssh.strict_host_key_checking = "false"
    yaml_text = render_yaml(draft)
    assert "verify_ssl: /etc/beaconmcp/pve-root-ca.pem" in yaml_text
    assert "strict_host_key_checking: false" in yaml_text

    cfg = tmp_path / "beaconmcp.yaml"
    cfg.write_text(yaml_text, encoding="utf-8")
    reloaded = load_yaml_into_draft(cfg)
    assert reloaded.verify_ssl_ca == "/etc/beaconmcp/pve-root-ca.pem"
    assert reloaded.ssh.strict_host_key_checking == "false"
    assert render_yaml(reloaded) == yaml_text


def test_edit_retains_unrepresented_security_and_infrastructure(tmp_path):
    import yaml
    path = tmp_path / "config.yaml"
    path.write_text("""
version: 1
server:
  host: 127.0.0.1
  port: 8420
  confirm_strict: true
  clients_file: /state/clients.json
  oidc:
    enabled: true
    allow: []
features:
  ssh:
    enabled: false
  updates:
    require_signed: true
    allow_self_update: false
bmc:
  devices:
    - id: device
      type: redfish
      host: example.invalid
      user: fixture
      password: fixture
      verify_tls: true
infrastructure:
  label: fixture
""")
    draft = load_yaml_into_draft(path)
    assert render_yaml(draft) == path.read_text()
    draft.server.port = 18420
    draft.bmc_devices[0].host = "new.example.invalid"
    result = yaml.safe_load(render_yaml(draft))
    assert result["server"]["confirm_strict"] is True
    assert result["server"]["clients_file"] == "/state/clients.json"
    assert result["server"]["oidc"]["enabled"] is True
    assert result["server"]["port"] == 18420
    assert result["features"]["ssh"]["enabled"] is False
    assert result["features"]["updates"]["allow_self_update"] is False
    assert result["features"]["updates"]["require_signed"] is True
    assert result["bmc"]["devices"][0]["verify_tls"] is True
    assert result["bmc"]["devices"][0]["host"] == "new.example.invalid"
    assert result["infrastructure"]["label"] == "fixture"


def test_wizard_write_preserves_yaml_permissions_and_owner(tmp_path):
    import stat
    from beaconmcp.wizard import _atomic_private_write, _backup_existing

    path = tmp_path / "config.yaml"
    path.write_text("old")
    path.chmod(0o640)
    original = path.stat()
    _backup_existing(path)
    _atomic_private_write(path, b"new", preserve_mode=True, expected="old")
    assert path.read_text() == "new"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert (path.stat().st_uid, path.stat().st_gid) == (original.st_uid, original.st_gid)
    backup, = tmp_path.glob("config.yaml.bak.*")
    assert backup.read_text() == "old"
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_wizard_write_retains_symlink_and_updates_target(tmp_path, monkeypatch):
    import os
    import stat
    from beaconmcp.wizard import _atomic_private_write

    # Tests validate the non-elevated operator path even if pytest runs as root.
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    target = tmp_path / "target.yaml"
    target.write_text("initial")
    target.chmod(0o644)
    link = tmp_path / "config.yaml"
    link.symlink_to(target.name)
    _atomic_private_write(link, b"changed", preserve_mode=True, expected="initial")
    assert link.is_symlink()
    assert target.read_text() == "changed"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_wizard_rejects_untrusted_privileged_symlink(tmp_path, monkeypatch):
    import os
    import pytest
    from beaconmcp.wizard import _atomic_private_write

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    target = tmp_path / "target.yaml"
    target.write_text("original")
    link = tmp_path / "config.yaml"
    link.symlink_to(target.name)
    with pytest.raises(PermissionError, match="privileged symlink"):
        _atomic_private_write(link, b"different", preserve_mode=True)
    assert target.read_text() == "original"
    assert link.is_symlink()


def test_wizard_creates_private_files_and_env_stays_private(tmp_path):
    import stat
    from beaconmcp.wizard import _atomic_private_write, _merge_env_placeholders

    yaml = tmp_path / "new.yaml"
    _atomic_private_write(yaml, b"new", preserve_mode=True)
    assert stat.S_IMODE(yaml.stat().st_mode) == 0o600
    env = tmp_path / ".env"
    env.write_text("FIXTURE=private\n")
    env.chmod(0o644)
    _merge_env_placeholders(env, ["FIXTURE", "NEW"])
    assert "FIXTURE=private" in env.read_text()
    assert "NEW=" in env.read_text()
    assert stat.S_IMODE(env.stat().st_mode) == 0o600


def test_wizard_rejects_stale_contents_without_write(tmp_path):
    import pytest
    from beaconmcp.wizard import _atomic_private_write

    path = tmp_path / "config.yaml"
    path.write_text("newer")
    with pytest.raises(ValueError, match="configuration changed"):
        _atomic_private_write(path, b"draft", preserve_mode=True, expected="old")
    assert path.read_text() == "newer"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yaml"]


def test_wizard_preserves_posix_acl(tmp_path):
    import errno
    import os
    import struct
    import pytest
    from beaconmcp.wizard import _atomic_private_write

    if not hasattr(os, "setxattr"):
        pytest.skip("POSIX ACL xattr is unavailable")
    path = tmp_path / "config.yaml"
    path.write_text("initial")
    # Include a named ACL entry so preserving chmod bits alone would not
    # preserve the full access policy. Use a mapped group in user namespaces.
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in [
        (1, 6, 0xFFFFFFFF), (4, 0, 0xFFFFFFFF), (8, 4, os.getgid()),
        (16, 4, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF),
    ])
    try:
        os.setxattr(path, "system.posix_acl_access", acl)
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EPERM, errno.EINVAL):
            raise
        pytest.skip("filesystem or namespace does not support this ACL")
    expected = os.getxattr(path, "system.posix_acl_access")
    _atomic_private_write(path, b"changed", preserve_mode=True, expected="initial")
    assert os.getxattr(path, "system.posix_acl_access") == expected
    assert path.read_text() == "changed"



def test_wizard_aborts_if_symlink_is_retargeted_during_write(tmp_path, monkeypatch):
    import os
    import pytest
    from beaconmcp.wizard import _atomic_private_write

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    target = tmp_path / "target.yaml"
    target.write_text("original")
    other = tmp_path / "other.yaml"
    other.write_text("other")
    link = tmp_path / "config.yaml"
    link.symlink_to(target.name)
    fsync = os.fsync

    def changed(fd):
        fsync(fd)
        link.unlink()
        link.symlink_to(other.name)

    monkeypatch.setattr(os, "fsync", changed)
    with pytest.raises(ValueError, match="configuration changed"):
        _atomic_private_write(link, b"draft", preserve_mode=True, expected="original")
    assert target.read_text() == "original"
    assert other.read_text() == "other"
    assert link.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yaml", "other.yaml", "target.yaml"]



def test_wizard_copies_existing_acl_when_available(tmp_path, monkeypatch):
    import os
    import pytest
    from beaconmcp.wizard import _atomic_private_write

    if not hasattr(os, "getxattr"):
        pytest.skip("Linux ACL APIs unavailable")
    target = tmp_path / "config.yaml"
    target.write_text("old")
    observed = []
    monkeypatch.setattr(os, "getxattr", lambda fd, key: b"test-acl")
    monkeypatch.setattr(os, "setxattr", lambda fd, key, value: observed.append((key, value)))
    _atomic_private_write(target, b"new", preserve_mode=True, expected="old")
    assert observed == [("system.posix_acl_access", b"test-acl")]
    assert target.read_text() == "new"
