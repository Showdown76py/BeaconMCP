from __future__ import annotations

import textwrap

import pytest

from beaconmcp.config import Config, ConfigError

BASE = """\
ssh:
  hosts:
    - name: edge
      host: 192.0.2.10
      user: ops
      password: fixture
"""


def load(tmp_path, text):
    path = tmp_path / "settings.yaml"
    path.write_text(text)
    return Config.load(path)


@pytest.mark.parametrize("text", [
    "server: {}\nserver: {}\n",
    "server:\n  clients_file: one.json\n  clients_file: two.json\n",
    "server:\n  access:\n    default_role: observer\n    clients: {edge: observer, edge: admin}\n",
    "features:\n  updates: {require_signed: true, require_signed: false}\n",
    "proxmox:\n  nodes:\n    - {name: n, name: other, host: a, token_id: fixture, token_secret: fixture}\n",
])
def test_duplicate_keys_are_rejected_at_every_level(tmp_path, text):
    with pytest.raises(ConfigError, match="duplicate.*line"):
        load(tmp_path, BASE + text)


def test_cli_registry_and_wizard_reject_duplicate_paths_before_lookup(tmp_path, monkeypatch):
    from beaconmcp.wizard import load_yaml_into_draft

    path = tmp_path / "settings.yaml"
    old = "server: {clients_file: original, clients_file: other}\n"
    path.write_text(old)
    monkeypatch.setenv("BEACONMCP_CONFIG", str(path))
    monkeypatch.delenv("BEACONMCP_CLIENTS_FILE", raising=False)
    for check in (Config.resolve_clients_file, lambda: load_yaml_into_draft(path)):
        with pytest.raises(ConfigError, match="duplicate"):
            check()
    assert path.read_text() == old


@pytest.mark.parametrize("version", ["true", "1.5", "2", "null", "[]"])
def test_schema_version_cannot_silently_change(tmp_path, version):
    with pytest.raises(ConfigError, match="version"):
        load(tmp_path, f"version: {version}\n" + BASE)


def test_yaml_errors_never_include_credential_lines(tmp_path):
    with pytest.raises(ConfigError) as error:
        load(tmp_path, BASE + "server: [fixture-secret,\n")
    assert "fixture-secret" not in str(error.value)
    assert "line" in str(error.value)


def test_recursive_config_is_rejected_with_a_bounded_error(tmp_path):
    with pytest.raises(ConfigError, match="recursive"):
        load(tmp_path, BASE + "infrastructure: &loop {config: *loop}\n")


def test_regular_anchors_and_explicit_overrides_are_supported(tmp_path):
    config = load(tmp_path, textwrap.dedent("""
        version: 1
        ssh:
          hosts:
            - &edge {name: edge1, host: 192.0.2.1, user: ops, password: fixture}
            - <<: *edge
              name: edge2
              host: 192.0.2.2
    """))
    assert [h.name for h in config.ssh.hosts] == ["edge1", "edge2"]
    assert config.ssh.hosts[1].user == "ops"


def test_placeholder_syntax_matches_wizard_and_case_sensitive_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("MixedCaseKey", "fixture")
    cfg = load(tmp_path, BASE.replace("password: fixture", "password: ${MixedCaseKey}"))
    assert cfg.ssh.hosts[0].password == "fixture"
    monkeypatch.delenv("MixedCaseKey")
    with pytest.raises(ConfigError, match="MixedCaseKey"):
        load(tmp_path, BASE.replace("password: fixture", "password: ${MixedCaseKey}"))


def test_parked_provider_needs_no_client_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("UNSET_OIDC_SECRET", raising=False)
    cfg = load(tmp_path, BASE + "server:\n  oidc:\n    enabled: false\n    client_secret: ${UNSET_OIDC_SECRET}\n")
    assert not cfg.server.oidc.enabled
