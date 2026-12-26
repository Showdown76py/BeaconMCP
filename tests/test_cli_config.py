from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from beaconmcp import __main__ as cli
from beaconmcp.config import ConfigError

SRC = Path(__file__).resolve().parents[1] / "src"
FIXTURE = """\
version: 1
server:
  host: 127.0.0.1
  port: 8888
ssh:
  hosts:
    - {name: edge, host: 192.0.2.10, user: ops, password: fixture}
features:
  dashboard: {enabled: false}
  updates: {enabled: false}
"""


def run_cli(tmp_path, *args, **env):
    return subprocess.run(
        [sys.executable, "-m", "beaconmcp", *args],
        cwd=tmp_path, env={
            "HOME": str(tmp_path), "PATH": os.environ["PATH"], "PYTHONPATH": str(SRC),
            "BEACONMCP_RUN_INTEGRATION": "0", **env,
        }, text=True, capture_output=True, timeout=30,
    )


def test_validate_reports_effective_bind_budget_and_storage_without_secrets(tmp_path):
    path = tmp_path / "settings.yaml"
    path.write_text(FIXTURE + "infrastructure:\n  custom: fixture-secret\n")
    result = run_cli(
        tmp_path, "validate-config", "--config", str(path),
        BEACONMCP_HOST="::1", BEACONMCP_PORT="8889",
        BEACONMCP_CLIENTS_FILE=str(tmp_path / "registry.json"),
        BEACONMCP_NAMED_TOKEN_TTL="300", BEACONMCP_REFRESH_TOKEN_TTL="900",
        BEACONMCP_DASHBOARD_ENABLED="true", BEACONMCP_DASHBOARD_LIMIT_WEEK_USD="9.5",
        GEMINI_API_KEY="fixture-secret",
    )
    assert result.returncode == 0, result.stderr
    assert "fixture-secret" not in result.stderr + result.stdout
    cfg = yaml.safe_load(result.stdout)
    assert cfg["server"]["host"] == "::1" and cfg["server"]["port"] == 8889
    assert cfg["server"]["clients_file"] == str(tmp_path / "registry.json")
    assert cfg["server"]["tokens_db"] == str(tmp_path / "tokens.db")
    assert cfg["server"]["named_token_ttl"] == 300 and cfg["server"]["refresh_token_ttl"] == 900
    assert cfg["features"]["dashboard"]["enabled"] and cfg["features"]["dashboard"]["limit_week_usd"] == 9.5
    assert not (tmp_path / "registry.json").exists()


@pytest.mark.parametrize(("key", "value"), [
    ("BEACONMCP_PORT", "0"),
    ("BEACONMCP_HOST", "http://bad.invalid"),
    ("BEACONMCP_NAMED_TOKEN_TTL", "-2"),
    ("BEACONMCP_REFRESH_TOKEN_TTL", "never"),
    ("BEACONMCP_REFRESH_TOKEN_TTL", "86401"),
    ("BEACONMCP_DASHBOARD_LIMIT_WEEK_USD", "nan"),
    ("BEACONMCP_DASHBOARD_LIMIT_5H_USD", "fixture-secret"),
    ("BEACONMCP_DASHBOARD_MCP_MODE", "remotee"),
    ("BEACONMCP_DASHBOARD_PUBLIC_URL", "https://u:fixture-secret@beacon.invalid"),
    ("BEACONMCP_DASHBOARD_ENABLED", "maybe"),
])
def test_bad_env_reports_the_key_without_echoing_its_value(tmp_path, key, value):
    (tmp_path / "beaconmcp.yaml").write_text(FIXTURE)
    result = run_cli(tmp_path, "validate-config", **{key: value})
    assert result.returncode != 0 and key in result.stderr
    assert "fixture-secret" not in result.stderr + result.stdout
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("command", ["validate-config", "check-startup"])
def test_cli_refuses_conflicting_state_files_before_any_write(tmp_path, command):
    (tmp_path / "beaconmcp.yaml").write_text(FIXTURE)
    target = tmp_path / "shared.db"
    result = run_cli(tmp_path, command, BEACONMCP_CLIENTS_FILE=str(target), BEACONMCP_TOKENS_DB=str(target))
    assert result.returncode != 0 and "same file" in result.stderr
    assert not target.exists()


def test_explicit_config_uses_its_own_env_and_respects_exported_variables(tmp_path):
    section = tmp_path / "custom"
    section.mkdir()
    path = section / "settings.yaml"
    path.write_text(FIXTURE.replace("password: fixture", 'password: "${EdgeSecret}"'))
    (section / ".env").write_text("EdgeSecret=fixture-secret\nBEACONMCP_PORT=9001\n")
    (tmp_path / ".env").write_text("BEACONMCP_PORT=9000\n")
    for extra, expected in (({}, 9001), ({"BEACONMCP_PORT": "9002"}, 9002)):
        result = run_cli(tmp_path, "validate-config", "--config", str(path), **extra)
        assert result.returncode == 0, result.stderr
        assert yaml.safe_load(result.stdout)["server"]["port"] == expected
        assert "fixture-secret" not in result.stdout + result.stderr


def test_auth_rejects_bad_registry_yaml_without_a_traceback_or_value(tmp_path):
    path = tmp_path / "settings.yaml"
    path.write_text("server: [fixture-secret,\n")
    result = run_cli(tmp_path, "auth", "list", BEACONMCP_CONFIG=str(path))
    assert result.returncode != 0 and "invalid YAML" in result.stderr
    assert "fixture-secret" not in result.stderr and "Traceback" not in result.stderr


def test_startup_error_is_actionable_without_a_traceback(tmp_path):
    (tmp_path / "beaconmcp.yaml").write_text(FIXTURE)
    result = run_cli(tmp_path, "check-startup", BEACONMCP_DASHBOARD_ENABLED="true")
    assert result.returncode != 0 and "BEACONMCP_SESSION_KEY is required" in result.stderr
    assert "Traceback" not in result.stderr


def test_init_uses_the_config_directory_for_new_placeholders(tmp_path, monkeypatch):
    from beaconmcp import wizard
    output = {}
    monkeypatch.setattr(wizard, "run_wizard", lambda **kwargs: output.update(kwargs) or 0)
    monkeypatch.setattr(sys, "argv", ["beaconmcp", "init", "--config", str(tmp_path / "custom.yaml")])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 0
    assert output["env_path"] == tmp_path / ".env"


def test_invalid_explicit_serve_port_cannot_fall_back_to_yaml(tmp_path, monkeypatch):
    from beaconmcp.config import Config
    path = tmp_path / "settings.yaml"
    path.write_text(FIXTURE)
    monkeypatch.setitem(sys.modules, "beaconmcp.server", SimpleNamespace(config=Config.load(path), mcp=None))
    monkeypatch.setattr(cli, "_configure_audit_log", lambda *_: None)
    monkeypatch.setattr(cli, "_run_http", lambda *_: pytest.fail("invalid port reached serving"))
    with pytest.raises(ConfigError, match="port"):
        cli._cmd_serve(SimpleNamespace(host=None, port=0))


def test_validate_finds_hardlinked_state_and_yaml_before_writing(tmp_path):
    settings = tmp_path / "beaconmcp.yaml"
    settings.write_text(FIXTURE)
    target = tmp_path / "other.db"
    target.hardlink_to(settings)
    result = run_cli(tmp_path, "validate-config", BEACONMCP_DASHBOARD_DB=str(target))
    assert result.returncode == 1 and "same file" in result.stderr
    assert target.read_text() == FIXTURE


def test_yaml_allowlists_override_legacy_csv_and_preserve_defaults(tmp_path):
    settings = tmp_path / "beaconmcp.yaml"
    settings.write_text(FIXTURE)
    origin = "https://example.invalid"
    result = run_cli(tmp_path, "validate-config", BEACONMCP_ALLOWED_ORIGINS=f" {origin}, ")
    assert result.returncode == 0
    server = yaml.safe_load(result.stdout)["server"]
    assert server["allowed_origins"] == [origin]
    assert server["allowed_hosts"] == ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    result = run_cli(tmp_path, "validate-config", BEACONMCP_ALLOWED_HOSTS="https://fixture-secret.invalid")
    assert result.returncode and "BEACONMCP_ALLOWED_HOSTS" in result.stderr
    assert "fixture-secret" not in result.stderr
    settings.write_text(FIXTURE.replace("  port:", "  allowed_hosts: [public.invalid]\n  port:"))
    result = run_cli(tmp_path, "validate-config", BEACONMCP_ALLOWED_HOSTS="ignored.invalid")
    assert yaml.safe_load(result.stdout)["server"]["allowed_hosts"] == ["public.invalid"]


def test_cli_auth_rejects_bad_registry_without_traceback(tmp_path):
    path = tmp_path / "clients.json"
    path.write_text("fixture-secret")
    result = run_cli(tmp_path, "auth", "list", "--clients-file", str(path))
    assert result.returncode == 1 and "ClientRegistryUnavailable" in result.stderr
    assert "Traceback" not in result.stderr and "fixture-secret" not in result.stderr


def test_cli_auth_resolves_only_the_registry_and_audit_paths(tmp_path):
    from beaconmcp.auth import ClientStore

    path = tmp_path / "custom.yaml"
    path.write_text(
        'server: {clients_file: "${STATE}", audit_log: "${AUDIT}"}\n'
        'infrastructure: {unrelated: "${UNSET}"}\n'
    )
    (tmp_path / ".env").write_text("STATE=clients.json\nAUDIT=events.log\n")
    registry = tmp_path / "clients.json"
    client, secret, totp = ClientStore(registry).create("edge")
    result = run_cli(tmp_path, "auth", "list", "--config", str(path))
    assert result.returncode == 0 and client in result.stdout
    assert secret not in result.stdout and totp not in result.stdout
    result = run_cli(tmp_path, "auth", "revoke", client, "--config", str(path))
    assert result.returncode == 0 and "revoked" in result.stdout
    assert ClientStore(registry).list_clients() == []
    assert "auth.client.revoke" in (tmp_path / "events.log").read_text()


def test_cli_auth_revoke_never_uses_registry_for_audit(tmp_path):
    from beaconmcp.auth import ClientStore

    path = tmp_path / "clients.json"
    client, *_ = ClientStore(path).create("edge")
    result = run_cli(
        tmp_path, "auth", "revoke", client, "--clients-file", str(path), BEACONMCP_AUDIT_LOG=str(path),
    )
    assert result.returncode == 1 and "same file" in result.stderr
    assert ClientStore(path).list_clients()[0]["client_id"] == client


def test_registry_identity_text_cannot_control_operator_terminal(tmp_path):
    from beaconmcp.auth import ClientStore

    path = tmp_path / "clients.json"
    ClientStore(path).create("edge\x1b[0m\nextra")
    result = run_cli(tmp_path, "auth", "list", "--clients-file", str(path))
    assert result.returncode == 0 and "edge" in result.stdout
    assert "\x1b" not in result.stdout and "\nextra" not in result.stdout


@pytest.mark.parametrize("command", ["validate-config", "check-startup"])
def test_preflight_names_all_unknown_fields_without_rewriting_source(tmp_path, command):
    source = FIXTURE.replace("  port:", "  access: {default_role: observer, clints: {}}\n  port:")
    source = source.replace("password: fixture", 'password: "${MISSING_SECRET}", strict_keys: true')
    source += "servers: {session_key: fixture-secret}\nfeature: {}\n"
    path = tmp_path / "settings.yaml"
    path.write_text(source)
    result = run_cli(tmp_path, command, "--config", str(path))
    assert result.returncode == 1
    for location in ("server.access.clints", "ssh.hosts[0].strict_keys", "servers", "feature", "x-"):
        assert location in result.stderr
    assert "fixture-secret" not in result.stderr and path.read_text() == source
    assert list(tmp_path.iterdir()) == [path]


def test_explicit_extension_blocks_preserve_anchors_and_do_not_load_unused_secrets(tmp_path):
    source = """\
version: 1
x-retired: {secret: "${UNUSED}"}
x-host: &edge
  host: 192.0.2.10
  user: operator
  password: "${KEY}"
ssh:
  hosts:
    - <<: *edge
      name: branch
features:
  dashboard: {enabled: false}
"""
    path = tmp_path / "settings.yaml"
    path.write_text(source)
    result = run_cli(tmp_path, "validate-config", "--config", str(path), KEY="fixture-secret")
    assert result.returncode == 0, result.stderr
    assert yaml.safe_load(result.stdout)["ssh"]["hosts"][0]["user"] == "operator"
    assert "fixture-secret" not in result.stdout + result.stderr and path.read_text() == source
    result = run_cli(tmp_path, "validate-config", "--config", str(path))
    assert result.returncode == 1 and "KEY" in result.stderr and "UNUSED" not in result.stderr


def test_misspelled_top_level_policy_is_never_ignored(tmp_path):
    path = tmp_path / "beaconmcp.yaml"
    path.write_text(FIXTURE + "servers: {access: {default_role: observer}}\n")
    result = run_cli(tmp_path, "validate-config")
    assert result.returncode != 0 and "servers" in result.stderr
    assert "admin" not in result.stdout


@pytest.mark.parametrize("extra", [
    'infrastructure: {"fixture-secret": "${UNSET}"}\n',
    'infrastructure: {tags: [{"fixture-secret": "${UNSET}"}]}\n',
    'fixture-secret: {token: private}\n',
])
def test_unknown_or_freeform_keys_do_not_expose_values_in_errors(tmp_path, extra):
    (tmp_path / "beaconmcp.yaml").write_text(FIXTURE + extra)
    result = run_cli(tmp_path, "validate-config")
    assert result.returncode == 1
    assert "fixture-secret" not in result.stdout + result.stderr and "Traceback" not in result.stderr
