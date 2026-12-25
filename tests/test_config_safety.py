from __future__ import annotations

import textwrap

import pytest
import yaml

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


def load_data(tmp_path, *, sections=None, host=None):
    raw = yaml.safe_load(BASE)
    raw.update(sections or {})
    if host:
        raw["ssh"]["hosts"][0].update(host)
    return load(tmp_path, yaml.safe_dump(raw))


@pytest.mark.parametrize(("section", "key"), [
    ({"server": False}, "server"),
    ({"server": [True]}, "server"),
    ({"server": {"port": True}}, "server.port"),
    ({"server": {"port": 8420.5}}, "server.port"),
    ({"server": {"port": "bad"}}, "server.port"),
    ({"server": {"clients_file": 14}}, "server.clients_file"),
    ({"server": {"tokens_db": ["tokens.db"]}}, "server.tokens_db"),
    ({"server": {"audit_log": False}}, "server.audit_log"),
    ({"server": {"transfers_dir": {}}}, "server.transfers_dir"),
    ({"server": {"transfers_max_mb": False}}, "server.transfers_max_mb"),
    ({"server": {"named_token_ttl": 0.1}}, "server.named_token_ttl"),
    ({"server": {"refresh_token_ttl": True}}, "server.refresh_token_ttl"),
    ({"server": {"session_key": True}}, "server.session_key"),
    ({"server": {"allowed_hosts": [None]}}, "server.allowed_hosts"),
    ({"server": {"allowed_origins": [False]}}, "server.allowed_origins"),
    ({"server": {"trusted_proxies": ["bad-cidr"]}}, "server.trusted_proxies"),
    ({"server": {"confirm_tools": ["valid", False]}}, "server.confirm_tools"),
    ({"server": {"acess": {"default_role": "observer"}}}, "server"),
    ({"features": {"updates": False}}, "features.updates"),
    ({"features": {"updates": {"require_sign": True}}}, "features.updates"),
    ({"features": {"dashboard": {"mcp_mode": "unrecognized"}}}, "features.dashboard.mcp_mode"),
    ({"features": {"dashboard": {"limits": {"per_5h_usd": True}}}}, "per_5h_usd"),
    ({"features": {"ssh": "off"}}, "features.ssh"),
    ({"features": False}, "features"),
    ({"proxmox": {"nodes": {"name": "example"}}}, "proxmox.nodes"),
    ({"proxmox": {"nodes": ["node"]}}, "proxmox.nodes"),
    ({"bmc": {"devices": {}}}, "bmc.devices"),
    ({"bmc": {"devices": [{"id": "test", "type": "unknown", "user": "u", "host": "h", "password": "p"}]}}, "type"),
    ({"infrastructure": "hello"}, "infrastructure"),
])
def test_config_errors_identify_malformed_fields(tmp_path, section, key):
    with pytest.raises(ConfigError) as err:
        load_data(tmp_path, sections=section)
    assert key in str(err.value)


@pytest.mark.parametrize(("field", "value"), [
    ("name", 1), ("name", " "), ("name", "edge\nname"),
    ("host", False), ("host", "edge:2222"), ("user", ["root"]),
    ("password", 10), ("password", {"field": "secret"}),
    ("port", False), ("port", 0), ("port", 65536), ("port", "twenty"),
    ("known_hosts", False), ("strict_host_key_check", False),
])
def test_ssh_entries_refuse_non_strings_and_ambiguous_routes(tmp_path, field, value):
    with pytest.raises(ConfigError) as err:
        load_data(tmp_path, host={field: value})
    assert "ssh.hosts" in str(err.value)


@pytest.mark.parametrize("value", ["literal", "192.0.2.{other}", "192.0.2.{id!s}", 0])
def test_vmid_template_requires_the_supported_placeholder(tmp_path, value):
    raw = yaml.safe_load(BASE)
    raw["ssh"]["vmid_to_ip"] = value
    with pytest.raises(ConfigError, match="vmid_to_ip"):
        load(tmp_path, yaml.safe_dump(raw))


def test_ports_and_budget_can_still_come_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("BIND_PORT", "3456")
    monkeypatch.setenv("WEEKLY", "3.25")
    cfg = load_data(tmp_path, sections={
        "server": {"port": "${BIND_PORT}"}, "features": {"dashboard": {"limits": {"per_week_usd": "${WEEKLY}"}}},
    }, host={"port": "2222"})
    assert cfg.server.port == 3456 and cfg.ssh.hosts[0].port == 2222
    assert cfg.features.dashboard.limit_week_usd == 3.25


def test_inherited_ssh_addresses_never_keep_the_pve_port(tmp_path):
    cfg = load_data(tmp_path, sections={
        "proxmox": {"nodes": [
            {"name": n, "host": host, "token_id": "acct", "token_secret": "fixture"}
            for n, host in (("pve", "pve.invalid:8006"), ("local", "[::1]:8006"), ("v6", "2001:db8::1"))
        ]},
        "ssh": {"defaults": {"user": "ops", "password": "fixture", "port": "2222"}, "inherit_proxmox_nodes": True},
    })
    assert cfg.get_node_host("v6") == "2001:db8::1"
    assert [(h.host, h.port) for h in cfg.ssh.hosts] == [
        ("pve.invalid", 2222), ("::1", 2222), ("2001:db8::1", 2222),
    ]


def test_inherited_ssh_address_does_not_duplicate_a_manual_route(tmp_path):
    ssh = yaml.safe_load(BASE)["ssh"]
    ssh.update(inherit_proxmox_nodes=True, defaults={"user": "ops", "password": "fixture"})
    cfg = load_data(tmp_path, sections={
        "ssh": ssh, "proxmox": {"nodes": [
            {"name": "pve", "host": "192.0.2.10:8443", "token_id": "acct", "token_secret": "fixture"},
        ]},
    })
    assert [h.name for h in cfg.ssh.hosts] == ["edge"]


def test_legacy_tls_override_cannot_silently_disable_verification(tmp_path, monkeypatch):
    monkeypatch.setenv("PVE1_HOST", "edge.invalid")
    monkeypatch.setenv("PVE1_TOKEN_ID", "fixture")
    monkeypatch.setenv("PVE1_TOKEN_SECRET", "fixture")
    monkeypatch.setenv("PVE_VERIFY_SSL", "yes")
    monkeypatch.setenv("INFRA_YAML_PATH", str(tmp_path / "absent"))
    assert Config._from_legacy_env().verify_ssl is True
    monkeypatch.setenv("PVE_VERIFY_SSL", "maybe")
    with pytest.raises(ConfigError, match="verify_ssl"):
        Config._from_legacy_env()


def test_offline_registry_refuses_mistyped_config_and_wrong_scalar(tmp_path, monkeypatch):
    path = tmp_path / "settings.yaml"
    monkeypatch.setenv("BEACONMCP_CONFIG", str(path))
    monkeypatch.delenv("BEACONMCP_CLIENTS_FILE", raising=False)
    for field in ("client_file: other.json", "clients_file: false"):
        path.write_text(f"server: {{{field}}}\n")
        with pytest.raises(ConfigError, match="server"):
            Config.resolve_clients_file()


def test_ssh_lookup_by_address_is_not_an_identity_tiebreaker(tmp_path):
    raw = yaml.safe_load(BASE)
    raw["ssh"]["hosts"].append(dict(raw["ssh"]["hosts"][0], name="another", user="auditor"))
    cfg = load(tmp_path, yaml.safe_dump(raw))
    assert cfg.get_ssh_host("another").user == "auditor"
    assert cfg.get_ssh_host_by_address("192.0.2.10") is None


def provider(**fields):
    return {"enabled": True, "issuer": "https://idp.invalid/tenant",
            "client_id": "client", "client_secret": "fixture",
            "allow": [{"groups": ["operators"]}], **fields}


@pytest.mark.parametrize("fields", [
    {"issuer": "https://user:fixture-secret@idp.invalid"},
    {"issuer": "https://idp.invalid?token=fixture-secret"},
    {"issuer": "https://idp.invalid/#fragment"},
    {"issuer": "https://idp.invalid:99999"},
    {"issuer": "https://idp.invalid\\name"},
    {"issuer": "https://idp.invalid:bad"},
    {"redirect_uri": "http://remote.invalid/oauth/oidc/callback"},
    {"redirect_uri": "https://beacon.invalid/oauth/oidc/callback#fragment"},
    {"redirect_uri": True},
    {"require_verified_email": False},
    {"groups_claim": ["roles"]},
    {"allow": [{"groups": [1]}]},
    {"allow": [{"emails": [None]}]},
])
def test_oidc_rejects_ambiguous_endpoints_and_non_string_identities(tmp_path, fields):
    with pytest.raises(ConfigError, match="server.oidc") as err:
        load_data(tmp_path, sections={"server": {"oidc": provider(**fields)}})
    assert "fixture-secret" not in str(err.value)


def test_oidc_keeps_local_development_and_explicit_provider_paths(tmp_path):
    explicit = provider(issuer="http://[::1]:8000/tenant", redirect_uri="http://localhost:8420/oauth/oidc/callback")
    cfg = load_data(tmp_path, sections={"server": {"oidc": explicit}})
    assert cfg.server.oidc.issuer == explicit["issuer"]
    assert cfg.server.oidc.redirect_uri == explicit["redirect_uri"]


@pytest.mark.parametrize("url", [
    "https://beacon.invalid/mcp", "https://beacon.invalid?token=fixture-secret",
    "https://user:fixture-secret@host.invalid", "https://beacon.invalid:0", "file:///unused",
])
def test_dashboard_public_url_must_be_an_origin(tmp_path, url):
    with pytest.raises(ConfigError, match="public_url") as err:
        load_data(tmp_path, sections={"features": {"dashboard": {"public_url": url}}})
    assert "fixture-secret" not in str(err.value)


def test_redacted_config_never_prints_secret_fragments_or_identity_rules(tmp_path):
    cfg = load_data(tmp_path, sections={
        "server": {"session_key": "FixtureSessionKey", "oidc": provider(
            allow=[{"subjects": ["private-subject"], "groups": ["private-group"]}],
        )},
        "infrastructure": {"private_note": "fixture-secret"},
    })
    result = cfg.redacted()
    assert result["server"]["session_key"] == "***"
    assert result["server"]["oidc"]["client_secret"] == "***"
    for hidden in ("private-subject", "private-group", "fixture-secret"):
        assert hidden not in repr(result)


@pytest.mark.parametrize("server", [
    {"allowed_hosts": ["https://beacon.invalid"]},
    {"allowed_hosts": ["beacon.invalid:65536"]},
    {"allowed_origins": ["http://localhost/path"]},
    {"confirm_tools": ["bmc_power_of"]},
])
def test_allowlists_and_approvals_do_not_accept_ineffective_values(tmp_path, server):
    with pytest.raises(ConfigError, match=next(iter(server))):
        load_data(tmp_path, sections={"server": server})
