from __future__ import annotations

import pytest
import yaml

from beaconmcp import wizard
from beaconmcp.config import Config, ConfigError


ORIGINAL = """\
version: 1
server:
  port: 8420
  session_key: fixture-session-secret
  access: {default_role: observer, clients: {owner: admin}}
  allow_dynamic_registration: "false"
  oidc:
    enabled: true
    issuer: https://login.invalid
    client_id: beacon
    client_secret: fixture-oidc-secret
    allow: [{subjects: [private-subject]}]
proxmox:
  verify_ssl: false
  nodes:
    - name: node
      host: pve.invalid:8006
      token_id: ops@pve!probe
      token_secret: "  fixture-proxmox-secret  "
ssh:
  inherit_proxmox_nodes: "false"
  hosts:
    - name: edge
      host: edge.invalid
      user: ops
      password: "  fixture-ssh-secret  "
      strict_host_key_checking: "false"
bmc:
  devices:
    - id: rack
      type: redfish
      host: rack.invalid
      user: ops
      system_id: "001"
      verify_tls: true
      password: "  fixture-bmc-secret  "
features:
  dashboard: {gemini_api_key: fixture-chat-secret}
  ssh: {enabled: false}
  updates: {require_signed: true, allow_self_update: false}
x-notes: {hint: fixture-extension-secret}
infrastructure:
  site: fixture-site-secret
"""


def original(tmp_path, text=ORIGINAL):
    settings = tmp_path / "settings.yaml"
    settings.write_text(text)
    return settings, wizard.load_yaml_into_draft(settings)


def test_preview_is_redacted_and_storage_preserves_every_literal(tmp_path):
    text = ORIGINAL.replace("fixture-oidc-secret", "${OIDC_KEY}")
    path, draft = original(tmp_path, text)
    draft.server.port = 18420
    preview = wizard.preview_yaml(draft)
    assert "${OIDC_KEY}" in preview and "18420" in preview
    assert "fixture-" not in preview and "private-subject" not in preview and "owner" not in preview
    assert "fixture-" not in repr(draft)
    saved = yaml.safe_load(wizard.render_yaml(draft))
    expected = yaml.safe_load(text)
    expected["server"]["port"] = 18420
    assert saved == expected
    assert path.read_text() == text


def test_editor_preserves_quoted_false_and_literal_whitespace(tmp_path):
    _, draft = original(tmp_path)
    assert draft.server.allow_dynamic_registration is False
    assert draft.ssh.inherit_proxmox_nodes is False
    assert draft.ssh.hosts[0].strict_host_key_checking == "false"
    assert draft.ssh.enabled is False
    assert draft.pve_nodes[0].token_secret_literal == "  fixture-proxmox-secret  "
    assert draft.ssh.hosts[0].password_literal == "  fixture-ssh-secret  "
    assert draft.bmc_devices[0].password_literal == "  fixture-bmc-secret  "
    assert draft.bmc_devices[0].system_id == "001"
    assert draft.bmc_devices[0].verify_tls is True
    assert wizard.render_yaml(draft) == ORIGINAL


@pytest.mark.parametrize("kind", ["idrac", "supermicro", "redfish"])
def test_new_bmc_only_draft_uses_safe_defaults_and_preserves_exact_system_id(tmp_path, monkeypatch, kind):
    draft = wizard.ConfigDraft()
    draft.bmc_devices.append(wizard.BMCDeviceDraft(
        id="rack", type=kind, host="rack.invalid", user="ops", system_id="001", password_env="RackKey",
    ))
    path = tmp_path / "settings.yaml"
    path.write_text(wizard.render_yaml(draft))
    monkeypatch.setenv("RackKey", "fixture")
    cfg = Config.load(path)
    assert cfg.server.host == "127.0.0.1" and not cfg.server.trusted_proxies
    assert cfg.ssh is None
    assert cfg.bmc_devices[0].verify_tls is True and cfg.bmc_devices[0].system_id == "001"
    assert wizard.load_yaml_into_draft(path).bmc_devices[0].system_id == "001"


def test_new_pve_only_draft_never_creates_invalid_ssh_defaults(tmp_path, monkeypatch):
    draft = wizard.ConfigDraft()
    draft.pve_nodes.append(wizard.PVENodeDraft("pve", "pve.invalid", "ops@pve!probe", "NodeKey"))
    path = tmp_path / "settings.yaml"
    path.write_text(wizard.render_yaml(draft))
    monkeypatch.setenv("NodeKey", "fixture")
    cfg = Config.load(path)
    assert cfg.verify_ssl is True and cfg.ssh is None
    assert cfg.server.host == "127.0.0.1"


def test_new_drafts_show_the_runtime_allowlists_but_edits_preserve_inheritance(tmp_path, monkeypatch):
    from beaconmcp.config import ServerConfig

    monkeypatch.delenv("BEACONMCP_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("BEACONMCP_ALLOWED_HOSTS", raising=False)
    draft = wizard.ConfigDraft()
    assert (draft.server.allowed_hosts, draft.server.allowed_origins) == ServerConfig().transport_allowlists()
    assert "https://claude.ai" in draft.server.allowed_origins
    monkeypatch.setenv("BEACONMCP_ALLOWED_ORIGINS", "https://custom.invalid")
    path, draft = original(tmp_path)
    draft.server.port = 18420
    path.write_text(wizard.render_yaml(draft))
    assert "allowed_origins" not in path.read_text() and "allowed_hosts" not in path.read_text()
    assert Config.load(path).effective().server.allowed_origins == ["https://custom.invalid"]


def test_references_match_the_rendered_document_even_with_hidden_and_disabled_fields(tmp_path):
    text = ORIGINAL.replace("fixture-oidc-secret", "${OIDC_KEY}").replace(
        "  fixture-ssh-secret  ", "${EdgeSecret}",
    ).replace("fixture-extension-secret", '"${IGNORED}"')
    _, draft = original(tmp_path, text)
    assert draft.referenced_env_vars() == ["OIDC_KEY", "EdgeSecret"]


@pytest.mark.parametrize("name", ["INVALID KEY", "bad\nname", "a:b", "a=x", "0A", "${KEY}"])
def test_placeholder_names_cannot_modify_yaml_structure(name):
    draft = wizard.ConfigDraft()
    draft.dashboard.gemini_api_key_env = name
    with pytest.raises(ConfigError, match="variable name"):
        wizard.render_yaml(draft)


def test_scalar_edit_preserves_anchor_aliases_and_comments(tmp_path):
    text = """\
version: 1
server:
  port: 8420  # preserve this note
x-edge: &entry
  host: edge.invalid
  user: ops
  password: "${EdgeSecret}"
ssh:
  hosts:
    - <<: *entry
      name: edge
"""
    _, draft = original(tmp_path, text)
    draft.server.port = 18420
    assert wizard.render_yaml(draft) == text.replace("8420", "18420")


def test_structural_edit_never_expands_anchors_silently(tmp_path):
    text = ORIGINAL.replace("  hosts:\n", "  hosts: &inventory\n")
    path, draft = original(tmp_path, text)
    draft.ssh.hosts.append(wizard.SSHHostDraft(name="other", host="other.invalid", user="ops", password_env="KEY"))
    with pytest.raises(ConfigError, match="anchor"):
        wizard.render_yaml(draft)
    assert path.read_text() == text


def test_preview_never_includes_parked_provider_extensions_or_source_comments(tmp_path):
    content = ORIGINAL.replace("    enabled: true\n", "    enabled: false\n    notes: fixture-notes\n")
    _, draft = original(tmp_path, content + "# fixture-comment\n")
    preview = wizard.preview_yaml(draft)
    assert "fixture-" not in preview and "private-subject" not in preview
    assert "fixture-notes" in wizard.render_yaml(draft)


async def test_live_terminal_exposes_only_the_redacted_preview(tmp_path):
    path, draft = original(tmp_path)
    app = wizard.ConfigWizardApp(path, tmp_path / ".env", draft=draft)
    async with app.run_test(size=(148, 42)) as pilot:
        await pilot.pause()
        preview = app.query_one("#preview-area", wizard.TextArea).text
        assert "***" in preview and "fixture-" not in preview and "private-subject" not in preview
        await pilot.press("down", "down", "down")
        await pilot.pause()
        assert app._current_section == "server"
        assert wizard.render_yaml(app.draft) == ORIGINAL
