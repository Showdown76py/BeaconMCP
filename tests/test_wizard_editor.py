from __future__ import annotations

import pytest
import yaml

from beaconmcp import wizard
from beaconmcp.config import ConfigError


@pytest.fixture
def editor(tmp_path):
    settings = tmp_path / "settings.yaml"
    settings.write_text("""\
version: 1
server: {port: 8420}
proxmox:
  nodes:
    - {name: pve, host: pve.invalid, token_id: "ops@pve!probe", token_secret: pve-fixture}
ssh:
  hosts:
    - {name: edge, host: edge.invalid, user: ops, password: ssh-fixture}
bmc:
  devices:
    - {id: rack, host: rack.invalid, user: ops, type: redfish, password: bmc-fixture, system_id: "001", verify_tls: true}
features:
  dashboard: {enabled: false}
""")
    draft = wizard.load_yaml_into_draft(settings)
    return wizard.ConfigWizardApp(settings, tmp_path / ".env", draft=draft)


async def test_narrow_terminal_keeps_the_form_and_a_redacted_preview_accessible(editor):
    async with editor.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert editor.query_one("#main").size.width >= 42
        assert not editor.query_one("#preview").display
        await pilot.press("down", "down", "down")
        await pilot.pause()
        assert editor.query_one("#srv-host", wizard.Input).size.width > 12
        editor._show_section("preview")
        await pilot.pause()
        text = editor.query_one("#review-area", wizard.TextArea).text
        assert "***" in text and "fixture" not in text
        await pilot.resize_terminal(156, 46)
        await pilot.pause()
        assert editor.query_one("#preview").display


@pytest.mark.parametrize(("section", "panel"), [
    ("proxmox", wizard._ProxmoxPanel), ("ssh", wizard._SSHPanel), ("bmc", wizard._BMCPanel),
])
async def test_editing_same_target_preserves_literal_but_changing_target_requires_a_new_reference(
    editor, section, panel,
):
    async with editor.run_test(size=(146, 50)) as pilot:
        await pilot.pause()
        editor._show_section(section)
        await pilot.pause()
        widget = editor.query_one(panel)
        widget._open_form(0)
        await pilot.pause()
        assert all("fixture" not in field.value for field in editor.screen.query(wizard.Input))
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert wizard.render_yaml(editor.draft) == editor.yaml_path.read_text()
        widget._open_form(0)
        await pilot.pause()
        editor.screen.query_one("#f-host", wizard.Input).value = "new.invalid"
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert isinstance(editor.screen, wizard._FormModal)
        assert wizard.render_yaml(editor.draft) == editor.yaml_path.read_text()
        field = "token_secret_env" if section == "proxmox" else "password_env"
        editor.screen.query_one("#f-" + field, wizard.Input).value = "ReplacementKey"
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert not isinstance(editor.screen, wizard._FormModal)
        text = wizard.render_yaml(editor.draft)
        assert "new.invalid" in text and "${ReplacementKey}" in text
        assert ("pve" if section == "proxmox" else section) + "-fixture" not in text


async def test_redfish_modal_validates_exact_system_and_tls_and_rejects_ignored_tunnel(editor):
    async with editor.run_test(size=(106, 28)) as pilot:
        await pilot.pause()
        editor._show_section("bmc")
        await pilot.pause()
        editor.query_one(wizard._BMCPanel)._open_form(0)
        await pilot.pause()
        system = editor.screen.query_one("#f-system_id", wizard.Input)
        tls = editor.screen.query_one("#f-verify_tls", wizard.Input)
        jump = editor.screen.query_one("#f-jump_host", wizard.Input)
        assert system.value == "001" and tls.value == "true"
        system.value = "002"
        tls.value = "false"
        jump.value = "edge"
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert isinstance(editor.screen, wizard._FormModal)
        jump.value = ""
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert not isinstance(editor.screen, wizard._FormModal)
        row = yaml.safe_load(wizard.render_yaml(editor.draft))["bmc"]["devices"][0]
        assert row["system_id"] == "002" and row["verify_tls"] is False
        assert row["password"] == "bmc-fixture"


@pytest.mark.parametrize(("section", "field", "bad"), [
    ("server", "srv-host", ""),
    ("server", "srv-port", "invalid"),
    ("server", "srv-named-ttl", "-5"),
    ("server", "srv-refresh-ttl", "0"),
    ("ssh", "ssh-strict", "treu"),
    ("dashboard", "dash-5h", "invalid"),
    ("dashboard", "dash-mode", "unrecognized"),
])
async def test_editor_blocks_saving_invalid_input(editor, section, field, bad):
    before = editor.yaml_path.read_bytes()
    async with editor.run_test(size=(144, 52)) as pilot:
        await pilot.pause()
        editor._show_section(section)
        await pilot.pause()
        editor.query_one("#" + field, wizard.Input).value = bad
        await pilot.pause()
        with pytest.raises(ConfigError):
            editor._write_files(editor.yaml_path, editor.env_path)
        assert editor.yaml_path.read_bytes() == before and not editor.env_path.exists()


async def test_navigation_does_not_inject_explicit_defaults_into_existing_yaml(editor):
    source = editor.yaml_path.read_text().replace(
        "ssh:\n", 'ssh:\n  defaults: {user: ops, key_file: /keys/inherited}\n',
    )
    editor.yaml_path.write_text(source)
    app = wizard.ConfigWizardApp(editor.yaml_path, editor.env_path, draft=wizard.load_yaml_into_draft(editor.yaml_path))
    async with app.run_test(size=(148, 48)) as pilot:
        await pilot.pause()
        for section in ("ssh", "server", "dashboard", "save"):
            app._show_section(section)
            await pilot.pause()
            assert wizard.render_yaml(app.draft) == source


def test_ssh_defaults_cannot_be_silently_discarded(editor):
    editor.draft.ssh.hosts.clear()
    editor.draft.ssh.defaults.key_file = "/keys/unused"
    with pytest.raises(ConfigError, match="ssh"):
        editor._write_files(editor.yaml_path, editor.env_path)


def test_inherited_hidden_password_requires_a_reference_before_adding_targets(editor):
    source = editor.yaml_path.read_text().replace(
        "ssh:\n", "ssh:\n  inherit_proxmox_nodes: true\n  defaults: {user: ops, password: fixture-hidden}\n",
    )
    editor.yaml_path.write_text(source)
    app = wizard.ConfigWizardApp(editor.yaml_path, editor.env_path, draft=wizard.load_yaml_into_draft(editor.yaml_path))
    app.draft.pve_nodes.append(wizard.PVENodeDraft("another", "new.invalid", "ops@pve!probe", "NodeKey"))
    with pytest.raises(ConfigError, match="SSH"):
        app._write_files(app.yaml_path, app.env_path)
    assert app.yaml_path.read_text() == source
    app.draft.ssh.defaults.password_env = "SharedKey"
    app._write_files(app.yaml_path, app.env_path)
    assert "fixture-hidden" not in app.yaml_path.read_text()


def test_mode_and_limit_placeholders_keep_their_original_case(editor):
    source = editor.yaml_path.read_text().replace(
        "  dashboard: {enabled: false}",
        '  dashboard: {mcp_mode: "${Mode}", limits: {per_week_usd: "${WeeklyCap}"}}',
    )
    editor.yaml_path.write_text(source)
    draft = wizard.load_yaml_into_draft(editor.yaml_path)
    assert draft.dashboard.mcp_mode == "${Mode}" and draft.dashboard.limit_week_usd == "${WeeklyCap}"
    assert wizard.render_yaml(draft) == source
