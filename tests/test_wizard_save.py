from __future__ import annotations

import base64
import os
import stat

import pytest
from dotenv import dotenv_values

from beaconmcp import wizard
from beaconmcp.config import Config, ConfigError


@pytest.fixture
def paths(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith(("BEACONMCP_", "TARKAMCP_")) or key == "EdgeSecret":
            monkeypatch.delenv(key)
    return tmp_path / "settings.yaml", tmp_path / ".env"


def new_editor(paths):
    draft = wizard.ConfigDraft()
    draft.ssh.hosts = [wizard.SSHHostDraft(name="edge", host="edge.invalid", user="ops", password_env="EdgeSecret")]
    return wizard.ConfigWizardApp(*paths, draft=draft)


def test_new_files_are_private_and_default_session_key_is_created_exactly_once(paths, monkeypatch):
    app = new_editor(paths)
    settings, env = paths
    app._write_files(*paths)
    values = dotenv_values(env)
    assert values["EdgeSecret"] == ""
    key = values["BEACONMCP_SESSION_KEY"]
    assert len(base64.b64decode(key, validate=True)) == 32
    assert key not in settings.read_text() and key not in wizard.preview_yaml(app.draft)
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in paths)
    app._write_files(*paths)
    assert dotenv_values(env) == values
    assert not list(settings.parent.glob("*.bak.*"))
    monkeypatch.setenv("EdgeSecret", "fixture")
    assert Config.load(settings).ssh_available


def test_group_read_is_preserved_and_exported_names_are_not_duplicated(paths):
    app = new_editor(paths)
    _, env = paths
    before = b'export EdgeSecret="fixture-secret"\r\n# Original comment\r\n'
    env.write_bytes(before)
    env.chmod(0o640)
    app._write_files(*paths)
    assert env.read_bytes().startswith(before)
    assert env.read_text().count("EdgeSecret=") == 1
    assert dotenv_values(env)["EdgeSecret"] == "fixture-secret"
    assert dotenv_values(env)["BEACONMCP_SESSION_KEY"] == ""
    assert stat.S_IMODE(env.stat().st_mode) == 0o640


def test_existing_yaml_never_generates_a_new_session_key_and_backup_is_exact(paths):
    settings, env = paths
    before = b"version: 1\r\n# old config\r\n"
    settings.write_bytes(before)
    app = new_editor(paths)
    app._write_files(*paths)
    assert dotenv_values(env)["BEACONMCP_SESSION_KEY"] == ""
    backup, = settings.parent.glob("settings.yaml.bak.*")
    assert backup.read_bytes() == before and stat.S_IMODE(backup.stat().st_mode) == 0o600


@pytest.mark.parametrize("old", [None, "version: 1\n"])
def test_blank_editor_detects_new_or_changed_yaml_before_writing_anything(paths, old):
    settings, env = paths
    if old is not None:
        settings.write_text(old)
    app = new_editor(paths)
    settings.write_text("external edit")
    with pytest.raises((ConfigError, ValueError), match="changed"):
        app._write_files(*paths)
    assert settings.read_text() == "external edit" and not env.exists()
    assert not list(settings.parent.glob("*.bak.*"))


@pytest.mark.parametrize("collision", ["same", "hardlink", "symlink", "state"])
def test_yaml_environment_and_state_must_be_distinct(paths, collision):
    settings, env = paths
    settings.write_text("version: 1\n")
    if collision == "same":
        env = settings
    if collision == "hardlink":
        env.hardlink_to(settings)
    if collision == "symlink":
        env.symlink_to(settings)
    app = new_editor((settings, env))
    if collision == "state":
        app.draft.server.clients_file = str(env)
    with pytest.raises(ConfigError, match="same file"):
        app._write_files(settings, env)
    assert settings.read_text() == "version: 1\n"
    assert not list(settings.parent.glob("*.bak.*"))


@pytest.mark.parametrize("bad", ["no_capability", "bad_port", "bad_budget", "bad_bmc", "disabled_dcr", "duplicate"])
def test_no_files_are_written_before_schema_validation(paths, bad):
    app = new_editor(paths)
    draft = app.draft
    if bad == "no_capability":
        draft.ssh.hosts.clear()
    if bad == "bad_port":
        draft.ssh.hosts[0].port = 99999
    if bad == "bad_budget":
        draft.dashboard.limit_week_usd = float("nan")
    if bad == "bad_bmc":
        draft.bmc_devices.append(wizard.BMCDeviceDraft(
            id="rack", host="rack.invalid", type="ipmi", user="ops", password_env="PW", system_id="001",
        ))
    if bad == "disabled_dcr":
        draft.dashboard.enabled = False
        draft.server.allow_dynamic_registration = True
    if bad == "duplicate":
        draft.ssh.hosts.append(draft.ssh.hosts[0])
    with pytest.raises(ConfigError):
        app._write_files(*paths)
    assert not list(paths[0].parent.iterdir())


@pytest.mark.parametrize("old", [None, "OTHER=fixture\n"])
def test_yaml_commit_failure_rolls_back_only_the_environment_patch(paths, monkeypatch, old):
    settings, env = paths
    settings.write_text("version: 1\n")
    if old is not None:
        env.write_text(old)
    app = new_editor(paths)
    write = wizard._atomic_private_write

    def failing(path, *args, **kwargs):
        if path == settings:
            assert "EdgeSecret=" in env.read_text()
            raise OSError("fixture disk failure")
        return write(path, *args, **kwargs)

    monkeypatch.setattr(wizard, "_atomic_private_write", failing)
    with pytest.raises(OSError):
        app._write_files(*paths)
    assert settings.read_text() == "version: 1\n"
    assert (env.read_text() if env.exists() else None) == old


def test_rollback_never_overwrites_a_new_environment_edit(paths, monkeypatch):
    settings, env = paths
    app = new_editor(paths)
    write = wizard._atomic_private_write

    def failing(path, *args, **kwargs):
        if path == settings:
            env.write_text("ANOTHER=concurrent\n")
            raise OSError("fixture disk failure")
        return write(path, *args, **kwargs)

    monkeypatch.setattr(wizard, "_atomic_private_write", failing)
    with pytest.raises(ConfigError, match="environment"):
        app._write_files(*paths)
    assert not settings.exists()
    assert env.read_text() == "ANOTHER=concurrent\n"


def test_unparseable_environment_is_preserved_without_echoing_its_content(paths):
    settings, env = paths
    env.write_text('KEY="fixture-secret\n')
    app = new_editor(paths)
    with pytest.raises(ConfigError) as error:
        app._write_files(*paths)
    assert "fixture-secret" not in str(error.value)
    assert not settings.exists() and env.read_text() == 'KEY="fixture-secret\n'


def test_second_editor_cannot_interleave_writes(paths):
    settings, env = paths
    app = new_editor(paths)
    with wizard._save_locks(settings):
        with pytest.raises(ConfigError, match="Another editor"):
            app._write_files(*paths)
    assert not settings.exists() and not env.exists()
    app._write_files(*paths)
    assert settings.exists() and env.exists()


def test_run_wizard_refuses_bad_source_without_printing_secrets(paths, capsys):
    settings, env = paths
    settings.write_text("server: [fixture-secret,\n")
    assert wizard.run_wizard(settings) == 1
    error = capsys.readouterr().err
    assert "invalid YAML" in error and "fixture-secret" not in error
    assert not env.exists() and settings.read_text() == "server: [fixture-secret,\n"
