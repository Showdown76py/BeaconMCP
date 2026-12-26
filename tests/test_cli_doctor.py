from __future__ import annotations

from types import SimpleNamespace

import pytest

from beaconmcp import __main__ as cli
from beaconmcp import bmc
from beaconmcp.dashboard import passkeys
from beaconmcp.proxmox import client as pve
from beaconmcp.ssh import client as ssh


YAML = """\
version: 1
proxmox:
  verify_ssl: true
  nodes:
    - {name: pve, host: pve.invalid, token_id: "ops@pve!probe", token_secret: fixture}
ssh:
  hosts:
    - {name: edge, host: edge.invalid, user: ops, password: fixture}
bmc:
  devices:
    - {id: rack, host: rack.invalid, user: ops, password: fixture, type: redfish, verify_tls: true}
features:
  dashboard: {enabled: false}
"""


@pytest.fixture
def preflight(tmp_path, monkeypatch):
    settings = tmp_path / "settings.yaml"
    settings.write_text(YAML)
    monkeypatch.delenv("BEACONMCP_DASHBOARD_ENABLED", raising=False)
    monkeypatch.delenv("BEACONMCP_SESSION_KEY", raising=False)
    monkeypatch.setattr(passkeys, "webauthn_installed", lambda: True)
    calls = []
    results = {
        "pve": {"version": "8.3.2"},
        "ssh": {"exit_code": 0, "stdout": "OK\n"},
        "bmc": {"power_status": "ON"},
    }

    def reply(name, *args):
        calls.append((name, *args))
        value = results[name]
        if isinstance(value, Exception):
            raise value
        return value

    async def ssh_command(name, command, timeout):
        return reply("ssh", name, command, timeout)

    async def power():
        return reply("bmc")

    monkeypatch.setattr(pve, "ProxmoxClient", lambda _: SimpleNamespace(get=lambda *args: reply("pve", *args)))
    monkeypatch.setattr(ssh, "SSHClient", lambda _: SimpleNamespace(exec_command=ssh_command))
    monkeypatch.setattr(bmc, "build_registry", lambda cfg: {"rack": SimpleNamespace(
        id="rack", type="redfish", verify_tls=cfg.bmc_devices[0].verify_tls,
        power_status=power, health=power,
    )})
    return SimpleNamespace(config=settings), results, calls


def test_mixed_doctor_checks_each_target_once(preflight, capsys):
    args, _, calls = preflight
    cli._cmd_doctor(args)
    assert calls == [("pve", "pve", "version"), ("ssh", "edge", "echo OK", 5), ("bmc",)]
    output = capsys.readouterr().out
    assert "8.3.2" in output and "power on" in output and "0 failed" in output
    assert "webauthn" in output


@pytest.mark.parametrize(("name", "response"), [
    ("pve", {"version": "8.3.2", "error": "fixture-secret"}),
    ("pve", {"version": "fixture-secret"}),
    ("pve", RuntimeError("fixture-secret")),
    ("ssh", {"error": "fixture-secret"}),
    ("ssh", {"exit_code": 1, "stderr": "fixture-secret"}),
    ("ssh", {"exit_code": 0, "stdout": "unexpected fixture-secret"}),
    ("ssh", RuntimeError("fixture-secret")),
    ("bmc", {"error": "fixture-secret", "code": "authentication"}),
    ("bmc", RuntimeError("fixture-secret")),
    ("bmc", {"power_status": "unexpected fixture-secret"}),
])
def test_failed_checks_are_counted_without_echoing_remote_data(preflight, capsys, name, response):
    args, results, calls = preflight
    results[name] = response
    with pytest.raises(SystemExit) as exc:
        cli._cmd_doctor(args)
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert "1 failed" in output.out and "fixture-secret" not in output.out + output.err
    assert len(calls) == 3
    if name == "bmc" and isinstance(response, dict) and response.get("code") == "authentication":
        assert "controller rejected the login" in output.out


def test_disabled_ssh_is_skipped_and_unverified_tls_is_not_an_error(preflight, capsys, monkeypatch):
    args, _, calls = preflight
    args.config.write_text(YAML.replace("verify_tls: true", "verify_tls: false") + "  ssh: {enabled: false}\n")
    monkeypatch.setattr(passkeys, "webauthn_installed", lambda: False)
    cli._cmd_doctor(args)
    assert [call[0] for call in calls] == ["pve", "bmc"]
    output = capsys.readouterr().out
    assert "SSH disabled" in output and "without certificate verification" in output
    assert "webauthn" in output and "pip install" in output and "0 failed" in output


def test_missing_dashboard_key_fails_preflight(preflight, monkeypatch, capsys):
    args, _, _ = preflight
    monkeypatch.setenv("BEACONMCP_DASHBOARD_ENABLED", "true")
    with pytest.raises(SystemExit) as exc:
        cli._cmd_doctor(args)
    assert exc.value.code == 1
    output = capsys.readouterr().out
    assert "BEACONMCP_SESSION_KEY" in output and "1 failed" in output


def test_invalid_token_id_is_reported_without_contacting_proxmox(preflight, capsys):
    args, _, calls = preflight
    args.config.write_text(YAML.replace("ops@pve!probe", "fixture-secret"))
    cli._cmd_validate_config(args)
    result = capsys.readouterr()
    assert "user@realm!name" in result.err and "fixture-secret" not in result.out + result.err
    with pytest.raises(SystemExit) as exc:
        cli._cmd_doctor(args)
    assert exc.value.code == 1
    output = capsys.readouterr().out
    assert "user@realm!name" in output and "fixture-secret" not in output
    assert [call[0] for call in calls] == ["ssh", "bmc"]
