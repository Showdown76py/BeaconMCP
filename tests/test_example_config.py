from __future__ import annotations

import base64
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from dotenv import dotenv_values

from beaconmcp.config import Config


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "beaconmcp.yaml.example"
ENVIRONMENT = ROOT / ".env.example"


def test_required_topology_credentials_match_the_environment_template():
    raw = yaml.safe_load(SAMPLE.read_text())
    refs = set(re.findall(r"\$\{([a-zA-Z0-9_]+)\}", repr(raw)))
    template = dotenv_values(ENVIRONMENT, interpolate=False)
    assert refs == set(template)
    assert not any(template.values())
    assert {"VPS2_PW", "RACK3_IDRAC_PASSWORD", "PVE1_TOKEN_SECRET"} <= refs
    assert "GEMINI_API_KEY" not in refs and "BEACONMCP_SESSION_KEY" not in refs


def test_sample_binds_locally_and_verifies_infrastructure_certificates(tmp_path, monkeypatch):
    for key in dotenv_values(ENVIRONMENT):
        monkeypatch.setenv(key, "fixture")
    path = tmp_path / "settings.yaml"
    path.write_text(SAMPLE.read_text())
    cfg = Config.load(path)
    assert cfg.server.host == "127.0.0.1" and not cfg.server.trusted_proxies
    assert cfg.verify_ssl is True and all(d.verify_tls for d in cfg.bmc_devices if d.type != "ipmi")
    assert cfg.get_ssh_host("pve1") and cfg.get_bmc_device("rack1-ilo").jump_host == "pve1"
    assert not cfg.server.allow_dynamic_registration and not cfg.server.oidc.enabled


@pytest.mark.parametrize(("dashboard", "chat"), [(False, False), (True, False), (True, True)])
def test_copied_example_starts_offline_with_optional_dashboard_and_chat(tmp_path, dashboard, chat):
    folder = tmp_path / "instance"
    folder.mkdir()
    path = folder / "beaconmcp.yaml"
    path.write_text(SAMPLE.read_text())
    values = {key: "synthetic-credential" for key in dotenv_values(ENVIRONMENT)}
    if dashboard:
        values["BEACONMCP_SESSION_KEY"] = base64.b64encode(bytes(32)).decode("ascii")
    else:
        values["BEACONMCP_DASHBOARD_ENABLED"] = "false"
    if chat:
        values["GEMINI_API_KEY"] = "synthetic-chat-key"
    (folder / ".env").write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    state = tmp_path / "state"
    env = {
        "PATH": os.environ["PATH"], "HOME": str(tmp_path), "PYTHONPATH": str(ROOT / "src"),
        "BEACONMCP_CLIENTS_FILE": str(state / "clients.json"), "BEACONMCP_AUDIT_LOG": "-",
        "BEACONMCP_DASHBOARD_DB": str(state / "dashboard.db"),
    }
    for command in ("validate-config", "check-startup"):
        result = subprocess.run(
            [sys.executable, "-m", "beaconmcp", command, "--config", str(path)],
            text=True, capture_output=True, timeout=60, cwd=tmp_path, env=env,
        )
        assert result.returncode == 0, result.stderr
        assert "synthetic-" not in result.stdout + result.stderr
        assert not state.exists()
        if command == "validate-config":
            effective = yaml.safe_load(result.stdout)
            settings = effective["features"]["dashboard"]
            assert settings["enabled"] is dashboard
            assert settings["gemini_api_key"] == ("***" if chat else "")
            assert effective["server"]["session_key"] == ("***" if dashboard else "")
        else:
            assert "/health answers" in result.stdout
