from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
MARKER = b'{"status":"ok","server":"beaconmcp"}'


@pytest.mark.parametrize(("status", "body", "ok"), [
    (200, MARKER, True),
    (200, b'<html>Logged out</html>', False),
    (200, b'{"status":"ok"}', False),
    (200, b'{"status":"ok","server":"other"}', False),
    (200, b'{"server":"beaconmcp","status":"offline"}', False),
    pytest.param(200, MARKER + b" " * 4096, False, id="oversized"),
    (302, MARKER, False),
    (503, MARKER, False),
])
def test_probe_requires_a_direct_bounded_beacon_response(monkeypatch, status, body, ok):
    from beaconmcp import health

    calls = []

    class StubConnection:
        def __init__(self, host, port, *, timeout):
            assert (host, port, timeout) == ("::1", 9200, 3)

        def request(self, method, path):
            calls.append((method, path))

        def getresponse(self):
            return SimpleNamespace(status=status, read=lambda limit: body[:limit])

        def close(self):
            calls.append("closed")

    monkeypatch.setattr(health, "HTTPConnection", StubConnection)
    monkeypatch.setenv("HTTP_PROXY", "http://unused.invalid")
    assert health.probe("http://[::1]:9200/health") is ok
    assert calls == [("GET", "/health"), "closed"]


def test_container_health_uses_effective_bind(monkeypatch):
    from beaconmcp import health
    from beaconmcp.config import Config

    config = SimpleNamespace(server=SimpleNamespace(host="::", port=9388))
    monkeypatch.setattr(Config, "load", lambda: config)
    monkeypatch.delenv("BEACONMCP_HOST", raising=False)
    monkeypatch.delenv("BEACONMCP_PORT", raising=False)
    assert health.configured_url() == "http://[::1]:9388/health"
    monkeypatch.setenv("BEACONMCP_HOST", "0.0.0.0")
    monkeypatch.setenv("BEACONMCP_PORT", "9500")
    assert health.configured_url() == "http://127.0.0.1:9500/health"


def test_compose_keeps_atomic_registry_and_databases_together():
    service = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["beaconmcp"]
    assert service["read_only"]
    assert "ALL" in service["cap_drop"]
    assert "no-new-privileges:true" in service["security_opt"]
    state = next(v for v in service["volumes"] if v["target"] == "/state")
    assert state["source"] == "beaconmcp-state" and not state.get("read_only")
    config = next(v for v in service["volumes"] if v["target"] == "/config/beaconmcp.yaml")
    assert config["read_only"] and not config["bind"]["create_host_path"]
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "HOME=/state" in dockerfile and "--home /state" in dockerfile
    for setting, filename in [
        ("CLIENTS_FILE", "clients.json"),
        ("TOKENS_DB", "tokens.db"),
        ("DASHBOARD_DB", "dashboard.db"),
        ("AUDIT_LOG", "audit.log"),
    ]:
        key = f"BEACONMCP_{setting}"
        assert service["environment"][key] == f"/state/{filename}"
        assert f"{key}=/state/{filename}" in dockerfile
    assert 'CMD ["python", "-m", "beaconmcp.health"]' in dockerfile


def test_docker_context_starts_from_an_allowlist():
    rules = [line.strip() for line in (ROOT / ".dockerignore").read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    assert rules[0] == "**"
    for filename in ("pyproject.toml", "README.md", "constraints.txt"):
        assert "!" + filename in rules
    assert "!src/**" not in rules
    assert not any(rule.startswith("!") and "env" in rule for rule in rules)
    assert "!src/beaconmcp/proxmox/apps/*.html" in rules
    assert "!src/beaconmcp/assets/client_logos/simpleicons/_meta.json" in rules
    assert json.loads((ROOT / "src/beaconmcp/assets/client_logos/simpleicons/_meta.json").read_text())


def test_ci_runs_browser_controllers_and_checks_assets_and_container_state():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    steps = [step for job in jobs.values() for step in job["steps"]]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "node --test tests/frontend/*.test.cjs" in commands
    assert "logo.webp" in commands and "apple-touch-icon.png" in commands and "mark.svg" in commands
    assert "docker volume create" in commands and "auth create" in commands and "auth list" in commands
    for step in steps:
        if "uses" in step:
            owner, sha = step["uses"].split("@")
            assert len(sha) == 40 and int(sha, 16)
            if owner == "actions/checkout":
                assert not step["with"]["persist-credentials"]
