from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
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
    for filename in ("pyproject.toml", "README.md", "LICENSE", "constraints.txt"):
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
    assert "python scripts/check_dist.py" in commands
    assert "Commons Clause" in commands
    assert "logo.webp" in commands and "apple-touch-icon.png" in commands and "mark.svg" in commands
    assert "docker volume create" in commands and "auth create" in commands and "auth list" in commands
    for step in steps:
        if "uses" in step:
            owner, sha = step["uses"].split("@")
            assert len(sha) == 40 and int(sha, 16)
            if owner == "actions/checkout":
                assert not step["with"]["persist-credentials"]


def test_service_runs_unprivileged_with_its_own_state():
    service = (ROOT / "deploy/beaconmcp.service").read_text().splitlines()
    for setting in (
        "User=beaconmcp", "Group=beaconmcp", "StateDirectory=beaconmcp",
        "StateDirectoryMode=0700", "UMask=0077", "NoNewPrivileges=true",
        "PrivateTmp=true", "ProtectSystem=strict", "ProtectHome=true",
        "CapabilityBoundingSet=", "Environment=HOME=/var/lib/beaconmcp",
    ):
        assert setting in service


def test_installer_does_not_upgrade_or_replace_an_existing_install():
    script = (ROOT / "deploy/install.sh").read_text()
    assert "rm -rf" not in script
    assert "git pull" not in script
    assert "git clone" not in script
    assert not any(line.startswith(("systemctl enable", "systemctl start")) for line in script.splitlines())
    assert "umask 077" in script


def test_installer_with_stubbed_host_tools(tmp_path):
    root = tmp_path / "checkout"
    root.mkdir()
    (root / ".git").mkdir()
    for name in (".env.example", "beaconmcp.yaml.example"):
        shutil.copy(ROOT / name, root)
    shutil.copytree(ROOT / "deploy", root / "deploy")
    commands = tmp_path / "commands"
    commands.mkdir()
    calls = tmp_path / "calls"

    def stub(command, script):
        executable = commands / command
        executable.write_text(f'#!/bin/sh\necho "{command} $*" >> "$CALLS"\n{script}\n')
        executable.chmod(0o700)

    stub("id", "echo 0")
    stub("getent", "exit 2")
    stub("git", 'if [ "$1" = rev-parse ]; then echo fixture; fi')
    for name in ("apt-get", "useradd", "systemctl", "runuser", "find"):
        stub(name, "exit 0")
    for name in ("cat", "sed"):
        (commands / name).symlink_to(shutil.which(name))
    stub("python3", """
if [ "$1 $2" = "-m venv" ]; then
    "$PYTHON" -c 'from pathlib import Path
path = Path(".venv/bin/python")
path.parent.mkdir(parents=True)
path.write_text("#!/bin/sh\\nexit 0\\n")
path.chmod(0o700)'
else
    exec "$PYTHON" "$@"
fi""")
    stub("install", """
exec "$PYTHON" -c 'from pathlib import Path
import sys
args = sys.argv[1:]
path = Path(args[-1])
if "-d" in args:
    path.mkdir()
else:
    path.write_bytes(Path(args[-2]).read_bytes())
path.chmod(int(args[args.index("-m") + 1], 8))' "$@"
""")
    script = (root / "deploy/install.sh").read_text().replace(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH='{commands}'",
    )
    targets = {"root": root, "state": tmp_path / "state", "unit": tmp_path / "unit", "wrapper": tmp_path / "cli"}
    for key, path in targets.items():
        original = next(line for line in script.splitlines() if line.startswith(key + "="))
        script = script.replace(original, f"{key}='{path}'")

    def install():
        return subprocess.run(
            ["/bin/bash", "-c", script], cwd=root,
            env={"PATH": str(commands), "CALLS": str(calls), "PYTHON": sys.executable},
            text=True, capture_output=True, timeout=30,
        )

    result = install()
    assert result.returncode == 0, result.stderr
    config = yaml.safe_load((root / "beaconmcp.yaml").read_text())
    assert config["server"]["host"] == "127.0.0.1"
    assert config["server"]["clients_file"] == str(targets["state"] / "clients.json")
    assert not config["features"]["updates"]["allow_self_update"]
    assert not config["features"]["updates"]["enabled"]
    env_path = root / ".env"
    assert (env_path.stat().st_mode & 0o777) == 0o640
    original = env_path.read_bytes()
    key, = [line.partition(b"=")[2] for line in original.splitlines() if line.startswith(b"BEACONMCP_SESSION_KEY=")]
    assert len(base64.b64decode(key, validate=True)) == 32
    assert key.decode() not in result.stdout + result.stderr
    assert targets["unit"].read_bytes() == (ROOT / "deploy/beaconmcp.service").read_bytes()
    assert targets["wrapper"].read_bytes() == (ROOT / "deploy/beaconmcp").read_bytes()
    assert install().returncode != 0
    assert env_path.read_bytes() == original
    assert calls.read_text().count("apt-get update") == 1
    assert [line for line in calls.read_text().splitlines() if line.startswith("systemctl ")] == ["systemctl daemon-reload"]
