"""Update detection / self-update tests.

git operations run for real against throwaway repositories built in
``tmp_path``: the whole point of this module is that it drives git
correctly, and a mocked ``subprocess.run`` would only prove the mock
agrees with itself. The two genuinely unsafe steps -- ``pip install`` and
the ``check-startup`` subprocess -- are the ones we stub, so the tests
exercise the *orchestration* (fetch, verify, fast-forward, check, roll
back) without touching the interpreter this suite runs in. The post-restart
watchdog script runs for real under ``/bin/sh`` with fake ``systemctl``,
``pip`` and health probe executables.

Run with::

    pytest tests/test_updates.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp import updates  # noqa: E402
from beaconmcp.auth import TotpResult  # noqa: E402
from beaconmcp.config import UpdatesConfig  # noqa: E402
from beaconmcp.dashboard.app import (  # noqa: E402
    DashboardDeps,
    build_dashboard_routes,
)
from beaconmcp.dashboard.csrf import CSRF_COOKIE  # noqa: E402
from beaconmcp.dashboard.db import Database  # noqa: E402
from beaconmcp.dashboard.session import SessionStore  # noqa: E402
from beaconmcp.updates import Installation  # noqa: E402


pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="git is required for update tests"
)


# ---------------------------------------------------------------------------
# git fixtures
# ---------------------------------------------------------------------------

def _run(*args: str, cwd: Path) -> None:
    subprocess.run(
        list(args), cwd=str(cwd), check=True,
        capture_output=True, text=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )


def _commit(repo: Path, message: str, files: dict[str, str] | None = None) -> None:
    for name, content in (files or {}).items():
        (repo / name).write_text(content, encoding="utf-8")
        _run("git", "add", name, cwd=repo)
    _run("git", "commit", "--allow-empty", "-m", message, cwd=repo)


@pytest.fixture()
def upstream(tmp_path: Path) -> Path:
    """An 'upstream' repo standing in for GitHub."""
    repo = tmp_path / "upstream"
    repo.mkdir()
    _run("git", "init", "--initial-branch=main", cwd=repo)
    _run("git", "config", "user.email", "t@example.com", cwd=repo)
    _run("git", "config", "user.name", "Test", cwd=repo)
    _commit(repo, "initial", {
        ".env.example": "BEACONMCP_SESSION_KEY=\n# GEMINI_API_KEY=\n",
        "beaconmcp.yaml.example": "server:\n  port: 8420\n",
        "pyproject.toml": "[project]\nname = 'x'\n",
    })
    return repo


@pytest.fixture()
def checkout(tmp_path: Path, upstream: Path) -> Path:
    """A clone of ``upstream``, i.e. what /opt/beaconmcp looks like."""
    local = tmp_path / "local"
    _run("git", "clone", str(upstream), str(local), cwd=tmp_path)
    _run("git", "config", "user.email", "t@example.com", cwd=local)
    _run("git", "config", "user.name", "Test", cwd=local)
    return local


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path_factory):
    """No test inherits update settings, or the developer's git config.

    A global ``commit.gpgsign`` or ``gpg.format`` would otherwise sign the
    "unsigned" commits these tests build, or change how they are checked.
    """
    monkeypatch.setattr(updates, "_runtime", updates._Runtime())
    empty = tmp_path_factory.mktemp("gitconfig") / "config"
    empty.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _install(root: Path) -> Installation:
    return Installation(
        kind="git", root=root, python=sys.executable, venv=None,
        editable=True, under_systemd=False, service=None, in_container=False,
    )


def _advance(upstream: Path, message: str, files: dict[str, str] | None = None) -> None:
    """Push a new commit upstream so the checkout falls behind."""
    _commit(upstream, message, files)


# ---------------------------------------------------------------------------
# Installation detection
# ---------------------------------------------------------------------------

def test_detects_this_checkout_as_git():
    install = updates.detect_installation()
    assert install.kind == "git"
    assert install.root is not None and (install.root / ".git").exists()


def test_systemd_detected_from_invocation_id(monkeypatch):
    monkeypatch.setenv("INVOCATION_ID", "deadbeef")
    assert updates.detect_installation().under_systemd is True
    monkeypatch.delenv("INVOCATION_ID")
    assert updates.detect_installation().under_systemd is False


def test_current_version_is_not_the_stale_placeholder():
    # __init__ used to hard-code 0.1.0 while pyproject said 2.0.0.
    assert updates.current_version() != "0.1.0"


# ---------------------------------------------------------------------------
# Instructions per install kind
# ---------------------------------------------------------------------------

def test_git_instructions_include_pull_and_install(tmp_path):
    steps = updates.manual_instructions(_install(tmp_path))
    assert any("git pull" in s for s in steps)
    assert any("install -e ." in s for s in steps)
    assert not any("systemctl" in s for s in steps)


def test_git_instructions_add_restart_when_a_service_exists(tmp_path):
    install = _install(tmp_path)
    install.service = "beaconmcp"
    steps = updates.manual_instructions(install)
    assert steps[-1] == "systemctl restart beaconmcp"


def test_git_instructions_prefer_the_venv_pip(tmp_path):
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "pip").write_text("#!/bin/sh\n")
    install = _install(tmp_path)
    install.venv = venv
    steps = updates.manual_instructions(install)
    assert str(venv / "bin" / "pip") in " ".join(steps)


def test_docker_instructions_do_not_mention_pip():
    install = Installation(
        kind="docker", root=None, python=sys.executable, venv=None,
        editable=False, under_systemd=False, service=None, in_container=True,
    )
    steps = updates.manual_instructions(install)
    assert any("docker" in s for s in steps)
    assert "docker compose build --pull beaconmcp" in steps
    assert steps[-1] == "docker compose up -d beaconmcp"
    assert not any("pip install" in s for s in steps)


def test_unknown_installation_does_not_recommend_the_fresh_installer(tmp_path):
    install = _install(tmp_path)
    install.kind = "unknown"
    install.root = None
    steps = updates.check_for_update(install=install).instructions
    assert any("docs/updates.md" in step for step in steps)
    assert all("install.sh" not in step for step in steps)


def test_pasted_update_stops_on_a_failed_step(tmp_path):
    script = updates._manual_script(["(false && true)", "echo should-not-run"])
    result = subprocess.run(["sh", "-c", "\n".join(script)], cwd=tmp_path, text=True, capture_output=True)
    assert result.returncode != 0 and not result.stdout


def test_pip_instructions_point_at_the_git_url():
    install = Installation(
        kind="pip", root=None, python="/usr/bin/python3", venv=None,
        editable=False, under_systemd=False, service=None, in_container=False,
    )
    steps = updates.manual_instructions(install)
    assert any("git+https://github.com/Showdown76py/BeaconMCP" in s for s in steps)


# ---------------------------------------------------------------------------
# Check
# ---------------------------------------------------------------------------

def test_up_to_date_checkout_reports_no_update(checkout):
    info = updates.check_for_update(install=_install(checkout))
    assert info.error is None
    assert info.available is False
    assert info.behind == 0
    assert info.current_ref == info.latest_ref


def test_behind_checkout_reports_commits_and_log(checkout, upstream):
    _advance(upstream, "feat: shiny thing")
    _advance(upstream, "fix: subtle bug")
    info = updates.check_for_update(install=_install(checkout))
    assert info.available is True
    assert info.behind == 2
    assert [c["subject"] for c in info.commits] == [
        "fix: subtle bug", "feat: shiny thing",
    ]
    assert info.can_self_update is True
    assert info.blockers == []
    assert info.to_json()["compare_url"].endswith(
        f"{info.current_ref}...{info.latest_ref}"
    )


def test_dirty_checkout_blocks_self_update(checkout, upstream):
    _advance(upstream, "feat: thing")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'edited'\n")
    info = updates.check_for_update(install=_install(checkout))
    assert info.available is True
    assert info.can_self_update is False
    assert any("uncommitted" in b for b in info.blockers)


def test_non_git_install_reports_why_it_cannot_check():
    install = Installation(
        kind="pip", root=None, python=sys.executable, venv=None,
        editable=False, under_systemd=False, service=None, in_container=False,
    )
    info = updates.check_for_update(install=install)
    assert info.available is False
    assert "pip install" in (info.error or "") or "not a git checkout" in (info.error or "")
    assert info.can_self_update is False


def test_unreachable_remote_degrades_to_an_error(checkout, tmp_path):
    _run("git", "remote", "set-url", "origin", str(tmp_path / "gone"), cwd=checkout)
    info = updates.check_for_update(install=_install(checkout))
    assert info.available is False
    assert info.error and "remote" in info.error


def test_check_result_is_cached(monkeypatch):
    updates.invalidate_cache()
    calls = []

    def fake(**kwargs):
        calls.append(1)
        return updates.UpdateInfo(checked_at=time.time())

    monkeypatch.setattr(updates, "_check_uncached", fake)
    updates.check_for_update()
    updates.check_for_update()
    assert len(calls) == 1
    updates.check_for_update(force=True)
    assert len(calls) == 2
    updates.invalidate_cache()


# ---------------------------------------------------------------------------
# Config drift
# ---------------------------------------------------------------------------

def test_env_names_include_commented_examples():
    text = "A=1\n# B=\nexport C=3\n#not_a_var\n"
    assert updates._env_names(text) == ["A", "B", "C"]


def test_yaml_paths_are_dotted_and_ignore_list_indices():
    paths = updates._yaml_paths("a:\n  b: 1\nlist:\n  - x: 1\n")
    assert "a" in paths and "a.b" in paths
    assert "list" in paths and "list.x" in paths


def test_drift_reports_new_env_var(checkout, upstream, monkeypatch):
    monkeypatch.delenv("NEW_SECRET", raising=False)
    (checkout / ".env").write_text("BEACONMCP_SESSION_KEY=abc\n")
    _advance(upstream, "feat: new secret", {
        ".env.example": "BEACONMCP_SESSION_KEY=\nNEW_SECRET=\n",
    })
    info = updates.check_for_update(install=_install(checkout))
    assert info.drift.new_env_vars == ["NEW_SECRET"]


def test_drift_ignores_vars_already_set_in_the_environment(
    checkout, upstream, monkeypatch,
):
    monkeypatch.setenv("NEW_SECRET", "already-there")
    (checkout / ".env").write_text("BEACONMCP_SESSION_KEY=abc\n")
    _advance(upstream, "feat: new secret", {
        ".env.example": "BEACONMCP_SESSION_KEY=\nNEW_SECRET=\n",
    })
    info = updates.check_for_update(install=_install(checkout))
    assert info.drift.new_env_vars == []


def test_drift_reports_new_yaml_settings(checkout, upstream):
    (checkout / "beaconmcp.yaml").write_text("server:\n  port: 8420\n")
    _advance(upstream, "feat: knob", {
        "beaconmcp.yaml.example": "server:\n  port: 8420\nfeatures:\n  updates:\n    enabled: true\n",
    })
    info = updates.check_for_update(install=_install(checkout))
    assert "features" in info.drift.new_config_keys
    assert "features.updates.enabled" in info.drift.new_config_keys


def test_drift_is_empty_when_nothing_new(checkout, upstream):
    (checkout / "beaconmcp.yaml").write_text("server:\n  port: 8420\n")
    (checkout / ".env").write_text("BEACONMCP_SESSION_KEY=abc\nGEMINI_API_KEY=x\n")
    _advance(upstream, "docs: typo")
    info = updates.check_for_update(install=_install(checkout))
    assert info.drift.empty


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------

@pytest.fixture()
def stub_side_effects(monkeypatch):
    """Stub pip + check-startup; git stays real.

    Returns the recorded command list plus a dict the test mutates to make
    a given step fail.
    """
    recorded: list[list[str]] = []
    outcomes = {"pip": 0, "validate": 0}

    def fake_run(cmd, cwd, timeout, env=None):
        recorded.append(list(cmd))
        if "pip" in " ".join(cmd):
            return outcomes["pip"], "pip output"
        if "check-startup" in cmd:
            return outcomes["validate"], "config error: BEACONMCP_NEW_KEY is required"
        return 0, ""

    monkeypatch.setattr(updates, "_run", fake_run)
    monkeypatch.setattr(updates, "_schedule_restart", lambda service, delay, watchdog=None: "unwatched")
    return recorded, outcomes


def test_apply_refuses_a_dirty_checkout(checkout, upstream, stub_side_effects):
    _advance(upstream, "feat: thing")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'edited'\n")
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is False
    assert "uncommitted" in result.message
    assert result.steps[0].name == "preflight" and result.steps[0].ok is False


def test_apply_refuses_a_non_git_install(stub_side_effects):
    install = Installation(
        kind="docker", root=None, python=sys.executable, venv=None,
        editable=False, under_systemd=False, service=None, in_container=True,
    )
    result = updates.apply_update(install=install)
    assert result.ok is False
    assert "docker install" in result.message


def test_apply_is_a_noop_when_already_current(checkout, stub_side_effects):
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is True
    assert "Already up to date" in result.message


def test_apply_pulls_installs_validates_and_restarts(
    checkout, upstream, stub_side_effects,
):
    recorded, _ = stub_side_effects
    _advance(upstream, "feat: shiny")
    install = _install(checkout)
    install.service = "beaconmcp"
    install.under_systemd = True

    result = updates.apply_update(install=install, restart_delay=3)

    assert result.ok is True
    assert result.rolled_back is False
    assert result.from_ref != result.to_ref
    names = [s.name for s in result.steps]
    assert names == [
        "preflight", "fetch", "git-update", "pip-install", "check-startup", "restart",
    ]
    # The pull actually moved the checkout.
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(checkout),
        capture_output=True, text=True,
    ).stdout.strip()
    assert head.startswith(result.to_ref)
    assert result.restart_scheduled is True
    assert result.restart_in_seconds == 3
    assert any("check-startup" in c for cmd in recorded for c in cmd)


def test_apply_rolls_back_when_the_new_code_rejects_the_config(
    checkout, upstream, stub_side_effects,
):
    recorded, outcomes = stub_side_effects
    outcomes["validate"] = 1
    _advance(upstream, "feat: needs a new setting")
    before = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(checkout),
        capture_output=True, text=True,
    ).stdout.strip()

    result = updates.apply_update(install=_install(checkout))

    assert result.ok is False
    assert result.rolled_back is True
    assert "does not start with your configuration" in result.message
    assert "was NOT restarted" in result.message
    assert "BEACONMCP_NEW_KEY" in result.message
    after = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(checkout),
        capture_output=True, text=True,
    ).stdout.strip()
    assert after == before, "checkout must be back where it started"


def test_apply_rolls_back_when_dependencies_fail(
    checkout, upstream, stub_side_effects,
):
    _, outcomes = stub_side_effects
    outcomes["pip"] = 1
    _advance(upstream, "feat: new dep")
    before = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(checkout),
        capture_output=True, text=True,
    ).stdout.strip()

    result = updates.apply_update(install=_install(checkout))

    assert result.ok is False
    assert result.rolled_back is True
    assert "Dependency install failed" in result.message
    after = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(checkout),
        capture_output=True, text=True,
    ).stdout.strip()
    assert after == before


def test_apply_reports_new_config_after_success(
    checkout, upstream, stub_side_effects,
):
    (checkout / ".env").write_text("BEACONMCP_SESSION_KEY=abc\n")
    _advance(upstream, "feat: new knob", {
        ".env.example": "BEACONMCP_SESSION_KEY=\nBEACONMCP_NEW_THING=\n",
    })
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is True
    assert result.drift.new_env_vars == ["BEACONMCP_NEW_THING"]
    assert "BEACONMCP_NEW_THING" in result.message


def test_apply_without_a_service_tells_you_to_restart(
    checkout, upstream, stub_side_effects,
):
    _advance(upstream, "feat: thing")
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is True
    assert result.restart_scheduled is False
    assert "Restart the server process" in result.message


# ---------------------------------------------------------------------------
# Concurrency
#
# Two entry points reach this code: the dashboard button and the MCP tool.
# Two `git pull` / `pip install` runs in one checkout would fight over
# index.lock and could leave a half-applied tree.
# ---------------------------------------------------------------------------

def test_a_second_update_is_refused_while_one_runs(checkout, upstream, monkeypatch):
    import threading

    _advance(upstream, "feat: thing")
    started = threading.Event()
    release = threading.Event()
    second: dict[str, object] = {}

    real_run = updates._run

    def blocking_run(cmd, cwd, timeout, env=None):
        if "pip" in " ".join(cmd):
            started.set()
            release.wait(10)
            return 0, "pip output"
        if "check-startup" in cmd:
            return 0, ""
        return real_run(cmd, cwd, timeout)

    monkeypatch.setattr(updates, "_run", blocking_run)
    monkeypatch.setattr(updates, "_schedule_restart", lambda service, delay, watchdog=None: "unwatched")

    install = _install(checkout)
    first: dict[str, object] = {}

    def run_first():
        first["result"] = updates.apply_update(install=install)

    t = threading.Thread(target=run_first)
    t.start()
    try:
        assert started.wait(10), "first update never reached the pip step"
        # A second caller must be told, not queued behind a long pip run.
        second["result"] = updates.apply_update(install=install)
    finally:
        release.set()
        t.join(15)

    busy = second["result"]
    assert busy.ok is False
    assert "already running" in busy.message
    assert busy.from_ref is None, "the refused caller must not touch git"
    assert first["result"].ok is True


def test_the_lock_is_released_after_a_failure(checkout, upstream, stub_side_effects):
    _, outcomes = stub_side_effects
    outcomes["validate"] = 1
    _advance(upstream, "feat: thing")
    first = updates.apply_update(install=_install(checkout))
    assert first.ok is False and first.rolled_back is True
    # Second call must run, not report "already running".
    second = updates.apply_update(install=_install(checkout))
    assert "already running" not in second.message


def test_concurrent_checks_fetch_once(monkeypatch):
    import threading

    updates.invalidate_cache()
    calls = []
    gate = threading.Event()

    def slow_check(**kwargs):
        calls.append(1)
        gate.wait(5)
        return updates.UpdateInfo(checked_at=time.time())

    monkeypatch.setattr(updates, "_check_uncached", slow_check)
    threads = [
        threading.Thread(target=lambda: updates.check_for_update())
        for _ in range(4)
    ]
    for t in threads:
        t.start()
    time.sleep(0.4)
    gate.set()
    for t in threads:
        t.join(10)

    assert len(calls) == 1, f"expected one fetch, got {len(calls)}"
    updates.invalidate_cache()


def test_restart_command_passes_values_through_argv(monkeypatch):
    """No shell interpolation, so a future configurable unit name is safe."""
    seen = {}

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            seen["cmd"] = cmd

    monkeypatch.setattr(
        updates.shutil, "which", lambda name: "/bin/systemctl" if name == "systemctl" else None,
    )
    monkeypatch.setattr(updates.subprocess, "Popen", FakePopen)
    assert updates._schedule_restart("beaconmcp; rm -rf /", 5) == "unwatched"
    cmd = seen["cmd"]
    # The dangerous string is an argument, never part of the script.
    assert "beaconmcp; rm -rf /" in cmd
    assert "rm -rf" not in cmd[2]
    assert cmd[2] == 'sleep "$1"; systemctl restart "$2"'


def _watchdog(tmp_path, python="/opt/venv/bin/python", pip=("/opt/venv/bin/pip",)):
    return updates._Watchdog(
        health_url="http://127.0.0.1:8420/health", root=tmp_path,
        from_sha="a" * 40, to_sha="b" * 40, python=python, pip=list(pip),
    )


def test_restart_with_a_watchdog_runs_as_its_own_transient_unit(monkeypatch, tmp_path):
    """systemctl restart kills the service's cgroup, children included."""
    ran = []

    def fake_run(cmd, cwd, timeout, env=None):
        ran.append(cmd)
        return 0, ""

    class NoPopen:
        def __init__(self, cmd, **kwargs):
            raise AssertionError("no unwatched restart when systemd-run worked")

    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(updates, "_run", fake_run)
    monkeypatch.setattr(updates.subprocess, "Popen", NoPopen)
    assert updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path)) == "watched"
    (cmd,) = ran
    assert cmd[0] == "systemd-run"
    script_at = cmd.index("-c") + 1
    # The script is a constant; every value travels as an argument.
    assert cmd[script_at] == updates._WATCHDOG_SCRIPT
    assert cmd[script_at + 1:] == [
        "beaconmcp-update", "5", "beaconmcp", "http://127.0.0.1:8420/health",
        str(tmp_path), "a" * 40, "b" * 40, "/opt/venv/bin/python",
        str(tmp_path / updates.STATUS_FILE), str(updates.HEALTH_WAIT_SECONDS), str(updates._SETTLE_SECONDS),
        "/opt/venv/bin/pip",
    ]


def test_two_restarts_in_the_same_second_get_distinct_units(monkeypatch, tmp_path):
    units = []
    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        updates, "_run",
        lambda cmd, cwd, timeout: units.append(next(a for a in cmd if a.startswith("--unit="))) or (0, ""),
    )
    updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path))
    updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path))
    assert len(set(units)) == 2


@pytest.mark.parametrize("code", [124, -9])
def test_interrupted_watchdog_request_cannot_schedule_a_second_restart(monkeypatch, tmp_path, code):
    requests = []
    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(updates, "_run", lambda cmd, cwd, timeout: (code, "interrupted"))
    monkeypatch.setattr(updates.subprocess, "Popen", lambda *args, **kwargs: requests.append(args))
    mode = updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path))
    assert not requests
    assert mode == "unknown"


def test_a_refused_systemd_run_falls_back_to_an_unwatched_restart(monkeypatch, tmp_path):
    seen = {}

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            seen["cmd"] = cmd

    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(updates, "_run", lambda cmd, cwd, timeout: (1, "Failed to start transient service unit"))
    monkeypatch.setattr(updates.subprocess, "Popen", FakePopen)
    assert updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path)) == "unwatched"
    assert seen["cmd"][:3] == ["sh", "-c", 'sleep "$1"; systemctl restart "$2"']


def test_restart_without_systemd_run_falls_back_to_an_unwatched_restart(monkeypatch, tmp_path):
    seen = {}

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            seen["cmd"] = cmd

    monkeypatch.setattr(
        updates.shutil, "which", lambda name: "/bin/systemctl" if name == "systemctl" else None,
    )
    monkeypatch.setattr(updates.subprocess, "Popen", FakePopen)
    assert updates._schedule_restart("beaconmcp", 5, _watchdog(tmp_path)) == "unwatched"
    assert seen["cmd"][:3] == ["sh", "-c", 'sleep "$1"; systemctl restart "$2"']


def test_a_new_update_waits_for_the_previous_watchdog(checkout, upstream, stub_side_effects):
    _advance(upstream, "feat: thing")
    updates._write_status(checkout, {
        "at": int(time.time()) - 30, "from": "a" * 40, "to": "b" * 40, "outcome": "pending",
    })
    before = _head(checkout)
    info = updates.check_for_update(install=_install(checkout))
    assert any("still being checked after its restart" in b for b in info.blockers)
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is False
    assert "still being checked" in result.message
    assert _head(checkout) == before


def test_a_stale_pending_status_does_not_block(checkout, upstream, stub_side_effects):
    _advance(upstream, "feat: thing")
    updates._write_status(checkout, {
        "at": int(time.time()) - updates._WATCHDOG_WINDOW_SECONDS - 1,
        "from": "a" * 40, "to": "b" * 40, "outcome": "pending",
    })
    assert updates.apply_update(install=_install(checkout)).ok is True


def test_a_failed_comparison_is_an_error_not_up_to_date(checkout, upstream, stub_side_effects, monkeypatch):
    _advance(upstream, "feat: thing")
    monkeypatch.setattr(updates, "_ahead_behind", lambda root, sha: None)
    info = updates.check_for_update(install=_install(checkout))
    assert info.available is False and "could not compare" in info.error
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is False
    assert "Already up to date" not in result.message
    assert "Could not compare" in result.message


def test_rollback_reports_a_failed_dependency_reinstall(checkout, upstream, monkeypatch):
    pip_calls = []

    def fake_run(cmd, cwd, timeout, env=None):
        if "pip" in " ".join(cmd):
            pip_calls.append(cmd)
            return (0, "ok") if len(pip_calls) == 1 else (1, "No matching distribution")
        if "check-startup" in cmd:
            return 1, "ModuleNotFoundError: nope"
        return 0, ""

    monkeypatch.setattr(updates, "_run", fake_run)
    _advance(upstream, "feat: broken")
    result = updates.apply_update(install=_install(checkout))
    assert result.rolled_back is True
    step = next(s for s in result.steps if s.name == "rollback-pip-install")
    assert step.ok is False and "No matching distribution" in step.detail
    assert "reinstalling the previous dependencies FAILED" in result.message


def test_apply_hands_the_watchdog_both_revisions(checkout, upstream, monkeypatch, stub_side_effects):
    calls = []
    monkeypatch.setattr(
        updates, "_schedule_restart",
        lambda service, delay, watchdog=None: calls.append(watchdog) or "watched",
    )
    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    updates.configure(UpdatesConfig(), health_url="http://127.0.0.1:8420/health")
    before = _head(checkout)
    _advance(upstream, "feat: thing")
    install = _install(checkout)
    install.service = "beaconmcp"
    install.under_systemd = True

    result = updates.apply_update(install=install)

    assert result.ok is True
    (watchdog,) = calls
    assert watchdog.from_sha == before
    assert watchdog.to_sha == _head(checkout) != before
    assert watchdog.health_url == "http://127.0.0.1:8420/health"
    assert "rolled back if /health does not answer" in result.steps[-1].detail
    status = updates.last_update_status(checkout)
    assert status["outcome"] == "pending" and status["from"] == before


def test_pip_install_is_pinned_when_the_tree_has_constraints(tmp_path):
    install = _install(tmp_path)
    assert "-c" not in updates._pip_install_command(install, tmp_path)
    (tmp_path / "constraints.txt").write_text("requests==2.0\n")
    cmd = updates._pip_install_command(install, tmp_path)
    assert cmd[-4:] == ["-e", ".", "-c", "constraints.txt"]
    assert any("-c constraints.txt" in step for step in updates.manual_instructions(install))


def test_pip_install_env_applies_the_constraints_to_the_isolated_build(tmp_path):
    # pip does not hand -c to the isolated build environment.
    assert "PIP_CONSTRAINT" not in (updates._pip_install_env(tmp_path) or {})
    (tmp_path / "constraints.txt").write_text("hatchling==1.0\n")
    env = updates._pip_install_env(tmp_path)
    assert env["PIP_CONSTRAINT"] == str((tmp_path / "constraints.txt").resolve())
    assert Path(env["PIP_CONSTRAINT"]).is_absolute()
    # pip >= 25.3 only honours PIP_BUILD_CONSTRAINT for the build environment.
    assert env["PIP_BUILD_CONSTRAINT"] == env["PIP_CONSTRAINT"]
    code, out = updates._run(
        [sys.executable, "-c", "import os; print(os.environ['PIP_CONSTRAINT'])"],
        tmp_path, 30, env=env,
    )
    assert code == 0 and out == env["PIP_CONSTRAINT"]


def test_apply_runs_pip_with_the_build_constraint(checkout, upstream, stub_side_effects, monkeypatch):
    _advance(upstream, "feat: thing", {"constraints.txt": "hatchling==1.0\n"})
    seen = []
    inner = updates._run

    def spy(cmd, cwd, timeout, env=None):
        if "pip" in " ".join(cmd):
            seen.append(((env or {}).get("PIP_CONSTRAINT"), (env or {}).get("PIP_BUILD_CONSTRAINT")))
        return inner(cmd, cwd, timeout, env=env)

    monkeypatch.setattr(updates, "_run", spy)
    result = updates.apply_update(install=_install(checkout))
    assert result.ok is True
    pinned = str((checkout / "constraints.txt").resolve())
    assert seen == [(pinned, pinned)]


def test_build_backend_pin_matches_constraints_txt():
    import re

    repo = Path(__file__).resolve().parent.parent
    requires = re.search(
        r"\[build-system\]\s*requires\s*=\s*\[(.*?)\]", (repo / "pyproject.toml").read_text(), re.S
    ).group(1)
    pin = re.search(r"hatchling==([0-9][^\"'\s,]*)", requires)
    assert pin, "hatchling must be pinned to an exact version in [build-system]"
    constraints = (repo / "constraints.txt").read_text().splitlines()
    assert f"hatchling=={pin.group(1)}" in constraints


def test_startup_check_command_passes_the_config(tmp_path):
    cmd = updates._startup_check_command(_install(tmp_path), tmp_path / "b.yaml")
    assert cmd == [sys.executable, "-m", "beaconmcp", "check-startup", "--config", str(tmp_path / "b.yaml")]


@pytest.mark.parametrize("absolute", [True, False])
def test_update_rechecks_the_service_configuration(checkout, upstream, monkeypatch, tmp_path, absolute):
    live = tmp_path / "service files"
    live.mkdir()
    monkeypatch.chdir(live)
    path = Path("lab.yaml")
    path.write_text("server:\n  clients_file: clients.json\n")
    (live / "clients.json").write_text("live fixture")
    (checkout / path).write_text("server: {}\n")
    (checkout / "clients.json").write_text("checkout fixture")
    if absolute:
        path = path.absolute()
    _advance(upstream, "target")
    seen = []

    def run(cmd, cwd, timeout, env=None):
        if "check-startup" in cmd:
            selected = cwd / cmd[cmd.index("--config") + 1]
            seen.append((selected.read_text(), (cwd / "clients.json").read_text()))
        else:
            assert cwd == checkout
        return 0, ""

    monkeypatch.setattr(updates, "_run", run)
    result = updates.apply_update(install=_install(checkout), config_path=path)
    assert result.ok
    assert seen == [(path.read_text(), "live fixture")]


def test_manual_startup_checks_the_service_files(checkout, monkeypatch, tmp_path):
    live = tmp_path / "service's files"
    live.mkdir()
    monkeypatch.chdir(live)
    path = Path("test config.yaml")
    path.write_text("fixture")
    probe = tmp_path / "startup stub"
    probe.write_text('#!/bin/sh\ncat "$5"\n')
    probe.chmod(0o700)
    install = _install(checkout)
    install.python = str(probe)
    steps = updates.manual_instructions(install, config_path=path)
    startup = next(step for step in steps if "check-startup" in step)
    assert subprocess.check_output(["sh", "-ec", startup], cwd=checkout, text=True) == "fixture"


def test_drift_does_not_substitute_checkout_yaml_after_a_missing_config(checkout, upstream, tmp_path):
    (checkout / "beaconmcp.yaml").write_text("server:\n  port: 8420\n")
    _advance(upstream, "target")
    info = updates.check_for_update(install=_install(checkout), config_path=tmp_path / "missing.yaml")
    assert "server.port" in info.drift.new_config_keys


def test_drift_uses_the_environment_next_to_the_active_config(checkout, upstream, tmp_path, monkeypatch):
    cfg = tmp_path / "live.yaml"
    cfg.write_text("server: {}\n")
    (checkout / ".env").write_text("CHECKOUT_ONLY=1\n")
    (cfg.parent / ".env").write_text("SERVICE_ONLY=1\n")
    monkeypatch.delenv("CHECKOUT_ONLY", raising=False)
    monkeypatch.delenv("SERVICE_ONLY", raising=False)
    _advance(upstream, "target", {".env.example": "CHECKOUT_ONLY=\nSERVICE_ONLY=\n"})
    info = updates.check_for_update(install=_install(checkout), config_path=cfg)
    assert info.drift.new_env_vars == ["CHECKOUT_ONLY"]


def test_diverged_checkout_is_reported_as_a_blocker(checkout, upstream):
    _commit(checkout, "local hotfix")
    _advance(upstream, "feat: thing")
    info = updates.check_for_update(install=_install(checkout))
    assert info.available is True
    assert info.can_self_update is False
    assert any("cannot be fast-forwarded" in b for b in info.blockers)


# ---------------------------------------------------------------------------
# Release channel and signatures
# ---------------------------------------------------------------------------

def _head(repo: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo), capture_output=True, text=True,
    ).stdout.strip()


def _tag(repo: Path, name: str, *, signed: bool = False) -> None:
    if signed:
        _run("git", "tag", "-s", "-m", name, name, cwd=repo)
    else:
        _run("git", "tag", "-a", "-m", name, name, cwd=repo)


RELEASE = UpdatesConfig(channel="release")


def test_release_channel_follows_the_newest_version_tag(checkout, upstream, stub_side_effects):
    for version in ("v1.2.0", "v1.10.0"):
        _advance(upstream, f"release {version}")
        _tag(upstream, version)
    tagged = _head(upstream)
    _advance(upstream, "release v2.0.0-rc1")
    _tag(upstream, "v2.0.0-rc1")
    _advance(upstream, "feat: unreleased work on main")

    info = updates.check_for_update(install=_install(checkout), settings=RELEASE)
    assert info.channel == "release"
    # v1.10.0 sorts above v1.2.0 by version, and the rc is skipped.
    assert info.release_tag == "v1.10.0"
    assert info.behind == 2
    assert info.can_self_update is True
    assert f"git merge --ff-only --no-overwrite-ignore {tagged}" in info.instructions
    assert all("v1.10.0" not in line for line in info.instructions)

    result = updates.apply_update(install=_install(checkout), settings=RELEASE)
    assert result.ok is True
    assert _head(checkout) == tagged, "must stop at the tag, not the branch tip"


def test_release_channel_survives_a_moved_tag(checkout, upstream, stub_side_effects):
    _advance(upstream, "release v1.0.0")
    _tag(upstream, "v1.0.0")
    _run("git", "fetch", "--quiet", "--tags", "origin", cwd=checkout)
    assert updates.check_for_update(install=_install(checkout), settings=RELEASE).release_tag == "v1.0.0"
    # Upstream re-tags v1.0.0 to fix the release, then ships v1.1.0. A plain
    # `fetch --tags` now exits 1 ("would clobber existing tag") forever.
    _advance(upstream, "fix the release")
    _run("git", "tag", "-f", "-a", "-m", "v1.0.0", "v1.0.0", cwd=upstream)
    _advance(upstream, "release v1.1.0")
    _tag(upstream, "v1.1.0")

    info = updates.check_for_update(install=_install(checkout), settings=RELEASE)
    assert info.error is None, info.error
    assert info.release_tag == "v1.1.0"


def test_require_signed_refuses_a_tag_object_under_another_name(
    checkout, upstream, stub_side_effects, gpg_signer,
):
    # A signed pre-release, republished under a release name.
    _advance(upstream, "release v2.0.0-rc1")
    _tag(upstream, "v2.0.0-rc1", signed=True)
    obj = subprocess.run(
        ["git", "rev-parse", "refs/tags/v2.0.0-rc1"], cwd=str(upstream),
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    _run("git", "update-ref", "refs/tags/v2.0.0", obj, cwd=upstream)
    before = _head(checkout)

    result = updates.apply_update(install=_install(checkout), settings=SIGNED_RELEASE)

    assert result.ok is False
    assert "v2.0.0-rc1" in result.steps[-1].detail
    assert _head(checkout) == before


def test_release_channel_without_tags_says_so(checkout, upstream, stub_side_effects):
    _advance(upstream, "feat: thing")
    info = updates.check_for_update(install=_install(checkout), settings=RELEASE)
    assert info.available is False
    assert "no release tag" in info.error
    before = _head(checkout)
    result = updates.apply_update(install=_install(checkout), settings=RELEASE)
    assert result.ok is False
    assert "no release tag" in result.message
    assert _head(checkout) == before


def test_unknown_update_channel_is_a_config_error(tmp_path):
    from beaconmcp.config import Config, ConfigError

    path = tmp_path / "beaconmcp.yaml"
    base = (
        "version: 1\nproxmox:\n  nodes:\n    - name: pve1\n      host: 10.0.0.1\n"
        "      token_id: root@pam!x\n      token_secret: s\n"
    )
    path.write_text(base + "features:\n  updates:\n    channel: nightly\n")
    with pytest.raises(ConfigError, match="features.updates.channel"):
        Config.load(config_path=path)
    path.write_text(
        base + "features:\n  updates:\n    channel: Release\n    require_signed: true\n"
    )
    cfg = Config.load(config_path=path)
    assert cfg.features.updates.channel == "release"
    assert cfg.features.updates.require_signed is True
    assert cfg.redacted()["features"]["updates"]["channel"] == "release"


@pytest.fixture()
def gpg_signer(upstream, monkeypatch):
    """A throwaway GPG key; upstream signs with it and this host trusts it."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is required for signature tests")
    import tempfile

    # Short path: gpg-agent's socket path has a ~100 character limit.
    home = tempfile.mkdtemp(prefix="bmg")
    os.chmod(home, 0o700)
    monkeypatch.setenv("GNUPGHOME", home)
    subprocess.run(
        ["gpg", "--batch", "--passphrase", "", "--quick-gen-key",
         "Release Bot <release@example.com>", "ed25519", "sign", "never"],
        check=True, capture_output=True,
    )
    out = subprocess.run(
        ["gpg", "--list-secret-keys", "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    fpr = next(line.split(":")[9] for line in out.splitlines() if line.startswith("fpr"))
    _run("git", "config", "user.signingkey", fpr, cwd=upstream)
    yield home
    subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)


SIGNED_RELEASE = UpdatesConfig(channel="release", require_signed=True)


def test_require_signed_refuses_an_unsigned_release(checkout, upstream, stub_side_effects):
    _advance(upstream, "release v1.0.0")
    _tag(upstream, "v1.0.0")
    before = _head(checkout)

    info = updates.check_for_update(install=_install(checkout), settings=SIGNED_RELEASE)
    assert info.signature_ok is False
    assert info.can_self_update is False
    assert any("not signed by a key this host trusts" in b for b in info.blockers)

    result = updates.apply_update(install=_install(checkout), settings=SIGNED_RELEASE)
    assert result.ok is False
    assert [s.name for s in result.steps][-1] == "verify-signature"
    assert _head(checkout) == before, "nothing may change before the signature passes"


def test_require_signed_accepts_a_trusted_signed_release(
    checkout, upstream, stub_side_effects, gpg_signer,
):
    _advance(upstream, "release v1.0.0")
    _tag(upstream, "v1.0.0", signed=True)
    info = updates.check_for_update(install=_install(checkout), settings=SIGNED_RELEASE)
    assert info.signature_ok is True and info.can_self_update is True
    assert any("verify-tag" in step and f"&& git merge --ff-only --no-overwrite-ignore {_head(upstream)}" in step
               for step in info.instructions)
    result = updates.apply_update(install=_install(checkout), settings=SIGNED_RELEASE)
    assert result.ok is True
    assert any(s.name == "verify-signature" and s.ok for s in result.steps)
    assert _head(checkout) == _head(upstream)


def test_require_signed_refuses_a_signature_from_an_unknown_key(
    checkout, upstream, stub_side_effects, gpg_signer, monkeypatch, tmp_path,
):
    _advance(upstream, "release v1.0.0")
    _tag(upstream, "v1.0.0", signed=True)
    # This host's keyring does not hold the release key.
    import tempfile

    other = tempfile.mkdtemp(prefix="bmo")
    os.chmod(other, 0o700)
    monkeypatch.setenv("GNUPGHOME", other)
    before = _head(checkout)
    result = updates.apply_update(install=_install(checkout), settings=SIGNED_RELEASE)
    shutil.rmtree(other, ignore_errors=True)
    assert result.ok is False
    assert _head(checkout) == before


def test_require_signed_refuses_a_valid_signature_from_an_untrusted_key(
    checkout, upstream, stub_side_effects, gpg_signer, monkeypatch,
):
    _advance(upstream, "release v1.0.0")
    _tag(upstream, "v1.0.0", signed=True)
    pub = subprocess.run(
        ["gpg", "--export"], check=True, capture_output=True,
    ).stdout
    # This host's keyring holds the release key, but never marked it trusted.
    import tempfile

    other = tempfile.mkdtemp(prefix="bmu")
    os.chmod(other, 0o700)
    monkeypatch.setenv("GNUPGHOME", other)
    try:
        subprocess.run(["gpg", "--batch", "--import"], input=pub, check=True, capture_output=True)
        before = _head(checkout)
        info = updates.check_for_update(install=_install(checkout), settings=SIGNED_RELEASE)
        assert info.signature_ok is False
        result = updates.apply_update(install=_install(checkout), settings=SIGNED_RELEASE)
        assert result.ok is False
        assert _head(checkout) == before
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(other, ignore_errors=True)


def test_signature_checks_require_a_fully_trusted_key(tmp_path, monkeypatch):
    calls = []

    def fake_git(root, *args, **kw):
        calls.append(args)
        return 0, "v1.0.0", ""

    monkeypatch.setattr(updates, "_git", fake_git)
    updates._verify_signature(tmp_path, updates._Target("release", "v1.0.0", "a" * 40))
    updates._verify_signature(tmp_path, updates._Target("branch", "origin/main", "a" * 40))
    verifies = [c for c in calls if "verify-tag" in c or "verify-commit" in c]
    assert len(verifies) == 2
    for c in verifies:
        assert c[:2] == ("-c", "gpg.minTrustLevel=fully")


def test_require_signed_on_the_branch_checks_the_tip_commit(
    checkout, upstream, stub_side_effects, gpg_signer,
):
    signed_branch = UpdatesConfig(require_signed=True)
    _advance(upstream, "feat: unsigned")
    result = updates.apply_update(install=_install(checkout), settings=signed_branch)
    assert result.ok is False and "not signed" in result.message
    _run("git", "commit", "--allow-empty", "-S", "-m", "feat: signed", cwd=upstream)
    result = updates.apply_update(install=_install(checkout), settings=signed_branch)
    assert result.ok is True
    assert _head(checkout) == _head(upstream)


# ---------------------------------------------------------------------------
# Post-restart watchdog: the real script, under /bin/sh
# ---------------------------------------------------------------------------

def _exe(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def _run_watchdog(
    tmp_path, checkout, from_sha, to_sha, probe_body, *, settle="0", show_body="echo MainPID=1; echo NRestarts=0\n",
    restart_body="exit 0\n", pip_body="exit 0\n", original_branch=None,
):
    """Run _WATCHDOG_SCRIPT with fake systemctl, pip and health probe.

    ``systemctl show`` (MainPID, NRestarts) answers through ``show_body`` and
    is left out of the call log; every other systemctl call is logged.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    _exe(
        bindir / "systemctl",
        f'if [ "$1" = show ]; then\n{show_body}exit 0\nfi\necho "systemctl $*" >> {log}\n'
        + restart_body,
    )
    pip = _exe(
        bindir / "fake-pip",
        f'echo "pip $* (in $(pwd))" >> {log}\n'
        f'echo "$PIP_CONSTRAINT $PIP_BUILD_CONSTRAINT" >> {tmp_path / "pip-env.log"}\n'
        + pip_body,
    )
    # the shell reads only the exit status
    probe = _exe(bindir / "fake-python", probe_body)
    status = checkout / updates.STATUS_FILE
    if original_branch is None:
        original_branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=checkout, text=True).strip()
    proc = subprocess.run(
        ["/bin/sh", "-c", updates._WATCHDOG_SCRIPT, "beaconmcp-update",
         "0", "beaconmcp", "http://127.0.0.1:1/health", str(checkout),
         from_sha, to_sha, str(probe), str(status), "3", settle, str(pip)],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
             "_BEACONMCP_WATCHDOG_HEAD": f"branch:{original_branch}"},
    )
    return proc, log.read_text() if log.exists() else "", updates.last_update_status(checkout)


def test_watchdog_keeps_a_healthy_update(tmp_path, checkout, upstream):
    from_sha = _head(checkout)
    _advance(upstream, "feat: thing")
    _run("git", "pull", "--ff-only", cwd=checkout)
    to_sha = _head(checkout)

    proc, calls, status = _run_watchdog(tmp_path, checkout, from_sha, to_sha, "exit 0\n")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls.splitlines() == ["systemctl restart beaconmcp"]
    assert status["outcome"] == "healthy" and status["to"] == to_sha
    assert (checkout / updates.STATUS_FILE).stat().st_mode & 0o777 == 0o600
    assert status["revision_verified"] is False
    assert status["initial_restart_succeeded"] is True
    assert status["service_healthy"] is True
    assert status["rollback_dependencies_restored"] is None
    assert _head(checkout) == to_sha


def test_watchdog_rolls_back_an_update_that_never_answers(tmp_path, checkout, upstream):
    _advance(upstream, "pins", {"constraints.txt": ""})
    _run("git", "pull", "--ff-only", cwd=checkout)
    from_sha = _head(checkout)
    _advance(upstream, "feat: breaks at runtime")
    _run("git", "pull", "--ff-only", cwd=checkout)
    to_sha = _head(checkout)

    # Healthy only once the checkout is back on the old revision.
    probe = f'[ "$(git -C {checkout} rev-parse HEAD)" = "{from_sha}" ]\n'
    proc, calls, status = _run_watchdog(tmp_path, checkout, from_sha, to_sha, probe)

    assert proc.returncode == 1
    assert _head(checkout) == from_sha
    assert calls.splitlines() == [
        "systemctl restart beaconmcp",
        f"pip install -e . -c constraints.txt (in {checkout})",
        "systemctl restart beaconmcp",
    ]
    assert status["outcome"] == "rolled_back"
    assert status["revision_verified"] is False
    assert status["rollback_dependencies_restored"] is True
    assert status["service_healthy"] is True
    assert "rolling back" in proc.stdout


def test_watchdog_rollback_reinstall_applies_the_build_constraint(tmp_path, checkout, upstream):
    _advance(upstream, "pins", {"constraints.txt": ""})
    _run("git", "pull", "--ff-only", cwd=checkout)
    from_sha = _head(checkout)
    _advance(upstream, "feat: breaks at runtime")
    _run("git", "pull", "--ff-only", cwd=checkout)
    to_sha = _head(checkout)
    probe = f'[ "$(git -C {checkout} rev-parse HEAD)" = "{from_sha}" ]\n'
    _run_watchdog(tmp_path, checkout, from_sha, to_sha, probe)
    pinned = str(checkout / "constraints.txt")
    assert (tmp_path / "pip-env.log").read_text().strip() == f"{pinned} {pinned}"


def test_watchdog_reports_a_rollback_that_does_not_help(tmp_path, checkout, upstream):
    from_sha = _head(checkout)
    _advance(upstream, "feat: thing")
    _run("git", "pull", "--ff-only", cwd=checkout)
    proc, _, status = _run_watchdog(tmp_path, checkout, from_sha, _head(checkout), "exit 1\n")
    assert proc.returncode == 1
    assert status["outcome"] == "rollback_unhealthy"
    assert _head(checkout) == from_sha


def test_watchdog_does_not_undo_a_newer_update(tmp_path, checkout, upstream):
    """If another update moved HEAD past ``to``, rolling back would wipe it."""
    from_sha = _head(checkout)
    _advance(upstream, "feat: first")
    _run("git", "pull", "--ff-only", cwd=checkout)
    to_sha = _head(checkout)
    _advance(upstream, "feat: second")
    _run("git", "pull", "--ff-only", cwd=checkout)
    newer = _head(checkout)

    proc, calls, status = _run_watchdog(tmp_path, checkout, from_sha, to_sha, "exit 1\n")

    assert proc.returncode == 1
    assert _head(checkout) == newer
    assert status["outcome"] == "superseded"
    assert not calls


def test_watchdog_script_survives_systemd_expansion():
    assert '"$py" -m beaconmcp.health "$url"' in updates._WATCHDOG_SCRIPT
    # PID 1 expands ${VAR} and collapses $$ in a transient unit's ExecStart,
    # script text included: ${10} once reached sh as an empty settle.
    assert "${" not in updates._WATCHDOG_SCRIPT
    assert "$$" not in updates._WATCHDOG_SCRIPT


def test_watchdog_rolls_back_a_crash_loop_that_answers_between_restarts(
    tmp_path, checkout, upstream,
):
    from_sha = _head(checkout)
    _advance(upstream, "feat: dies a few seconds after each start")
    _run("git", "pull", "--ff-only", cwd=checkout)
    to_sha = _head(checkout)

    # /health answers every time it is probed, but on the new revision every
    # probe meets a new MainPID: systemd keeps restarting a crashing process.
    show = (
        f'if [ "$(git -C {checkout} rev-parse HEAD)" = "{to_sha}" ]; then '
        'printf MainPID=; date +%s%N; else echo MainPID=1; fi; echo NRestarts=0\n'
    )
    proc, _, status = _run_watchdog(
        tmp_path, checkout, from_sha, to_sha, "exit 0\n", settle="2", show_body=show,
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert status["outcome"] == "rolled_back"
    assert _head(checkout) == from_sha


def test_no_restart_when_the_server_runs_outside_its_unit(checkout, upstream, stub_side_effects):
    # The unit file exists, but this process was started by hand: restarting
    # the unit would leave it answering /health for code it never loaded.
    _advance(upstream, "feat: thing")
    install = _install(checkout)
    install.service = "beaconmcp"
    install.under_systemd = False

    result = updates.apply_update(install=install, restart_delay=3)

    assert result.ok is True
    assert result.restart_scheduled is False
    assert "restart" not in [s.name for s in result.steps]
    assert "Restart the server process" in result.message


def test_check_reports_how_the_last_update_ended(checkout):
    updates._write_status(checkout, {"outcome": "rolled_back", "from": "a", "to": "b"})
    info = updates.check_for_update(install=_install(checkout))
    assert info.last_update["outcome"] == "rolled_back"
    assert info.to_json()["last_update"]["outcome"] == "rolled_back"


# ---------------------------------------------------------------------------
# Dashboard endpoints
# ---------------------------------------------------------------------------

class FakeClientStore:
    # only builtin clients here: no Client rows, so no sso user either
    def get(self, client_id): return None

    def __init__(self):
        self.clients = {
            "beaconmcp_test": {
                "secret": "sk_test", "name": "Test Client", "totp": "123456",
            }
        }

    def verify(self, client_id, secret):
        c = self.clients.get(client_id)
        return bool(c and c["secret"] == secret)

    def check_totp(self, client_id, code):
        c = self.clients.get(client_id)
        return TotpResult.OK if (c and c["totp"] == code) else TotpResult.INVALID

    def get_name(self, client_id):
        c = self.clients.get(client_id)
        return c["name"] if c else None


class FakeTokenStore:
    def __init__(self):
        self._tokens: dict[str, str] = {}

    def issue(self, client_id, name=None):
        token = f"bearer_{len(self._tokens)}"
        self._tokens[token] = client_id
        return token, 86400

    def validate(self, token):
        return self._tokens.get(token)

    def revoke(self, token):
        self._tokens.pop(token, None)
        return True

    def list_named(self, client_id):
        return []


def _make_client(tmp_path, monkeypatch, **overrides):
    monkeypatch.setenv("BEACONMCP_DASHBOARD_DB", str(tmp_path / "d.db"))
    db = Database(tmp_path / "d.db")
    deps = DashboardDeps(
        database=db,
        session_store=SessionStore(db, key=os.urandom(32)),
        client_store=FakeClientStore(),
        token_store=FakeTokenStore(),
        totp_locked=lambda cid, ip=None: False,
        totp_record_failure=lambda cid, ip=None: None,
        totp_record_success=lambda cid, ip=None: None,
        **overrides,
    )
    client = TestClient(
        Starlette(routes=build_dashboard_routes(deps)), follow_redirects=False,
    )
    return client, deps


def _sign_in(client) -> str:
    client.get("/app/login")
    token = client.cookies.get(CSRF_COOKIE)
    res = client.post(
        "/app/login",
        data={
            "csrf_token": token, "client_id": "beaconmcp_test",
            "client_secret": "sk_test", "totp": "123456",
        },
        headers={"X-CSRF-Token": token, "X-BeaconMCP-Mode": "json"},
    )
    assert res.status_code == 200, res.text
    return res.json()["csrf_token"]


def test_update_status_requires_a_session(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    assert client.get("/app/api/update").status_code == 401


def test_update_status_returns_the_check(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    _sign_in(client)
    monkeypatch.setattr(
        updates, "check_for_update",
        lambda **kw: updates.UpdateInfo(
            checked_at=time.time(), available=True, behind=3, branch="main",
            current_ref="aaaaaaa", latest_ref="bbbbbbb", install_kind="git",
            can_self_update=True, instructions=["git pull --ff-only"],
        ),
    )
    body = client.get("/app/api/update").json()
    assert body["enabled"] is True
    assert body["available"] is True and body["behind"] == 3
    assert body["self_update_allowed"] is True


def test_update_status_is_inert_when_disabled(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch, updates_enabled=False)
    _sign_in(client)
    body = client.get("/app/api/update").json()
    assert body == {"enabled": False, "available": False}


def test_status_hides_self_update_when_not_allowed(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch, allow_self_update=False)
    _sign_in(client)
    monkeypatch.setattr(
        updates, "check_for_update",
        lambda **kw: updates.UpdateInfo(
            checked_at=time.time(), available=True, can_self_update=True,
        ),
    )
    body = client.get("/app/api/update").json()
    assert body["can_self_update"] is False
    assert body["self_update_allowed"] is False


def test_apply_requires_csrf(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    _sign_in(client)
    res = client.post("/app/api/update/apply", json={"totp": "123456"})
    assert res.status_code == 403


def test_apply_requires_a_fresh_totp(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    res = client.post(
        "/app/api/update/apply", json={"totp": "000000"},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 401
    assert "2FA" in res.json()["error"]

    res = client.post(
        "/app/api/update/apply", json={},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 400


def test_apply_refused_when_self_update_is_disabled(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch, allow_self_update=False)
    token = _sign_in(client)
    res = client.post(
        "/app/api/update/apply", json={"totp": "123456", "expected_sha": "a" * 40},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 403
    assert "disabled" in res.json()["error"]


def test_apply_runs_the_update_with_a_valid_code(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    seen = {}

    def fake_apply(**kwargs):
        seen.update(kwargs)
        return updates.UpdateResult(
            ok=True, from_ref="aaaaaaa", to_ref="bbbbbbb",
            restart_scheduled=True, restart_in_seconds=5, message="Updated.",
        )

    monkeypatch.setattr(updates, "apply_update", fake_apply)
    res = client.post(
        "/app/api/update/apply", json={"totp": "123456", "expected_sha": "a" * 40},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True and body["restart_scheduled"] is True
    assert "config_path" in seen
    assert seen["expected_sha"] == "a" * 40


def test_failed_apply_surfaces_a_500(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    monkeypatch.setattr(
        updates, "apply_update",
        lambda **kw: updates.UpdateResult(
            ok=False, rolled_back=True, message="rolled back",
        ),
    )
    res = client.post(
        "/app/api/update/apply", json={"totp": "123456", "expected_sha": "a" * 40},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 500
    assert res.json()["rolled_back"] is True


def test_every_page_carries_the_toast_and_its_script(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    body = client.get("/app/login").text
    assert 'id="update-toast"' in body
    assert "/app/static/update_banner.js" in body


def test_signed_in_screen_has_a_slot_for_the_update_mention(tmp_path, monkeypatch):
    """The toast opts out of the auth pages; login.js fills this instead."""
    client, _ = _make_client(tmp_path, monkeypatch)
    assert 'id="update-note"' in client.get("/app/login").text


# ---------------------------------------------------------------------------
# Asset cache busting
#
# A server that updates itself must not leave browsers executing the
# previous release's JavaScript, which is what Starlette's default
# (ETag/Last-Modified but no Cache-Control -> heuristic freshness) allows.
# ---------------------------------------------------------------------------

def test_asset_urls_carry_a_fingerprint(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    body = client.get("/app/login").text
    for asset in ("app.css", "theme.js", "update_banner.js", "login.js"):
        assert f"/app/static/{asset}?v=" in body, asset


def test_fingerprint_changes_when_an_asset_changes(tmp_path, monkeypatch):
    from beaconmcp.dashboard import app as dashboard_app

    # concurrent interpreters may be serving or testing the source directory
    monkeypatch.setattr(dashboard_app, "_DASHBOARD_DIR", tmp_path)
    static_dir = tmp_path / "static"
    shutil.copytree(Path(dashboard_app.__file__).parent / "static", static_dir)
    target = static_dir / "app.css"
    original = target.stat()
    before = dashboard_app._compute_asset_version()
    newest = max(p.stat().st_mtime for p in static_dir.iterdir() if p.is_file())
    os.utime(target, (original.st_atime, newest + 120))
    assert dashboard_app._compute_asset_version() != before
    os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert dashboard_app._compute_asset_version() == before

    target.write_bytes(b"X" + target.read_bytes()[1:])
    os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert dashboard_app._compute_asset_version() != before


@pytest.mark.parametrize("query", ["prev=demo", "v=old", "v=", "v=old&v=older"])
def test_stale_asset_urls_do_not_pin_the_current_content(tmp_path, monkeypatch, query):
    client, _ = _make_client(tmp_path, monkeypatch)
    response = client.get(f"/app/static/app.css?{query}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-cache"


def test_versioned_assets_are_cacheable_forever(tmp_path, monkeypatch):
    from beaconmcp.dashboard.app import ASSET_VERSION

    client, _ = _make_client(tmp_path, monkeypatch)
    res = client.get(f"/app/static/app.css?v={ASSET_VERSION}")
    assert res.status_code == 200
    assert "immutable" in res.headers["cache-control"]


def test_unversioned_assets_must_revalidate(tmp_path, monkeypatch):
    """A hand-typed or legacy URL can never pin stale code."""
    client, _ = _make_client(tmp_path, monkeypatch)
    res = client.get("/app/static/app.css")
    assert res.status_code == 200
    assert res.headers["cache-control"] == "no-cache"


def test_pages_and_api_are_never_cached(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    assert client.get("/app/login").headers["cache-control"] == "no-store"
    _sign_in(client)
    assert client.get("/app/api/update").headers["cache-control"] == "no-store"


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

class _RecordingMCP:
    """Minimal stand-in for MCPServer that just collects registrations."""

    def __init__(self):
        self.tools: dict[str, object] = {}

    def tool(self, *args, **kwargs):
        def decorator(func):
            self.tools[func.__name__] = func
            return func

        return decorator


def test_tools_are_not_registered_when_updates_are_disabled():
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, UpdatesConfig(enabled=False))
    assert mcp.tools == {}


def test_only_the_check_tool_when_self_update_is_disabled():
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, UpdatesConfig(allow_self_update=False))
    assert set(mcp.tools) == {"beaconmcp_check_update"}


def test_both_tools_by_default():
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, UpdatesConfig())
    assert set(mcp.tools) == {"beaconmcp_check_update", "beaconmcp_self_update"}


def test_self_update_tool_requires_confirmation(monkeypatch):
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, UpdatesConfig())
    monkeypatch.setattr(
        updates, "check_for_update",
        lambda **kw: updates.UpdateInfo(checked_at=time.time(), available=True),
    )
    called = []
    monkeypatch.setattr(
        updates, "apply_update",
        lambda **kw: called.append(1) or updates.UpdateResult(ok=True),
    )

    out = mcp.tools["beaconmcp_self_update"]()
    assert out["ok"] is False
    assert out["reason"] == "confirmation_required"
    assert out["pending"]["available"] is True
    assert called == [], "must not touch the checkout without confirm=True"

    out = mcp.tools["beaconmcp_self_update"](confirm=True)
    assert out["reason"] == "expected_sha_required"
    assert not out["applied"] and not called

    out = mcp.tools["beaconmcp_self_update"](confirm=True, expected_sha="a" * 40)
    assert called == [1]
    assert out["applied"] is True


def test_check_tool_reports_the_self_update_policy(monkeypatch):
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, UpdatesConfig(allow_self_update=False))
    monkeypatch.setattr(
        updates, "check_for_update",
        lambda **kw: updates.UpdateInfo(
            checked_at=time.time(), available=True, can_self_update=True,
        ),
    )
    out = mcp.tools["beaconmcp_check_update"]()
    assert out["can_self_update"] is False
    assert any("allow_self_update" in b for b in out["blockers"])



def test_update_refuses_changed_preview(checkout, upstream, stub_side_effects):
    before = _head(checkout)
    _advance(upstream, "first")
    preview = _head(upstream)
    _advance(upstream, "second")
    result = updates.apply_update(install=_install(checkout), expected_sha=preview)
    assert not result.ok
    assert "target changed" in result.message
    assert _head(checkout) == before


def test_watchdog_preserves_new_tracked_edits(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated", {"pyproject.toml": "[project]\nname = 'updated'\n"})
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    local_file = checkout / "pyproject.toml"
    local_file.write_text("operator edit")
    proc, calls, status = _run_watchdog(tmp_path, checkout, before, after, "exit 1\n")
    assert proc.returncode != 0
    assert status["outcome"] == "rollback_dirty"
    assert _head(checkout) == after
    assert local_file.read_text() == "operator edit"
    assert "pip install" not in calls


@pytest.mark.parametrize("detached", [True, False])
@pytest.mark.parametrize("phase", ["startup", "watchdog"])
@pytest.mark.parametrize("collision", [True, False])
def test_rollback_preserves_ignored_state_and_branch(
    tmp_path, checkout, upstream, monkeypatch, detached, phase, collision,
):
    before = _head(checkout)
    if detached:
        _run("git", "switch", "--detach", cwd=checkout)
    else:
        _run("git", "switch", "-c", "operator/review", cwd=checkout)

    path = "beaconmcp.yaml.example"
    _run("git", "rm", path, cwd=upstream)
    _advance(upstream, "stop tracking a file", {".gitignore": path + "\nlocal-state\n"})
    after = _head(upstream)
    state = checkout / (path if collision else "local-state")

    if phase == "startup":
        def run(cmd, cwd, timeout, env=None):
            if "check-startup" in cmd:
                state.write_text("new state")
                return 1, "failed to start"
            return 0, ""

        monkeypatch.setattr(updates, "_run", run)
        result = updates.apply_update(install=_install(checkout))
        assert not result.ok
        rolled_back = result.rolled_back
    else:
        _run("git", "fetch", "origin", "main", cwd=checkout)
        _run("git", "merge", "--ff-only", after, cwd=checkout)
        state.write_text("new state")
        proc, calls, status = _run_watchdog(
            tmp_path, checkout, before, after, "exit 0\n",
            restart_body=f'[ "$(git -C {checkout} rev-parse HEAD)" = "{before}" ]\n',
        )
        assert proc.returncode != 0
        assert status["outcome"] == ("rollback_dirty" if collision else "rolled_back")
        rolled_back = status["outcome"] == "rolled_back"
        assert ("pip install" in calls) is not collision

    assert state.read_text() == "new state"
    assert rolled_back is not collision
    assert _head(checkout) == (after if collision else before)
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=checkout, text=True)
    assert branch.strip() == ("" if detached else "operator/review")


@pytest.mark.parametrize("stage", ["fetch", "startup"])
def test_a_branch_switch_at_the_same_commit_stops_the_update(
    checkout, upstream, monkeypatch, stub_side_effects, stage,
):
    _advance(upstream, "target")
    before = _head(checkout)
    original = updates._resolve_target

    def change_branch():
        _run("git", "switch", "-c", "operator/review", cwd=checkout)

    def fetch(*args):
        reply = original(*args)
        if stage == "fetch":
            change_branch()
        return reply

    def run(cmd, cwd, timeout, env=None):
        if "check-startup" in cmd:
            change_branch()
            return 1, "failed to start"
        return 0, ""

    monkeypatch.setattr(updates, "_resolve_target", fetch)
    monkeypatch.setattr(updates, "_run", run)
    result = updates.apply_update(install=_under_systemd(checkout))
    assert not result.ok and result.code == "checkout_changed"
    assert not result.rolled_back and not result.restart_scheduled
    assert _head(checkout) == (before if stage == "fetch" else _head(upstream))


def test_watchdog_leaves_a_different_branch_at_the_same_commit_alone(
    checkout, upstream, tmp_path,
):
    before = _head(checkout)
    _advance(upstream, "target")
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    _run("git", "switch", "-c", "operator/review", cwd=checkout)
    proc, calls, status = _run_watchdog(
        tmp_path, checkout, before, after, "exit 0\n", restart_body="exit 1\n", original_branch="main",
    )
    assert proc.returncode != 0 and not calls
    assert status["outcome"] == "superseded" and _head(checkout) == after


@pytest.mark.parametrize("detached", [False, True])
def test_watchdog_receives_the_original_branch(checkout, upstream, monkeypatch, detached):
    _advance(upstream, "target")
    if detached:
        _run("git", "switch", "--detach", cwd=checkout)
    else:
        _run("git", "switch", "-c", "operator/review", cwd=checkout)
    scheduled = []

    def run(cmd, cwd, timeout, env=None):
        if cmd[0] == "systemd-run":
            scheduled.append(cmd)
        return 0, ""

    updates.configure(health_url="http://127.0.0.1:8420/health")
    monkeypatch.setattr(updates, "_run", run)
    monkeypatch.setattr(updates.shutil, "which", lambda name: f"/usr/bin/{name}")
    result = updates.apply_update(install=_under_systemd(checkout))
    assert result.ok and result.restart_mode == "watched"
    head = "" if detached else "operator/review"
    assert f"--setenv=_BEACONMCP_WATCHDOG_HEAD=branch:{head}" in scheduled[0]


def test_watchdog_failed_restart_recovers_old_checkout(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated")
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    proc, calls, status = _run_watchdog(
        tmp_path, checkout, before, after, "exit 0\n",
        restart_body=f'[ "$(git -C {checkout} rev-parse HEAD)" = "{before}" ]\n',
    )
    assert proc.returncode != 0
    assert status["outcome"] == "rolled_back"
    assert status["initial_restart_succeeded"] is False
    assert status["rollback_dependencies_restored"] is True
    assert status["revision_verified"] is False
    assert _head(checkout) == before
    assert calls.splitlines() == [
        "systemctl restart beaconmcp",
        f"pip install -e . (in {checkout})",
        "systemctl restart beaconmcp",
    ]


def test_watchdog_preserves_unrelated_unstaged_edits_and_restarts(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated", {"pyproject.toml": "[project]\nname = 'updated'\n"})
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    local_file = checkout / "beaconmcp.yaml.example"
    local_file.write_text("operator edit")
    probe = f'[ "$(git -C {checkout} rev-parse HEAD)" = "{before}" ]\n'
    proc, calls, status = _run_watchdog(tmp_path, checkout, before, after, probe)
    assert proc.returncode != 0
    assert status["outcome"] == "rolled_back"
    assert _head(checkout) == before
    assert local_file.read_text() == "operator edit"
    assert calls.count("systemctl restart beaconmcp") == 2


def test_watchdog_preserves_staged_edits_even_when_worktree_reverted(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated", {"pyproject.toml": "[project]\nname = 'updated'\n"})
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    local_file = checkout / "beaconmcp.yaml.example"
    original = local_file.read_text()
    local_file.write_text("operator staged edit")
    _run("git", "add", local_file.name, cwd=checkout)
    local_file.write_text(original)
    proc, calls, status = _run_watchdog(tmp_path, checkout, before, after, "exit 1\n")
    assert proc.returncode != 0
    assert status["outcome"] == "rollback_dirty"
    assert _head(checkout) == after
    assert local_file.read_text() == original
    staged = subprocess.check_output(["git", "show", f":{local_file.name}"], cwd=checkout, text=True)
    assert staged == "operator staged edit"
    assert "pip install" not in calls


@pytest.mark.parametrize("rollback_restart_ok, rollback_healthy, outcome, health", [
    (True, True, "rollback_dependencies_failed", True),
    (True, False, "rollback_unhealthy", False),
    (False, False, "rollback_restart_failed", None),
])
def test_watchdog_restarts_despite_failed_rollback_dependencies(
    tmp_path, checkout, upstream, rollback_restart_ok, rollback_healthy, outcome, health,
):
    before = _head(checkout)
    _advance(upstream, "updated")
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    restart_body = "exit 0\n" if rollback_restart_ok else (
        f'[ "$(git -C {checkout} rev-parse HEAD)" = "{after}" ]\n'
    )
    probe = f'[ "$(git -C {checkout} rev-parse HEAD)" = "{before}" ]\n' if rollback_healthy else "exit 1\n"
    proc, calls, status = _run_watchdog(
        tmp_path, checkout, before, after, probe, pip_body="exit 1\n", restart_body=restart_body,
    )
    assert proc.returncode != 0
    assert _head(checkout) == before
    assert status["outcome"] == outcome
    assert status["rollback_dependencies_restored"] is False
    assert status["service_healthy"] is health
    assert status["revision_verified"] is False
    assert calls.count("systemctl restart beaconmcp") == 2


def test_watchdog_does_not_restart_checkout_moved_during_rollback_install(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated")
    _run("git", "pull", "--ff-only", cwd=checkout)
    after = _head(checkout)
    proc, calls, status = _run_watchdog(
        tmp_path, checkout, before, after, "exit 1\n",
        pip_body=f'git -C {checkout} reset --keep {after}\n',
    )
    assert proc.returncode != 0
    assert _head(checkout) == after
    assert status["outcome"] == "superseded"
    assert calls.count("systemctl restart beaconmcp") == 1


def test_watchdog_zero_pid_is_not_healthy(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated")
    _run("git", "pull", "--ff-only", cwd=checkout)
    proc, _, status = _run_watchdog(
        tmp_path, checkout, before, _head(checkout), "exit 0\n",
        show_body="echo MainPID=0; echo NRestarts=0\n",
    )
    assert proc.returncode != 0
    assert status["outcome"] == "rollback_unhealthy"


def test_watchdog_named_identity_accepts_reversed_order(tmp_path, checkout, upstream):
    before = _head(checkout)
    _advance(upstream, "updated")
    _run("git", "pull", "--ff-only", cwd=checkout)
    proc, _, status = _run_watchdog(
        tmp_path, checkout, before, _head(checkout), "exit 0\n",
        show_body="echo NRestarts=0; echo MainPID=1\n",
    )
    assert proc.returncode == 0
    assert status["outcome"] == "healthy"


def test_update_cache_tracks_policy_and_configuration(monkeypatch, tmp_path):
    observed = []

    def status(**kwargs):
        config = kwargs.get("settings") or updates._runtime.settings
        observed.append((config.channel, config.require_signed, kwargs.get("config_path")))
        return updates.UpdateInfo(checked_at=time.time(), channel=config.channel)

    monkeypatch.setattr(updates, "_check_uncached", status)
    updates.invalidate_cache()
    first = tmp_path / "first.yaml"
    second = tmp_path / "second.yaml"
    try:
        assert updates.check_for_update(config_path=first).channel == "branch"
        assert updates.check_for_update(config_path=first, settings=RELEASE).channel == "release"
        updates.check_for_update(config_path=first, settings=SIGNED_RELEASE)
        updates.check_for_update(config_path=second, settings=SIGNED_RELEASE)
        updates.check_for_update(config_path=second, settings=SIGNED_RELEASE)
        assert observed == [
            ("branch", False, first), ("release", False, first),
            ("release", True, first), ("release", True, second),
        ]
        updates.configure(UpdatesConfig(enabled=False))
        assert updates.cached_update() is None
    finally:
        updates.invalidate_cache()


@pytest.mark.parametrize("settings", [UpdatesConfig(enabled=False), UpdatesConfig(channel="invalid")])
def test_disabled_or_invalid_policy_never_contacts_an_origin(checkout, monkeypatch, settings):
    def forbidden(*args, **kwargs):
        pytest.fail("disabled policy reached remote resolution")

    monkeypatch.setattr(updates, "_resolve_target", forbidden)
    status = updates.check_for_update(install=_install(checkout), settings=settings)
    assert status.error and not status.can_self_update
    result = updates.apply_update(install=_install(checkout), settings=settings)
    assert not result.ok and result.steps[0].name == "preflight"


def test_read_only_policy_stays_read_only_in_the_engine(checkout, upstream, stub_side_effects):
    _advance(upstream, "new")
    before = _head(checkout)
    settings = UpdatesConfig(allow_self_update=False)
    status = updates.check_for_update(install=_install(checkout), settings=settings)
    assert status.available and not status.can_self_update
    result = updates.apply_update(install=_install(checkout), settings=settings)
    assert not result.ok and _head(checkout) == before
    assert not stub_side_effects[0]


def test_maintenance_calls_forward_the_registered_channel_and_signature_policy(monkeypatch):
    from beaconmcp.maintenance import register_maintenance_tools

    mcp = _RecordingMCP()
    register_maintenance_tools(mcp, SIGNED_RELEASE)
    checked, applied = [], []
    expected = "a" * 40

    def preview(**kwargs):
        checked.append(kwargs)
        return updates.UpdateInfo(checked_at=time.time(), latest_sha=expected)

    def apply(**kwargs):
        applied.append(kwargs)
        return updates.UpdateResult(ok=True)

    monkeypatch.setattr(updates, "check_for_update", preview)
    monkeypatch.setattr(updates, "apply_update", apply)
    mcp.tools["beaconmcp_check_update"](force=True)
    mcp.tools["beaconmcp_self_update"]()
    mcp.tools["beaconmcp_self_update"](confirm=True, restart=False, expected_sha=expected)
    assert len(checked) == 2 and len(applied) == 1
    assert all(call.get("settings") == SIGNED_RELEASE for call in checked + applied)
    assert applied[0]["expected_sha"] == expected and not applied[0]["restart"]


def test_runtime_http_build_sets_the_update_policy(tmp_path, monkeypatch):
    from test_mcp_http_stack import _build_stack

    _build_stack(tmp_path, monkeypatch)
    from beaconmcp.server import config

    monkeypatch.setattr(config.features, "updates", SIGNED_RELEASE)
    _build_stack(tmp_path, monkeypatch)
    assert updates._runtime.settings == SIGNED_RELEASE
    assert updates._runtime.health_url == "http://127.0.0.1:8420/health"


def test_unspecified_maintenance_settings_follow_the_configured_runtime():
    from beaconmcp.maintenance import register_maintenance_tools

    updates.configure(UpdatesConfig(enabled=False))
    mcp = _RecordingMCP()
    register_maintenance_tools(mcp)
    assert not mcp.tools


def test_update_check_started_before_invalidation_cannot_repopulate_the_cache(monkeypatch):
    def stale(**kwargs):
        updates.invalidate_cache()
        return updates.UpdateInfo(checked_at=time.time(), available=True)

    monkeypatch.setattr(updates, "_check_uncached", stale)
    updates.invalidate_cache()
    assert updates.check_for_update().available
    assert updates.cached_update() is None


def test_branch_tracks_the_current_remote_default(checkout, upstream, stub_side_effects):
    _run("git", "switch", "-c", "stable", cwd=upstream)
    _advance(upstream, "new default")
    info = updates.check_for_update(install=_install(checkout))
    assert info.branch == "stable"
    assert info.latest_sha == _head(upstream) and info.available
    assert f"git merge --ff-only --no-overwrite-ignore {info.latest_sha}" in info.instructions
    result = updates.apply_update(install=_install(checkout), expected_sha=info.latest_sha)
    assert result.ok and _head(checkout) == info.latest_sha


def test_branch_does_not_depend_on_the_clone_refspec(checkout, upstream):
    _run("git", "config", "remote.origin.fetch", "+refs/heads/other:refs/remotes/origin/other", cwd=checkout)
    _advance(upstream, "same default")
    info = updates.check_for_update(install=_install(checkout))
    assert info.latest_sha == _head(upstream) and info.behind == 1


def test_branch_requires_a_confirmed_default(checkout, upstream):
    _run("git", "symbolic-ref", "HEAD", "refs/heads/future", cwd=upstream)
    info = updates.check_for_update(install=_install(checkout))
    assert info.error and not info.latest_sha


def test_release_verifies_the_tag_object_seen_at_resolution(checkout, upstream, monkeypatch):
    _advance(upstream, "first release")
    _tag(upstream, "v1.2.0")
    expected = subprocess.check_output(
        ["git", "rev-parse", "refs/tags/v1.2.0"], cwd=upstream, text=True,
    ).strip()
    target, error = updates._resolve_target(checkout, "release")
    assert not error
    calls = []

    def spy(root, *args, **kwargs):
        calls.append(args)
        return 0, "v1.2.0", ""

    monkeypatch.setattr(updates, "_git", spy)
    assert updates._verify_signature(checkout, target)[0]
    assert [args[-1] for args in calls if "verify-tag" in args] == [expected]


def test_untrusted_revisions_are_not_used_for_drift_or_manual_updates(checkout, upstream, monkeypatch):
    _advance(upstream, "unsigned update")
    _tag(upstream, "v1.2.0")
    monkeypatch.setattr(updates, "config_drift", lambda *args: pytest.fail("unverified config"))
    info = updates.check_for_update(install=_install(checkout), settings=SIGNED_RELEASE)
    assert info.available and not info.can_self_update and info.signature_ok is False
    assert info.commits == [] and info.instructions == []


def test_signature_policy_checks_an_already_current_revision(checkout, stub_side_effects):
    policy = UpdatesConfig(require_signed=True)
    info = updates.check_for_update(install=_install(checkout), settings=policy)
    assert not info.available and info.signature_ok is False
    result = updates.apply_update(install=_install(checkout), settings=policy)
    assert not result.ok and result.steps[-1].name == "verify-signature"
    assert not stub_side_effects[0]


def test_fetch_errors_do_not_echo_the_remote(checkout, upstream, monkeypatch):
    real = updates._git

    def fake_git(root, *args, **kwargs):
        if args[0] in ("fetch", "ls-remote"):
            return 1, "", "error contacting https://user:fixture-secret@repo.example"
        return real(root, *args, **kwargs)

    monkeypatch.setattr(updates, "_git", fake_git)
    info = updates.check_for_update(install=_install(checkout))
    assert info.error and "fixture-secret" not in repr(info.to_json())
    result = updates.apply_update(install=_install(checkout), settings=RELEASE)
    assert not result.ok and "fixture-secret" not in repr(result.to_json())


def test_branch_move_between_advertisement_and_fetch_requires_a_fresh_check(checkout, upstream, monkeypatch):
    old_git = updates._git
    moved = False

    def fake_git(root, *args, **kwargs):
        nonlocal moved
        if args[0] == "fetch" and not moved:
            _advance(upstream, "remote moved")
            moved = True
        return old_git(root, *args, **kwargs)

    monkeypatch.setattr(updates, "_git", fake_git)
    info = updates.check_for_update(install=_install(checkout))
    assert moved and info.error and not info.latest_sha and not info.can_self_update
    again = updates.check_for_update(install=_install(checkout))
    assert again.latest_sha == _head(upstream) and again.can_self_update


def _under_systemd(checkout):
    install = _install(checkout)
    install.service = "beaconmcp"
    install.under_systemd = True
    return install


@pytest.mark.parametrize("stage", ["fetch", "merge", "read-head", "install", "startup", "drift"])
def test_apply_stops_if_the_approved_checkout_changes(checkout, upstream, monkeypatch, stub_side_effects, stage):
    _advance(upstream, "target")
    observed = []
    git = updates._git
    merged = False
    marker = checkout / "pyproject.toml"

    def git_step(root, *args, **kwargs):
        nonlocal merged
        if stage == "read-head" and merged and args == ("rev-parse", "HEAD"):
            return 1, "", "unavailable"
        response = git(root, *args, **kwargs)
        if args[0] == "merge":
            merged = True
            if stage == "merge":
                _commit(checkout, "manual revision")
        elif stage == "fetch" and args[0] == "fetch":
            marker.write_text("manual edit")
        return response

    def run(cmd, *args, **kwargs):
        name = "startup" if "check-startup" in cmd else "install"
        observed.append(name)
        if name == stage:
            marker.write_text("manual edit")
        return 0, "ok"

    def drift(*args):
        if stage == "drift":
            marker.write_text("manual edit")
        return updates.ConfigDrift()

    monkeypatch.setattr(updates, "_git", git_step)
    monkeypatch.setattr(updates, "_run", run)
    monkeypatch.setattr(updates, "config_drift", drift)
    result = updates.apply_update(install=_under_systemd(checkout), expected_sha=_head(upstream))
    assert not result.ok and result.code == "checkout_changed"
    assert not result.restart_scheduled and not result.rolled_back
    if stage in ("fetch", "merge", "read-head"):
        assert not observed
    if stage == "install":
        assert observed == ["install"]
    if stage == "merge":
        assert _head(checkout) != _head(upstream)
    elif stage != "read-head":
        assert marker.read_text() == "manual edit"


def test_update_preserves_ignored_local_state_on_a_name_collision(checkout, upstream, stub_side_effects):
    (checkout / ".git/info/exclude").write_text("runtime.db\n")
    state = checkout / "runtime.db"
    state.write_bytes(b"fixture local state")
    _advance(upstream, "different file with same name", {"runtime.db": "new tracked file"})
    before = _head(checkout)
    result = updates.apply_update(install=_install(checkout), expected_sha=_head(upstream))
    assert not result.ok and not stub_side_effects[0]
    assert state.read_bytes() == b"fixture local state" and _head(checkout) == before


def test_update_verifies_head_after_rollback_reinstall(checkout, upstream, monkeypatch, stub_side_effects):
    _advance(upstream, "target")
    installs = 0

    def run(cmd, *args, **kwargs):
        nonlocal installs
        if "check-startup" in cmd:
            return 1, "invalid config"
        installs += 1
        if installs == 2:
            _commit(checkout, "manual revision during rollback")
        return 0, "ok"

    monkeypatch.setattr(updates, "_run", run)
    result = updates.apply_update(install=_under_systemd(checkout), expected_sha=_head(upstream))
    assert not result.ok and result.code == "checkout_changed"
    assert not result.rolled_back and not result.restart_scheduled
    assert "rolled back" not in result.message


def test_apply_refuses_to_race_an_active_check(checkout, upstream, stub_side_effects):
    import threading

    _advance(upstream, "target")
    ready = threading.Event()
    release = threading.Event()

    def hold():
        with updates._check_lock:
            ready.set()
            release.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert ready.wait(5)
        result = updates.apply_update(install=_install(checkout))
        assert not result.ok and result.code == "busy"
        assert not stub_side_effects[0]
    finally:
        release.set()
        thread.join(10)
    assert updates.apply_update(install=_install(checkout)).ok


def test_a_separate_updater_cannot_race_the_same_checkout(checkout, upstream, stub_side_effects):
    import fcntl

    _advance(upstream, "target")
    fd = os.open(checkout, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = updates.apply_update(install=_install(checkout))
        assert not result.ok and result.code == "busy"
        assert not stub_side_effects[0]
    finally:
        os.close(fd)
    assert updates.apply_update(install=_install(checkout)).ok


def test_restart_state_is_committed_before_scheduling_and_not_clobbered(
    checkout, upstream, monkeypatch, stub_side_effects,
):
    _advance(upstream, "target")
    updates.configure(health_url="http://127.0.0.1:8420/health")
    observed = []

    def schedule(service, delay, watchdog):
        observed.append(updates.last_update_status(checkout))
        updates._write_status(checkout, {
            "at": int(time.time()), "from": watchdog.from_sha, "to": watchdog.to_sha,
            "outcome": "healthy", "service_healthy": True, "revision_verified": False,
        })
        return "watched"

    monkeypatch.setattr(updates, "_schedule_restart", schedule)
    result = updates.apply_update(install=_under_systemd(checkout))
    assert result.ok and result.restart_mode == "watched"
    assert observed[0] and observed[0]["outcome"] == "pending"
    assert updates.last_update_status(checkout)["outcome"] == "healthy"


def test_restart_state_write_failure_leaves_a_manual_restart(checkout, upstream, monkeypatch, stub_side_effects):
    _advance(upstream, "target")
    updates.configure(health_url="http://127.0.0.1:8420/health")
    monkeypatch.setattr(updates, "_write_status", lambda root, payload: False)
    monkeypatch.setattr(updates, "_schedule_restart", lambda *args: pytest.fail("untracked restart"))
    result = updates.apply_update(install=_under_systemd(checkout))
    assert result.ok and not result.restart_scheduled and result.code == "restart_status_unavailable"
    assert "systemctl restart" in result.message and _head(checkout) == _head(upstream)


def test_update_status_is_owner_only_and_cannot_follow_a_symlink(tmp_path):
    other = tmp_path / "other.json"
    other.write_text('{"outcome":"healthy","other":"fixture-secret"}')
    path = tmp_path / updates.STATUS_FILE
    path.symlink_to(other)
    assert "fixture-secret" not in repr(updates.last_update_status(tmp_path))
    assert updates._write_status(tmp_path, {"outcome": "rolled_back"})
    assert not path.is_symlink() and (path.stat().st_mode & 0o777) == 0o600
    assert "fixture-secret" in other.read_text()
    assert updates.last_update_status(tmp_path)["outcome"] == "rolled_back"


def test_future_or_invalid_pending_time_never_permits_a_second_update(tmp_path):
    for timestamp in (int(time.time()) + 15, "invalid"):
        updates._write_status(tmp_path, {"outcome": "pending", "at": timestamp})
        assert updates._watchdog_in_flight(tmp_path)


def test_unrecognized_or_oversized_status_requires_manual_review(tmp_path):
    path = tmp_path / updates.STATUS_FILE
    for value in ("not json", " " * 4097 + "{}", '{"outcome":"unexpected"}'):
        path.write_text(value)
        assert updates._watchdog_in_flight(tmp_path) == {"outcome": "invalid_status"}
    path.write_text('{"outcome":"healthy","other":"fixture-secret"}')
    assert updates.last_update_status(tmp_path) == {"outcome": "healthy"}
    assert updates._watchdog_in_flight(tmp_path) is None


@pytest.mark.parametrize("completed", [True, False])
def test_interrupted_restart_preserves_watchdog_state(checkout, upstream, monkeypatch, stub_side_effects, completed):
    _advance(upstream, "target")
    updates.configure(health_url="http://127.0.0.1:8420/health")

    def schedule(*args):
        assert updates._watchdog_in_flight(checkout)
        if completed:
            assert updates._write_status(checkout, {"outcome": "healthy", "service_healthy": True})
        return "unknown"

    monkeypatch.setattr(updates, "_schedule_restart", schedule)
    result = updates.apply_update(install=_under_systemd(checkout))
    assert _head(checkout) == _head(upstream) and result.ok
    assert result.code == "restart_unconfirmed" and result.to_json()["state"] == "unknown"
    assert not result.restart_scheduled and not result.restart_in_seconds
    assert "systemctl restart" not in result.message and "monitor" in result.message
    assert updates.last_update_status(checkout)["outcome"] == ("healthy" if completed else "pending")
    if not completed:
        _advance(upstream, "later")
        retry = updates.apply_update(install=_under_systemd(checkout))
        assert not retry.ok and "still being checked" in retry.message


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_mcp_keeps_the_unconfirmed_restart_visible(checkout, upstream, monkeypatch, stub_side_effects, mode):
    from mcp import Client, types
    from test_update_confirmation_transport import _server

    from beaconmcp.outcomes import tool_outcome

    async def accept(context, params):
        return types.ElicitResult(action="accept", content={"confirm": True})

    _advance(upstream, "target")
    updates.configure(health_url="http://127.0.0.1:8420/health")
    monkeypatch.setattr(updates, "detect_installation", lambda: _under_systemd(checkout))
    monkeypatch.setattr(updates, "_schedule_restart", lambda *args: "unknown")
    async with Client(_server(), mode=mode, elicitation_callback=accept) as client:
        response = await client.call_tool("beaconmcp_self_update", {"confirm": True, "expected_sha": _head(upstream)})
    body = response.structured_content
    assert not response.is_error and body["applied"] and not body["restart_scheduled"]
    assert body["code"] == "restart_unconfirmed" and tool_outcome(body) == "unknown"
    assert "Verify the service and its update monitor before retrying." in body["message"]


def test_a_failed_restart_request_is_not_left_pending(checkout, upstream, monkeypatch, stub_side_effects):
    _advance(upstream, "target")
    updates.configure(health_url="http://127.0.0.1:8420/health")
    monkeypatch.setattr(updates, "_schedule_restart", lambda *args: None)
    result = updates.apply_update(install=_under_systemd(checkout))
    assert result.ok and not result.restart_scheduled
    assert updates.last_update_status(checkout)["outcome"] == "restart_not_scheduled"
    assert updates._watchdog_in_flight(checkout) is None


def test_drift_does_not_consider_commented_local_assignments_set(checkout, upstream, monkeypatch):
    monkeypatch.delenv("NEW_API_KEY", raising=False)
    (checkout / ".env").write_text("# NEW_API_KEY=placeholder\n")
    _advance(upstream, "optional variable", {".env.example": "# NEW_API_KEY=\n"})
    info = updates.check_for_update(install=_install(checkout))
    assert info.drift.new_env_vars == ["NEW_API_KEY"]


def test_yaml_drift_handles_recursive_and_reused_anchors():
    paths = updates._yaml_paths("loop: &loop [*loop]\na: &defaults {enabled: true}\nb: *defaults\n")
    assert paths == {"loop", "a", "a.enabled", "b", "b.enabled"}


@pytest.mark.parametrize("stage", ["install", "startup"])
def test_failed_command_output_never_crosses_the_update_api(checkout, upstream, monkeypatch, stub_side_effects, stage):
    _advance(upstream, "target")

    def fail(cmd, *args, **kwargs):
        if ("check-startup" in cmd) == (stage == "startup"):
            return 1, (
                "https://user:fixture-secret@repository.invalid\n"
                "Unexpected field value 'fixture-secret'\n"
                "config error: BEACONMCP_NEW_KEY is required"
            )
        return 0, "ok"

    monkeypatch.setattr(updates, "_run", fail)
    result = updates.apply_update(install=_install(checkout))
    assert not result.ok and result.rolled_back
    assert "fixture-secret" not in repr(result.to_json())
    assert "BEACONMCP_NEW_KEY" in result.message


def test_process_start_is_distinct_from_current_checkout(checkout, upstream, monkeypatch, stub_side_effects):
    monkeypatch.setattr(updates, "detect_installation", lambda: _install(checkout))
    initial = _head(checkout)
    updates.configure(capture_startup=True)
    _advance(upstream, "new server")
    target = _head(upstream)
    info = updates.check_for_update(install=_install(checkout)).to_json()
    assert info["startup_sha"] == initial == info["checkout_sha"]
    assert info["latest_sha"] == target
    assert info["can_self_update"]

    _run("git", "merge", "--ff-only", target, cwd=checkout)
    _advance(upstream, "later")
    info = updates.check_for_update(install=_install(checkout)).to_json()
    assert info["startup_sha"] == initial
    assert info["checkout_sha"] == target
    assert not info["can_self_update"]
    assert any("restart" in blocker.lower() for blocker in info["blockers"])
    result = updates.apply_update(install=_install(checkout), expected_sha=_head(upstream))
    assert not result.ok and result.code == "restart_required"
    assert _head(checkout) == target
    updates.configure(capture_startup=True)
    assert updates.check_for_update(install=_install(checkout)).to_json()["startup_sha"] == target


@pytest.mark.parametrize("filename", ["pyproject.toml", "src/beaconmcp/extra.py"])
def test_dirty_start_cannot_claim_a_running_revision(monkeypatch, checkout, filename):
    monkeypatch.setattr(updates, "detect_installation", lambda: _install(checkout))
    path = checkout / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("test-only local changes")
    updates.configure(capture_startup=True)
    view = updates.check_for_update(install=_install(checkout)).to_json()
    assert view["startup_sha"] is None
    assert view["checkout_sha"] == _head(checkout)
    assert not view["can_self_update"]


def test_disabled_checks_do_not_inspect_git_on_start(monkeypatch):
    monkeypatch.setattr(updates, "_git", lambda *a, **k: pytest.fail("disabled checks must not spawn git"))
    updates.configure(UpdatesConfig(enabled=False), capture_startup=True)


def test_update_rejects_an_invalid_target_before_spending_the_second_factor(tmp_path, monkeypatch):
    client, deps = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    monkeypatch.setattr(deps.client_store, "check_totp", lambda *a: pytest.fail("spent a fresh 2FA code"))
    for sha in [None, "1234567", "a" * 39, "A" * 40, ["a" * 40]]:
        response = client.post(
            "/app/api/update/apply", json={"expected_sha": sha, "totp": "123456"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 400


def test_bad_factor_cannot_approve_a_valid_revision(tmp_path, monkeypatch):
    client, _ = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    monkeypatch.setattr(updates, "apply_update", lambda **kwargs: pytest.fail("unapproved update"))
    response = client.post(
        "/app/api/update/apply", json={"expected_sha": "a" * 40, "totp": "000000"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 401 and "2FA" in response.json()["error"]


def test_update_force_requires_csrf_and_check_revalidates_its_session(tmp_path, monkeypatch):
    client, deps = _make_client(tmp_path, monkeypatch)
    token = _sign_in(client)
    checks = []

    def check_for_update(**kwargs):
        checks.append(kwargs["force"])
        deps.token_store._tokens.clear()
        return updates.UpdateInfo(checked_at=time.time(), available=True, latest_sha="a" * 40)

    monkeypatch.setattr(updates, "check_for_update", check_for_update)
    assert client.get("/app/api/update?force=1").status_code == 403
    assert not checks
    response = client.get("/app/api/update?force=1", headers={"X-CSRF-Token": token})
    assert response.status_code == 401
    assert "latest_sha" not in response.json()
    assert checks == [True]


@pytest.mark.parametrize("operation", ["check", "apply"])
@pytest.mark.parametrize(("change", "expected"), [("revoke", 401), ("degrade", 403), ("none", 200)])
def test_queued_dashboard_update_rechecks_access_before_work(tmp_path, monkeypatch, operation, change, expected):
    import asyncio
    from types import SimpleNamespace

    from beaconmcp.access import AccessPolicy
    from beaconmcp.dashboard import app

    client, deps = _make_client(tmp_path, monkeypatch)
    csrf = _sign_in(client)
    calls = []

    def check(**kwargs):
        calls.append("check")
        return updates.UpdateInfo(checked_at=time.time())

    def apply(**kwargs):
        calls.append("apply")
        return updates.UpdateResult(ok=True)

    async def delayed(function, *args, **kwargs):
        if function != deps.client_store.check_totp:
            if change == "revoke":
                deps.token_store._tokens.clear()
            elif change == "degrade":
                deps.access = AccessPolicy("observer", {})
        return await asyncio.to_thread(function, *args, **kwargs)

    monkeypatch.setattr(app, "asyncio", SimpleNamespace(to_thread=delayed))
    monkeypatch.setattr(updates, "check_for_update", check)
    monkeypatch.setattr(updates, "apply_update", apply)
    headers = {"X-CSRF-Token": csrf}
    if operation == "apply":
        response = client.post(
            "/app/api/update/apply", json={"expected_sha": "a" * 40, "totp": "123456"}, headers=headers,
        )
    else:
        response = client.get("/app/api/update?force=1", headers=headers)
    assert calls == ([operation] if change == "none" else [])
    assert response.status_code == expected


def test_dashboard_update_approval_can_expire_in_queue(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from beaconmcp.dashboard import app
    from beaconmcp.dashboard.confirmations import APPROVAL_TTL

    client, deps = _make_client(tmp_path, monkeypatch)
    csrf = _sign_in(client)
    clock = [0.0]
    calls = []

    def apply(**kwargs):
        calls.append("apply")
        return updates.UpdateResult(ok=True)

    async def delayed(function, *args, **kwargs):
        if function != deps.client_store.check_totp:
            clock[0] += APPROVAL_TTL
        return await asyncio.to_thread(function, *args, **kwargs)

    monkeypatch.setattr(app, "time", SimpleNamespace(monotonic=lambda: clock[0], time=time.time))
    monkeypatch.setattr(app, "asyncio", SimpleNamespace(to_thread=delayed))
    monkeypatch.setattr(updates, "apply_update", apply)
    response = client.post(
        "/app/api/update/apply", json={"expected_sha": "b" * 40, "totp": "123456"},
        headers={"X-CSRF-Token": csrf},
    )
    assert not calls
    assert response.status_code == 401
    assert "expired" in response.json()["error"]
