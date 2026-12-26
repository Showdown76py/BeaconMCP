"""Update detection and self-update for BeaconMCP.

BeaconMCP ships no PyPI package: the canonical install is a ``git clone``
at ``/opt/beaconmcp`` with a venv and a systemd unit (see
``deploy/install.sh``). So "is there an update?" means *is this checkout
behind its update target?*: the remote default branch (``channel: branch``,
the default) or the newest ``vX.Y.Z`` release tag (``channel: release``).

Three things live here:

* :func:`detect_installation` -- how this server was installed, so the
  advice we give matches reality instead of assuming everyone ran the
  install script.
* :func:`check_for_update` -- a cached, fail-soft, read-only check. It also
  diffs the *new* ``.env.example`` / ``beaconmcp.yaml.example`` against the
  operator's actual files, which is how we can say "this update wants a
  variable you haven't set" before they apply it.
* :func:`apply_update` -- optionally verify the target's signature,
  fast-forward, reinstall the pinned dependencies, **check that the new
  code starts** (config, imports, the whole HTTP app), and roll back if it
  does not. After the restart a detached watchdog polls ``/health`` and
  rolls back to the previous revision if the new process never answers.
  BeaconMCP is the tool used to reach the box when something is wrong, so
  an update that takes it down must undo itself.

Nothing here ever raises into a caller: an air-gapped box, a missing git
binary or a detached HEAD all degrade to "couldn't check", never to a
broken dashboard or a failed tool call.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .config import UPDATE_CHANNELS, UpdatesConfig

_REPO_URL = "https://github.com/Showdown76py/BeaconMCP"

#: Versioned pin file installed with ``-c`` (see constraints.txt).
CONSTRAINTS_FILE = "constraints.txt"
#: Written next to the checkout by the post-restart watchdog: how the last
#: self-update ended (healthy, rolled back, ...). Untracked, git-ignored.
STATUS_FILE = ".beaconmcp-update.json"
#: How long the watchdog waits for the restarted server to answer /health
#: before rolling back.
HEALTH_WAIT_SECONDS = 90
#: Release tags the release channel follows. Pre-releases (v2.1.0-rc1) are
#: skipped on purpose.
_RELEASE_TAG = re.compile(r"^v\d+(?:\.\d+)*$")
#: Where the release channel keeps its copy of the upstream tags.
_TAG_NAMESPACE = "refs/beaconmcp/tags/"

#: How long a successful check stays fresh. Updates are not urgent and the
#: check shells out to git, so once every few hours is plenty.
CHECK_TTL_SECONDS = 6 * 3600
#: Failures are retried sooner -- a transient DNS blip shouldn't mean six
#: hours of "unknown".
FAILED_CHECK_TTL_SECONDS = 15 * 60

#: Ceiling on any git/pip subprocess. `pip install -e .` on a cold cache is
#: the slow one; the rest finish in well under a second.
_GIT_TIMEOUT = 60
_PIP_TIMEOUT = 900
#: ``check-startup`` imports the whole server and builds the HTTP app.
_STARTUP_CHECK_TIMEOUT = 180
#: After the first good /health, the new process must keep answering, with
#: the same PID and restart count, for this long before the update counts as
#: healthy. The unit restarts a crashed process after 5 s, so two bare
#: samples a few seconds apart can both land on different incarnations.
_SETTLE_SECONDS = 30
#: Longest a post-restart watchdog can still act: two health waits (with
#: their settle re-check), a pip reinstall and some slack. While the last
#: status is a ``pending`` younger than this, a new update is refused, so a
#: watchdog that is still waiting cannot roll back a newer update.
_WATCHDOG_WINDOW_SECONDS = 2 * (HEALTH_WAIT_SECONDS + _SETTLE_SECONDS + 15) + _PIP_TIMEOUT + 60


@dataclass
class _Runtime:
    """What the running server tells this module at startup (see :func:`configure`)."""

    settings: UpdatesConfig = field(default_factory=UpdatesConfig)
    #: Where the post-restart watchdog polls the new process.
    health_url: str | None = None
    startup_root: Path | None = None
    startup_sha: str | None = None


_runtime = _Runtime()


def configure(
    settings: UpdatesConfig | None = None, *, health_url: str | None = None, capture_startup: bool = False,
) -> None:
    """Record the update settings and the server's own /health URL.

    Called once by ``beaconmcp serve``; the dashboard and the MCP tools then
    share them without threading them through every call.
    """
    global _runtime
    with _check_lock:
        runtime = _Runtime(settings=replace(settings or UpdatesConfig()), health_url=health_url)
        if capture_startup and runtime.settings.enabled:
            root = detect_installation().root
            if root is not None:
                runtime.startup_root = root
                runtime.startup_sha = _startup_source(root)
        _runtime = runtime
        invalidate_cache()


def valid_revision(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", value) is not None


def policy_snapshot(settings: UpdatesConfig | None = None) -> UpdatesConfig:
    return replace(settings or _runtime.settings)


def _policy_error(settings: UpdatesConfig, *, applying: bool = False) -> str | None:
    if not settings.enabled:
        return "updates are disabled by features.updates.enabled"
    if settings.channel not in UPDATE_CHANNELS:
        return "unsupported features.updates.channel"
    if applying and not settings.allow_self_update:
        return "self-update is disabled by features.updates.allow_self_update"
    return None


def current_version() -> str:
    """Installed version string, preferring package metadata."""
    try:
        from importlib.metadata import version

        return version("beaconmcp")
    except Exception:  # noqa: BLE001 - not installed as a distribution
        from . import __version__

        return __version__


# ---------------------------------------------------------------------------
# Installation shape
# ---------------------------------------------------------------------------

@dataclass
class Installation:
    """How this particular server was installed."""

    #: "git" (clone, the documented install), "pip" (installed as a
    #: distribution from a URL/wheel), "docker", or "unknown".
    kind: str
    #: Root of the git checkout, when there is one.
    root: Path | None
    #: Interpreter running us -- also the venv's python when there is a venv.
    python: str
    #: Virtualenv prefix, or None when running against a system interpreter.
    venv: Path | None
    #: True when the package is imported straight from the checkout.
    editable: bool
    #: True when the process was started by systemd.
    under_systemd: bool
    #: systemd unit to restart, when we can name one.
    service: str | None
    #: True when running inside a container.
    in_container: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "root": str(self.root) if self.root else None,
            "python": self.python,
            "venv": str(self.venv) if self.venv else None,
            "editable": self.editable,
            "under_systemd": self.under_systemd,
            "service": self.service,
            "in_container": self.in_container,
        }


def _package_root() -> Path:
    """Directory holding ``src/beaconmcp`` -- i.e. the repo root when cloned."""
    # .../<root>/src/beaconmcp/updates.py -> parents[2] == <root>
    return Path(__file__).resolve().parents[2]


def _detect_service() -> str | None:
    """Name the systemd unit, if one is installed for us."""
    for candidate in (
        "/etc/systemd/system/beaconmcp.service",
        "/lib/systemd/system/beaconmcp.service",
        "/usr/lib/systemd/system/beaconmcp.service",
    ):
        if Path(candidate).is_file():
            return "beaconmcp"
    return None


def detect_installation() -> Installation:
    """Inspect the runtime to work out how BeaconMCP got here."""
    root = _package_root()
    is_git = (root / ".git").exists()
    venv = Path(sys.prefix) if sys.prefix != sys.base_prefix else None
    # systemd exports INVOCATION_ID to every unit it starts; it is the one
    # signal that does not require guessing at pid 1 or parsing /proc.
    under_systemd = bool(os.environ.get("INVOCATION_ID"))
    in_container = (
        Path("/.dockerenv").exists()
        or os.environ.get("container") is not None
    )

    if is_git:
        kind = "git"
    elif in_container:
        kind = "docker"
    else:
        try:
            from importlib.metadata import distribution

            distribution("beaconmcp")
            kind = "pip"
        except Exception:  # noqa: BLE001
            kind = "unknown"

    return Installation(
        kind=kind,
        root=root if is_git else None,
        python=sys.executable,
        venv=venv,
        editable=is_git,
        under_systemd=under_systemd,
        service=_detect_service(),
        in_container=in_container,
    )


# ---------------------------------------------------------------------------
# git plumbing
# ---------------------------------------------------------------------------

def _git(root: Path, *args: str, timeout: int = _GIT_TIMEOUT) -> tuple[int, str, str]:
    """Run a git command in ``root``. Never raises."""
    if not shutil.which("git"):
        return 127, "", "git is not installed"
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            # Never let git try to prompt for credentials: on a private
            # remote it would hang until the timeout instead of failing.
            env={
                **os.environ,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "",
                "GIT_NO_REPLACE_OBJECTS": "1",
            },
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"git {' '.join(args)} timed out"
    except OSError as exc:
        return 1, "", str(exc)


def _startup_source(root: Path) -> str | None:
    # capture once while starting, head may change before the process restarts
    code, status, _ = _git(
        root, "--no-optional-locks", "-c", "core.fsmonitor=false", "status",
        "--porcelain=v2", "--branch", "--no-ahead-behind", "--untracked-files=normal",
        "--", "src/beaconmcp", "pyproject.toml", "constraints.txt", timeout=3,
    )
    lines = status.splitlines()
    if code or any(not line.startswith("# ") for line in lines):
        return None
    sha = next((line[13:] for line in lines if line.startswith("# branch.oid ")), None)
    return sha if valid_revision(sha) else None


def _restart_needed(root: Path, head: str, runtime: _Runtime) -> str | None:
    if runtime.startup_root == root and runtime.startup_sha != head:
        return "Verify the local source and restart the service before another update."
    return None


def working_tree_dirty(root: Path) -> bool:
    """True when tracked files have uncommitted modifications."""
    code, out, _ = _git(root, "status", "--porcelain", "--untracked-files=no")
    return code != 0 or bool(out)


def _checkout_branch(root: Path) -> str | None:
    code, branch, _ = _git(root, "branch", "--show-current")
    return branch if code == 0 else None


def _checkout_matches(root: Path, expected: str, branch: str) -> bool:
    code, head, _ = _git(root, "rev-parse", "HEAD")
    return code == 0 and head == expected and _checkout_branch(root) == branch and not working_tree_dirty(root)


# ---------------------------------------------------------------------------
# Config drift: what the new revision wants that the operator hasn't set
# ---------------------------------------------------------------------------

_ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=")


def _env_names(text: str, *, include_comments: bool = True) -> list[str]:
    """The example file documents optional settings in comments."""
    names: list[str] = []
    for raw in text.splitlines():
        line = raw.lstrip()
        if include_comments and line.startswith("#"):
            line = line.lstrip("#").lstrip()
        match = _ENV_ASSIGNMENT.match(line)
        if match:
            names.append(match.group(1))
    return names


def _yaml_paths(text: str) -> set[str]:
    """Dotted key paths in a YAML document, list items collapsed away."""
    if len(text) > 1024 * 1024:
        return set()
    try:
        import yaml

        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001 - malformed example, nothing to diff
        return set()

    paths: set[str] = set()
    ancestors: set[int] = set()
    remaining = 20_000

    def walk(node: Any, prefix: str) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or len(ancestors) > 64 or len(prefix) > 1024:
            raise ValueError("configuration example too large")
        # aliases can be reused at another path or refer to their own parent
        if not isinstance(node, (dict, list)) or id(node) in ancestors:
            return
        ancestors.add(id(node))
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                paths.add(path)
                walk(value, path)
        else:
            for item in node:
                walk(item, prefix)
        ancestors.remove(id(node))

    try:
        walk(data, "")
    except ValueError:
        return set()
    return paths


@dataclass
class ConfigDrift:
    """Settings the incoming revision knows about and this install does not."""

    new_env_vars: list[str] = field(default_factory=list)
    new_config_keys: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.new_env_vars and not self.new_config_keys

    def to_json(self) -> dict[str, Any]:
        return {
            "new_env_vars": self.new_env_vars,
            "new_config_keys": self.new_config_keys,
        }


def _read_local(root: Path, *names: str) -> str | None:
    for name in names:
        path = root / name
        if path.is_file():
            try:
                return path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
    return None


def config_drift(root: Path, ref: str, config_path: Path | None = None) -> ConfigDrift:
    """Diff the example files at ``ref`` against what this install actually has.

    Deliberately compares against the operator's *real* files rather than
    the local examples: someone who set ``GEMINI_API_KEY`` before it was
    documented should not be told to set it again.
    """
    drift = ConfigDrift()

    code, new_env, _ = _git(root, "show", f"{ref}:.env.example")
    if code == 0:
        local_env = _read_local(config_path.parent if config_path else root, ".env") or ""
        known = set(_env_names(local_env, include_comments=False)) | set(os.environ)
        for name in _env_names(new_env):
            if name not in known and name not in drift.new_env_vars:
                drift.new_env_vars.append(name)

    code, new_yaml, _ = _git(root, "show", f"{ref}:beaconmcp.yaml.example")
    if code == 0:
        selected = config_path or root / "beaconmcp.yaml"
        local_yaml = _read_local(selected.parent, selected.name) or ""
        have = _yaml_paths(local_yaml)
        # Anything the operator already configured, plus its ancestors, is
        # "known"; only genuinely new leaves are worth reporting.
        for path in sorted(_yaml_paths(new_yaml) - have):
            if any(p.startswith(path + ".") for p in have):
                continue  # a parent of something already configured
            drift.new_config_keys.append(path)

    return drift


# ---------------------------------------------------------------------------
# Update check
# ---------------------------------------------------------------------------

@dataclass
class UpdateInfo:
    """Result of one update check. Always renderable, even on failure."""

    checked_at: float
    available: bool = False
    error: str | None = None
    version: str = ""
    install_kind: str = "unknown"
    branch: str | None = None
    current_ref: str | None = None
    checkout_sha: str | None = None
    startup_sha: str | None = None
    latest_ref: str | None = None
    latest_sha: str | None = None
    behind: int = 0
    commits: list[dict[str, str]] = field(default_factory=list)
    drift: ConfigDrift = field(default_factory=ConfigDrift)
    instructions: list[str] = field(default_factory=list)
    can_self_update: bool = False
    blockers: list[str] = field(default_factory=list)
    repo_url: str = _REPO_URL
    #: "branch" or "release" (features.updates.channel).
    channel: str = "branch"
    #: Release tag being offered, on the release channel.
    release_tag: str | None = None
    #: True/False once the target's signature was checked, None when not
    #: required.
    signature_ok: bool | None = None
    require_signed: bool = False
    #: How the previous self-update ended, from the watchdog's status file.
    last_update: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "checked_at": self.checked_at,
            "channel": self.channel,
            "release_tag": self.release_tag,
            "signature_ok": self.signature_ok,
            "require_signed": self.require_signed,
            "last_update": self.last_update,
            "available": self.available,
            "error": self.error,
            "version": self.version,
            "install_kind": self.install_kind,
            "branch": self.branch,
            "current_ref": self.current_ref,
            "checkout_sha": self.checkout_sha,
            "startup_sha": self.startup_sha,
            "latest_ref": self.latest_ref,
            "latest_sha": self.latest_sha,
            "behind": self.behind,
            "commits": self.commits,
            "config": self.drift.to_json(),
            "instructions": self.instructions,
            "can_self_update": self.can_self_update,
            "blockers": self.blockers,
            "repo_url": self.repo_url,
            "compare_url": (
                f"{self.repo_url}/compare/{self.current_ref}...{self.latest_ref}"
                if self.current_ref and self.latest_ref and self.available
                else None
            ),
        }


def manual_instructions(
    install: Installation, release_tag: str | None = None, *,
    target: _Target | None = None, require_signed: bool = False, config_path: Path | None = None,
) -> list[str]:
    """Shell commands that update *this* install, in order.

    ``release_tag`` switches the git steps to "fast-forward to that tag".
    """
    if require_signed and target is None:
        return []
    if install.kind == "git" and install.root:
        pip = shlex.join(_pip_command(install))
        if target:
            git_steps = [f"git merge --ff-only --no-overwrite-ignore {target.sha}"]
            if require_signed:
                verification = _verification_command(target)
                git_steps[0] = "(" + shlex.join(["git", *verification]) + " && " + git_steps[0] + ")"
        elif release_tag:
            git_steps = ["git fetch --tags origin", f"git merge --ff-only --no-overwrite-ignore {shlex.quote(release_tag)}"]
        else:
            git_steps = ["git pull --ff-only"]
        check = "PYTHONSAFEPATH=1 " + shlex.join(_startup_check_command(install, config_path))
        service_dir = Path.cwd()
        if service_dir != install.root:
            check = f"(cd {shlex.quote(str(service_dir))} && {check})"
        steps = [
            f"cd {shlex.quote(str(install.root))}", *git_steps,
            f'PIP_CONSTRAINT="$PWD/{CONSTRAINTS_FILE}" PIP_BUILD_CONSTRAINT="$PWD/{CONSTRAINTS_FILE}" '
            f"{pip} install -e . -c {CONSTRAINTS_FILE}",
            check,
        ]
        if install.service:
            steps.append(f"systemctl restart {install.service}")
        return steps
    if install.kind == "docker":
        return [
            "git pull --ff-only",
            "docker compose build --pull beaconmcp",
            "docker compose up -d beaconmcp",
        ]
    if install.kind == "pip":
        pip = f"{shlex.quote(install.python)} -m pip"
        steps = [f"{pip} install --upgrade 'beaconmcp @ git+{_REPO_URL}.git'"]
        if install.service:
            steps.append(f"systemctl restart {install.service}")
        return steps
    return [
        "# Could not determine how BeaconMCP was installed here.",
        "# Back up the configuration and state, then review docs/updates.md for an existing installation.",
    ]


def _manual_script(steps: list[str]) -> list[str]:
    # stop a pasted block on failure without changing the operator's shell options
    if not any(not step.startswith("#") for step in steps):
        return steps
    return ["(", "set -e", *steps, ")"]


def _self_update_blockers(install: Installation, root: Path | None) -> list[str]:
    """Reasons ``apply_update`` would refuse, as operator-facing sentences."""
    blockers: list[str] = []
    if install.kind != "git" or root is None:
        blockers.append(
            f"this is a {install.kind} install, and automatic updates only "
            "support a git checkout"
        )
        return blockers
    if not shutil.which("git"):
        blockers.append("the git binary is not on PATH")
    if working_tree_dirty(root):
        blockers.append(
            "the checkout has uncommitted changes -- commit or stash them "
            "first so the update cannot discard your work"
        )
    return blockers


_cache_lock = threading.Lock()
_cached: UpdateInfo | None = None
_cache_key: tuple[Any, ...] | None = None
_cache_generation = 0

#: Serializes the git work. Two entry points can reach this concurrently --
#: the dashboard button and the MCP tool -- and two ``git pull`` /
#: ``pip install`` runs in one checkout would fight over index.lock and
#: could leave a half-applied tree. ``_apply_lock`` is never waited on: a
#: second updater is told one is already running rather than queueing
#: behind a pip that may take minutes.
_apply_lock = threading.Lock()
#: Held across an uncached check so N dashboard tabs opening at once cause
#: one ``git fetch``, not N. Waiters get the result the winner cached.
_check_lock = threading.RLock()


def check_for_update(
    *,
    force: bool = False,
    config_path: Path | None = None,
    install: Installation | None = None,
    settings: UpdatesConfig | None = None,
) -> UpdateInfo:
    """Return update status, using a cached result when it is still fresh.

    Read-only: it fetches git objects (which never touches the working tree)
    and shells out to ``git show``. Failures are captured in
    :attr:`UpdateInfo.error`, never raised.

    ``install`` overrides autodetection; passing one also bypasses the
    cache. Checks for another channel, signature policy or configuration
    cannot reuse an earlier answer.
    ``settings`` defaults to what :func:`configure` recorded.
    """
    global _cached, _cache_key
    settings = policy_snapshot(settings)

    def blocked(reason: str = "an update is already running on this server") -> UpdateInfo:
        return UpdateInfo(
            checked_at=time.time(), error=reason, blockers=[reason],
            channel=settings.channel, require_signed=settings.require_signed,
        )

    if reason := _policy_error(settings):
        return blocked(reason)
    if _apply_lock.locked():
        return blocked()

    key = (
        config_path, settings.enabled, settings.allow_self_update,
        settings.channel, settings.require_signed,
    )

    def _fresh() -> UpdateInfo | None:
        with _cache_lock:
            cached = _cached if _cache_key == key else None
        if cached is None:
            return None
        ttl = FAILED_CHECK_TTL_SECONDS if cached.error else CHECK_TTL_SECONDS
        if cached.last_update and cached.last_update.get("outcome") in {"pending", "invalid_status"}:
            ttl = min(ttl, 15)
        return cached if 0 <= time.time() - cached.checked_at < ttl else None

    if not force and install is None:
        hit = _fresh()
        if hit is not None:
            return hit

    with _check_lock:
        if _apply_lock.locked():
            return blocked()
        if install is not None:
            return _check_uncached(config_path=config_path, install=install, settings=settings)
        # Someone may have refreshed it while we waited for the lock; a
        # forced check still runs, since that is the point of forcing.
        if not force:
            hit = _fresh()
            if hit is not None:
                return hit
        with _cache_lock:
            generation = _cache_generation
        info = _check_uncached(config_path=config_path, settings=settings)
        with _cache_lock:
            if generation == _cache_generation:
                _cached = info
                _cache_key = key
    return info


def cached_update() -> UpdateInfo | None:
    """Last check result, without triggering a new one."""
    with _cache_lock:
        return _cached


def invalidate_cache() -> None:
    global _cached, _cache_key, _cache_generation
    with _cache_lock:
        _cached = None
        _cache_key = None
        _cache_generation += 1


@dataclass
class _Target:
    """The revision an update would move to."""

    #: "branch" or "release".
    kind: str
    #: Human name: ``origin/main`` or ``v2.1.0``.
    name: str
    #: Full commit sha.
    sha: str
    tag_object: str | None = None


def _resolve_target(root: Path, channel: str) -> tuple[_Target | None, str | None]:
    """Fetch and name the update target, or explain why there is none."""
    if channel == "release":
        # Mirrored into a private namespace, forced and pruned: a plain
        # `fetch --tags` exits 1 for good once upstream re-points a tag the
        # checkout already has, and never forgets a deleted one. Forcing is
        # safe, the ff-only merge and the signature check still gate the move.
        code, _, _ = _git(
            root, "fetch", "--quiet", "--no-tags", "--prune", "--refmap=", "--no-write-fetch-head", "origin",
            f"+refs/tags/v*:{_TAG_NAMESPACE}v*",
        )
        if code != 0:
            return None, "could not reach the remote (git fetch failed)"
        code, out, _ = _git(
            root, "for-each-ref", "--sort=-v:refname", "--format=%(refname:strip=3)%09%(objectname)",
            _TAG_NAMESPACE,
        )
        if code != 0:
            return None, "could not list release tags"
        for line in out.splitlines():
            tag, _, obj = line.partition("\t")
            if not _RELEASE_TAG.fullmatch(tag):
                continue
            if not valid_revision(obj):
                return None, f"could not identify the object for {tag}"
            code, sha, _ = _git(root, "rev-parse", "--verify", f"{obj}^{{commit}}")
            if code != 0 or not valid_revision(sha):
                return None, f"could not resolve {tag}"
            return _Target("release", tag, sha, obj), None
        return None, "no release tag (vX.Y.Z) is available on the configured remote"

    # origin/HEAD and origin/<branch> can both be stale in a local clone
    code, refs, _ = _git(root, "ls-remote", "--symref", "origin", "HEAD")
    name = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", refs, re.MULTILINE)
    tip = re.search(r"^([0-9a-f]+)\tHEAD$", refs, re.MULTILINE)
    if code or not name or not tip or not valid_revision(tip[1]):
        return None, "could not identify the remote default branch"
    branch = name[1]
    ref = "refs/beaconmcp/heads/default"
    code, _, _ = _git(
        root, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--refmap=",
        "origin", f"+refs/heads/{branch}:{ref}",
    )
    if code != 0:
        return None, "could not reach the remote (git fetch failed)"
    code, sha, _ = _git(root, "rev-parse", "--verify", f"{ref}^{{commit}}")
    if code != 0 or sha != tip[1]:
        return None, "the remote default branch changed during fetch, check again"
    return _Target("branch", f"origin/{branch}", sha), None


# git exits 0 for any cryptographically valid signature, even from a key
# with "unknown" trust. Require the key to be trusted at least "fully".
_TRUST_ARGS = ("-c", "gpg.minTrustLevel=fully")


def _verification_command(target: _Target) -> tuple[str, ...]:
    if target.kind == "release":
        return (*_TRUST_ARGS, "verify-tag", "--format=%(tag)", target.tag_object or target.sha)
    return (*_TRUST_ARGS, "verify-commit", target.sha)


def _verify_signature(root: Path, target: _Target) -> tuple[bool, str]:
    """Check the target's signature against the keys this host trusts.

    A release tag must be a signed annotated tag (``git verify-tag``); on
    the branch channel the tip commit itself must be signed
    (``git verify-commit``; GitHub signs the merges it makes).
    """
    code, out, _ = _git(root, *_verification_command(target))
    if code:
        return False, "signature missing, invalid or untrusted"
    if target.kind == "release" and out != target.name:
        # a valid signature may belong to a differently named prerelease
        return False, f"the signed tag object is named {out[:120]!r}, expected {target.name!r}"
    return True, "trusted signature verified"


def _ahead_behind(root: Path, sha: str) -> tuple[int, int] | None:
    """(commits HEAD has that ``sha`` lacks, commits ``sha`` has that HEAD lacks).

    ``None`` when git cannot compare them: that is an error, never "up to date".
    """
    code, out, _ = _git(root, "rev-list", "--left-right", "--count", f"HEAD...{sha}")
    parts = out.split()
    if code != 0 or len(parts) != 2 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[0]), int(parts[1])


def _watchdog_in_flight(root: Path) -> dict[str, Any] | None:
    """The last update's status while its post-restart watchdog may still act."""
    status = last_update_status(root)
    if not status or status["outcome"] == "invalid_status":
        return status
    if status["outcome"] != "pending":
        return None
    # a backward clock adjustment must not unlock an active watchdog
    return status if time.time() - status["at"] < _WATCHDOG_WINDOW_SECONDS else None


def _in_flight_message(status: dict[str, Any]) -> str:
    if status["outcome"] == "invalid_status":
        return f"cannot verify the previous update. Inspect {STATUS_FILE} and the restart unit manually"
    return (
        f"the previous update ({str(status.get('to', ''))[:12]}) is still being "
        "checked after its restart; wait for it to finish (the outcome lands in "
        f"{STATUS_FILE})"
    )


_STATUS_OUTCOMES = {
    "pending", "healthy", "unwatched", "restart_not_scheduled", "superseded",
    "rolled_back", "rollback_failed", "rollback_dirty", "rollback_dependencies_failed",
    "rollback_restart_failed", "rollback_unhealthy",
}


def last_update_status(root: Path | None) -> dict[str, Any] | None:
    """How the last self-update ended, as written by the restart watchdog."""
    if root is None:
        return None
    path = root / STATUS_FILE
    invalid = {"outcome": "invalid_status"}
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return invalid
            raw = stream.read(4097)
        if len(raw) > 4096:
            return invalid
        data = json.loads(raw)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return invalid
    if not isinstance(data, dict):
        return invalid
    outcome = data.get("outcome")
    if not isinstance(outcome, str) or outcome not in _STATUS_OUTCOMES:
        return invalid
    result: dict[str, Any] = {"outcome": outcome}
    if "at" in data or outcome == "pending":
        at = data.get("at")
        if type(at) is not int or not 0 < at < 2**53:
            return invalid
        result["at"] = at
    for key in ("from", "to"):
        if key in data:
            if not isinstance(data[key], str) or not re.fullmatch(r"[a-f0-9]{1,64}", data[key]):
                return invalid
            result[key] = data[key]
    for key in ("initial_restart_succeeded", "service_healthy", "rollback_dependencies_restored"):
        if key in data and (data[key] is None or isinstance(data[key], bool)):
            result[key] = data[key]
    if "revision_verified" in data:
        result["revision_verified"] = False
    return result


def _check_uncached(
    *,
    config_path: Path | None = None,
    install: Installation | None = None,
    settings: UpdatesConfig | None = None,
) -> UpdateInfo:
    settings = settings or _runtime.settings
    install = install or detect_installation()
    info = UpdateInfo(
        checked_at=time.time(),
        version=current_version(),
        install_kind=install.kind,
        instructions=(
            _manual_script(manual_instructions(install))
            if install.kind != "git" and settings.channel == "branch" and not settings.require_signed
            else []
        ),
        channel=settings.channel,
        require_signed=settings.require_signed,
    )

    root = install.root
    if install.kind != "git" or root is None:
        info.error = (
            f"cannot check automatically: this is a {install.kind} install, "
            "not a git checkout"
        )
        info.blockers = _self_update_blockers(install, root)
        return info
    info.last_update = last_update_status(root)

    code, head, _ = _git(root, "rev-parse", "HEAD")
    if code != 0 or not valid_revision(head):
        info.error = "could not read the local revision"
        return info
    info.current_ref = head[:7]
    info.checkout_sha = head
    if root == _runtime.startup_root:
        info.startup_sha = _runtime.startup_sha
    if reason := _restart_needed(root, head, _runtime):
        info.blockers.append(reason)
    target, error = _resolve_target(root, settings.channel)
    if target is None:
        info.error = error
        info.blockers.extend(_self_update_blockers(install, root))
        return info
    info.latest_ref = target.sha[:7]
    info.latest_sha = target.sha
    if target.kind == "release":
        info.release_tag = target.name
    else:
        info.branch = target.name.removeprefix("origin/")

    counts = _ahead_behind(root, target.sha)
    if counts is None:
        info.error = f"could not compare this checkout with {target.name} (git rev-list failed)"
        info.blockers.extend(_self_update_blockers(install, root))
        return info
    ahead, behind = counts
    info.behind = behind
    info.available = behind > 0

    if settings.require_signed:
        ok, detail = _verify_signature(root, target)
        info.signature_ok = ok
        if not ok:
            info.blockers.append(
                f"{target.name} is not signed by a key this host trusts "
                f"(features.updates.require_signed): {detail}"
            )
            return info

    if not info.available:
        return info

    info.instructions = _manual_script(manual_instructions(
        install, target=target, require_signed=settings.require_signed, config_path=config_path,
    ))
    code, log, _ = _git(
        root, "log", "--no-merges", "--max-count=20",
        "--pretty=format:%h\x1f%s\x1f%aI", f"HEAD..{target.sha}",
    )
    if code == 0 and log:
        for line in log.splitlines():
            parts = line.split("\x1f")
            if len(parts) == 3:
                info.commits.append(
                    {"sha": parts[0], "subject": parts[1], "date": parts[2]}
                )

    info.drift = config_drift(root, target.sha, config_path)
    info.blockers.extend(_self_update_blockers(install, root))
    if reason := _policy_error(settings, applying=True):
        info.blockers.append(reason)
    in_flight = _watchdog_in_flight(root)
    if in_flight:
        info.blockers.append(_in_flight_message(in_flight))
    if ahead:
        info.blockers.append(
            f"this checkout has {ahead} commit(s) that {target.name} does not, "
            "so it cannot be fast-forwarded"
        )
    info.can_self_update = not info.blockers
    return info


# ---------------------------------------------------------------------------
# Applying an update
# ---------------------------------------------------------------------------

@dataclass
class UpdateStep:
    name: str
    ok: bool
    detail: str = ""

    def to_json(self) -> dict[str, Any]:
        return {"step": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class UpdateResult:
    ok: bool
    steps: list[UpdateStep] = field(default_factory=list)
    from_ref: str | None = None
    to_ref: str | None = None
    rolled_back: bool = False
    restart_scheduled: bool = False
    restart_in_seconds: int = 0
    message: str = ""
    drift: ConfigDrift = field(default_factory=ConfigDrift)
    code: str | None = None
    restart_mode: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "steps": [s.to_json() for s in self.steps],
            "from_ref": self.from_ref,
            "to_ref": self.to_ref,
            "rolled_back": self.rolled_back,
            "restart_scheduled": self.restart_scheduled,
            "restart_in_seconds": self.restart_in_seconds,
            "message": self.message,
            "config": self.drift.to_json(),
            "code": self.code,
            "restart_mode": self.restart_mode,
            **({"state": "unknown"} if self.restart_mode == "unknown" else {}),
        }


def _pip_command(install: Installation) -> list[str]:
    if install.venv:
        for candidate in (
            install.venv / "bin" / "pip",
            install.venv / "Scripts" / "pip.exe",
        ):
            if candidate.exists():
                return [str(candidate)]
    return [install.python, "-m", "pip"]


def _run(
    cmd: list[str], cwd: Path, timeout: int, env: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Run a command, returning ``(returncode, combined output)``."""
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, errors="replace", timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return 124, f"{' '.join(cmd)} timed out after {timeout}s"
    except OSError as exc:
        return 1, str(exc)
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, output.strip()


def _failure_detail(text: str) -> str:
    # config tracebacks and private package indexes can include secrets
    missing = re.search(r"\b([A-Z][A-Z_0-9]{2,100}) is required\b", text)
    if missing:
        return f"{missing[1]} is required"
    for reason in (
        "No matching distribution", "ModuleNotFoundError", "ImportError",
        "Permission denied", "No space left on device", "timed out",
    ):
        if reason in text:
            return reason
    return "command failed, inspect the service environment locally"


def _pip_install_command(install: Installation, root: Path) -> list[str]:
    """``pip install -e .``, pinned by ``constraints.txt`` when the tree has one."""
    cmd = [*_pip_command(install), "install", "-e", "."]
    if (root / CONSTRAINTS_FILE).is_file():
        cmd += ["-c", CONSTRAINTS_FILE]
    return cmd


def _pip_install_env(root: Path) -> dict[str, str] | None:
    """Environment for the pip step: ``-c`` does not reach pip's isolated build
    environment, so the build backend (hatchling, pinned in ``constraints.txt``)
    would float. ``PIP_BUILD_CONSTRAINT`` (``--build-constraint``) does it on
    pip >= 25.3, which no longer honours ``PIP_CONSTRAINT`` for the build
    environment; older pips ignore the unknown variable and use ``PIP_CONSTRAINT``.
    An environment variable, not a flag, so one command works on every pip.

    ``None`` (inherit the environment) when the tree has no constraints file.
    """
    constraints = root / CONSTRAINTS_FILE
    if not constraints.is_file():
        return None
    path = str(constraints.resolve())
    return {**os.environ, "PIP_CONSTRAINT": path, "PIP_BUILD_CONSTRAINT": path}


def _startup_check_command(install: Installation, config_path: Path | None) -> list[str]:
    cmd = [install.python, "-m", "beaconmcp", "check-startup"]
    if config_path:
        cmd += ["--config", str(config_path)]
    return cmd


#: Post-restart watchdog. Runs detached, as its own transient systemd unit
#: (``systemd-run``): ``systemctl restart`` kills every process in the
#: service's cgroup, so a child of the server would die with it. All values
#: arrive through argv, never interpolated into the script. It restarts the
#: service, waits for the new process to answer /health (and keep answering
#: for ``settle`` seconds with the same MainPID and NRestarts, so a crash
#: loop is not mistaken for a start), and
#: otherwise resets the checkout to the previous revision,
#: reinstalls its pinned dependencies and restarts again. The outcome lands in
#: STATUS_FILE so the next check (and the operator) can see it.
#:
#: The script must never contain a dollar-brace or a double dollar: PID 1
#: expands ``${VAR}`` (and collapses ``$$``) in the ExecStart of the
#: transient unit before ``sh`` sees it, so ``${10}`` would arrive empty.
_WATCHDOG_SCRIPT = r"""
umask 077
delay=$1 service=$2 url=$3 root=$4 from=$5 to=$6 py=$7 status=$8 wait=$9
shift 9
settle=$1
shift
log() { echo "beaconmcp-update: $*"; }
initial_restart_succeeded=null
rollback_dependencies_restored=null
service_healthy=null
write_status() {
  tmp=$(mktemp "$status.XXXXXX") || { log "cannot create restart status"; return 1; }
  printf '{"at": %s, "from": "%s", "to": "%s", "outcome": "%s", "revision_verified": false, "initial_restart_succeeded": %s, "rollback_dependencies_restored": %s, "service_healthy": %s}\n' \
    "$(date +%s)" "$from" "$to" "$1" "$initial_restart_succeeded" \
    "$rollback_dependencies_restored" "$service_healthy" > "$tmp" && mv -f "$tmp" "$status" && return 0
  rm -f "$tmp"
  log "cannot persist restart status"
  return 1
}
expect_head() {
  if ! head=$(git -C "$root" rev-parse HEAD) || ! branch=$(git -C "$root" branch --show-current); then
    write_status rollback_failed
    log "could not verify the checkout; inspect it manually"
    exit 1
  fi
  if [ "$head" != "$1" ] || [ "branch:$branch" != "$_BEACONMCP_WATCHDOG_HEAD" ]; then
    write_status superseded
    log "the branch or commit changed, leaving the checkout alone"
    exit 1
  fi
}
healthy() {
  "$py" -m beaconmcp.health "$url" >/dev/null 2>&1
}
ident() {
  values=$(systemctl show -p MainPID -p NRestarts "$service" 2>/dev/null) || return 1
  pid='' restarts=''
  while IFS= read -r line; do
    case "$line" in
      MainPID=*)
        [ -z "$pid" ] || return 1
        pid=$(printf '%s' "$line" | cut -d= -f2-)
        case "$pid" in ''|*[!0-9]*) return 1;; esac
        ;;
      NRestarts=*)
        [ -z "$restarts" ] || return 1
        restarts=$(printf '%s' "$line" | cut -d= -f2-)
        case "$restarts" in ''|*[!0-9]*) return 1;; esac
        ;;
      *) return 1;;
    esac
  done <<EOF
$values
EOF
  [ -n "$pid" ] && [ -n "$restarts" ] && [ "$pid" -gt 0 ] || return 1
  printf '%s %s' "$pid" "$restarts"
}
stable() { healthy && current=$(ident) && [ "$current" = "$first" ]; }
wait_healthy() {
  end=$(( $(date +%s) + wait ))
  while [ "$(date +%s)" -lt "$end" ]; do
    if healthy; then
      if ! first=$(ident); then sleep 2; continue; fi
      waited=0
      while [ "$waited" -lt "$settle" ] && stable; do
        sleep 2
        waited=$((waited + 2))
      done
      if [ "$waited" -ge "$settle" ] && stable; then return 0; fi
    fi
    sleep 2
  done
  return 1
}
pip_install() {
  if command -v timeout >/dev/null 2>&1; then timeout 900 "$@"; else "$@"; fi
}
sleep "$delay"
expect_head "$to"
if systemctl restart "$service"; then
  initial_restart_succeeded=true
  if wait_healthy; then
    expect_head "$to"
    service_healthy=true
    write_status healthy
    log "service is answering with a stable PID; serving revision $to is not independently verified"
    exit 0
  fi
  service_healthy=false
  log "no steady healthy answer from $url within $wait seconds; rolling back to $from"
else
  initial_restart_succeeded=false
  log "service restart failed; rolling back to $from"
fi
expect_head "$to"
# reset --keep can silently replace ignored state created after the update
restore_checkout() {
  expect_head "$to"
  if [ -n "$branch" ]; then
    git -C "$root" checkout --no-overwrite-ignore -B "$branch" "$from"
  else
    git -C "$root" checkout --no-overwrite-ignore --detach "$from"
  fi
}
if git -C "$root" diff --cached --quiet --; then
  :
else
  code=$?
  if [ "$code" -eq 1 ]; then
    write_status rollback_dirty
    log "checkout has staged changes; not rolling back"
  else
    write_status rollback_failed
    log "could not inspect staged changes; not rolling back"
  fi
  exit 1
fi
if restore_checkout; then
  expect_head "$from"
  cd "$root" || { write_status rollback_failed; exit 1; }
  # -c does not reach pip's isolated build env (hatchling pin): pip >= 25.3
  # reads PIP_BUILD_CONSTRAINT, older pips PIP_CONSTRAINT.
  if [ -f constraints.txt ]; then
    PIP_CONSTRAINT="$root/constraints.txt" PIP_BUILD_CONSTRAINT="$root/constraints.txt" \
      pip_install "$@" install -e . -c constraints.txt
  else
    pip_install "$@" install -e .
  fi
  install_status=$?
  if [ "$install_status" -eq 0 ]; then
    rollback_dependencies_restored=true
  else
    rollback_dependencies_restored=false
    log "reinstalling the dependencies of $from FAILED; run pip install by hand; attempting to restart anyway"
  fi
  expect_head "$from"
  service_healthy=null
  if ! systemctl restart "$service"; then
    write_status rollback_restart_failed
    exit 1
  fi
  if wait_healthy; then
    expect_head "$from"
    service_healthy=true
    if [ "$rollback_dependencies_restored" = true ]; then
      write_status rolled_back
    else
      write_status rollback_dependencies_failed
    fi
    log "checkout rolled back to $from; service answers but serving revision is not independently verified"
  else
    expect_head "$from"
    service_healthy=false
    write_status rollback_unhealthy
    log "rolled back to $from, but it does not answer either"
  fi
else
  if [ "$?" -eq 1 ] && changes=$(git -C "$root" status --porcelain --ignored=matching) && [ -n "$changes" ]; then
    write_status rollback_dirty
    log "checkout refused with local changes, inspect the files manually"
  else
    write_status rollback_failed
    log "returning to $from failed, inspect the checkout manually"
  fi
fi
exit 1
"""


@dataclass
class _Watchdog:
    """What the post-restart watchdog needs to judge and undo an update."""

    health_url: str
    root: Path
    from_sha: str
    to_sha: str
    python: str
    pip: list[str]
    wait_seconds: int = HEALTH_WAIT_SECONDS
    settle_seconds: int = _SETTLE_SECONDS
    branch: str = ""


def _write_status(root: Path, payload: dict[str, Any]) -> bool:
    try:
        fd, tmp = tempfile.mkstemp(prefix=STATUS_FILE + ".", dir=root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(json.dumps(payload) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, root / STATUS_FILE)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
            raise
        if os.name == "posix":
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return True
    except OSError:
        return False


def _schedule_restart(
    service: str, delay: int, watchdog: _Watchdog | None = None,
) -> str | None:
    """Restart the unit after ``delay`` seconds, detached from this process.

    A direct ``systemctl restart`` would kill us mid-response, so the caller
    would never learn whether the update worked. Detaching and sleeping lets
    the tool result (or the HTTP response) reach the client first.

    With a ``watchdog`` and ``systemd-run`` available, the restart is done by
    :data:`_WATCHDOG_SCRIPT` in its own transient unit, which rolls the
    update back if the new process never becomes healthy. ``systemd-run``
    returns once the unit is started, so its exit status is checked; when it
    explicitly refuses the request the restart falls back to the unwatched
    form. An interrupted request stays unconfirmed because the unit may
    already be running.
    """
    if not shutil.which("systemctl"):
        return None
    if watchdog is not None and shutil.which("systemd-run"):
        cmd = [
            "systemd-run", "--quiet", "--collect",
            f"--unit=beaconmcp-update-{time.time_ns()}",
            "--setenv=GIT_TERMINAL_PROMPT=0",
            f"--setenv=_BEACONMCP_WATCHDOG_HEAD=branch:{watchdog.branch}",
            "/bin/sh", "-c", _WATCHDOG_SCRIPT, "beaconmcp-update",
            str(int(delay)), service, watchdog.health_url, str(watchdog.root),
            watchdog.from_sha, watchdog.to_sha, watchdog.python,
            str(watchdog.root / STATUS_FILE), str(int(watchdog.wait_seconds)),
            str(int(watchdog.settle_seconds)), *watchdog.pip,
        ]
        code, _ = _run(cmd, watchdog.root, 30)
        if code == 0:
            return "watched"
        if code == 124 or code < 0:
            return "unknown"
    try:
        subprocess.Popen(
            # Values go through argv, never interpolated into the script:
            # `service` is a literal today, but a future change that made it
            # configurable must not turn this into a shell injection.
            ["sh", "-c", 'sleep "$1"; systemctl restart "$2"', "sh", str(int(delay)), service],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return "unwatched"
    except OSError:
        return None


def apply_update(
    *,
    restart: bool = True,
    restart_delay: int = 5,
    config_path: Path | None = None,
    install: Installation | None = None,
    settings: UpdatesConfig | None = None,
    expected_sha: str | None = None,
) -> UpdateResult:
    """Verify, fast-forward, reinstall pinned dependencies, check startup, restart.

    Two gates. Before the restart, the new revision must load the
    operator's configuration and build the whole server (``beaconmcp
    check-startup``); if not, the checkout is rolled back to where it
    started and nothing is restarted. After the restart, a watchdog rolls
    back to the previous revision if the new process does not answer
    ``/health``. An unattended update that bricks the server is worse than
    no update.
    """
    runtime = _runtime
    settings = replace(settings or runtime.settings)
    if reason := _policy_error(settings, applying=True):
        return UpdateResult(
            ok=False, message=reason, code="policy_blocked",
            steps=[UpdateStep("preflight", False, reason)],
        )
    if expected_sha is not None and not valid_revision(expected_sha):
        reason = "Recheck the update and approve its full commit SHA."
        return UpdateResult(
            ok=False, message=reason, code="expected_sha_required",
            steps=[UpdateStep("compare-preview", False, reason)],
        )

    def busy() -> UpdateResult:
        message = "An update or check is already running. Wait for it to finish."
        return UpdateResult(
            ok=False, code="busy", message=message, steps=[UpdateStep("preflight", False, message)],
        )

    if not _apply_lock.acquire(blocking=False):
        return busy()
    fd = None
    try:
        # new checks see the apply lock before fetching
        if not _check_lock.acquire(blocking=False):
            return busy()
        _check_lock.release()
        install = install or detect_installation()
        if os.name == "posix" and install.kind == "git" and install.root:
            import fcntl

            try:
                fd = os.open(install.root, os.O_RDONLY | os.O_DIRECTORY)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return busy()
            except OSError:
                message = "Could not lock this checkout safely. Inspect its permissions and filesystem."
                return UpdateResult(
                    ok=False, code="lock_unavailable", message=message,
                    steps=[UpdateStep("preflight", False, message)],
                )
        return _apply_update_locked(
            restart=restart,
            restart_delay=restart_delay,
            config_path=config_path,
            install=install,
            settings=settings,
            health_url=runtime.health_url,
            runtime=runtime,
            expected_sha=expected_sha,
        )
    finally:
        if fd is not None:
            os.close(fd)
        invalidate_cache()
        _apply_lock.release()


def _apply_update_locked(
    *,
    restart: bool,
    restart_delay: int,
    config_path: Path | None,
    install: Installation,
    settings: UpdatesConfig,
    health_url: str | None,
    runtime: _Runtime,
    expected_sha: str | None = None,
) -> UpdateResult:
    result = UpdateResult(ok=False)

    root = install.root
    blockers = _self_update_blockers(install, root)
    if blockers or root is None:
        result.message = "Refusing to update: " + "; ".join(blockers)
        result.steps.append(UpdateStep("preflight", False, result.message))
        return result
    in_flight = _watchdog_in_flight(root)
    if in_flight:
        result.message = "Refusing to update: " + _in_flight_message(in_flight) + "."
        result.steps.append(UpdateStep("preflight", False, result.message))
        return result
    result.steps.append(UpdateStep("preflight", True, "git checkout is clean"))

    code, from_ref, _ = _git(root, "rev-parse", "HEAD")
    branch = _checkout_branch(root)
    if code != 0 or not valid_revision(from_ref) or branch is None:
        result.message = "Could not read the current revision."
        result.steps.append(UpdateStep("read-head", False, result.message))
        return result
    result.from_ref = from_ref[:12]
    if reason := _restart_needed(root, from_ref, runtime):
        result.code = "restart_required"
        result.message = reason
        result.steps.append(UpdateStep("startup-source", False, reason))
        return result

    def checkout_changed(stage: str) -> UpdateResult:
        result.code = "checkout_changed"
        result.ok = result.rolled_back = False
        result.message = (
            f"The checkout changed or could not be verified {stage}. "
            "Inspect Git and dependencies manually before restarting."
        )
        result.steps.append(UpdateStep("verify-checkout", False, result.message))
        return result

    target, error = _resolve_target(root, settings.channel)
    if target is None:
        result.message = f"Could not find the update target: {error}. Nothing was changed."
        result.steps.append(UpdateStep("fetch", False, error or ""))
        return result
    result.steps.append(UpdateStep("fetch", True, f"{target.name} is {target.sha[:12]}"))
    if expected_sha is not None and expected_sha != target.sha:
        result.code = "target_changed"
        result.message = "Update target changed. Recheck and approve the new revision. Nothing was changed."
        result.steps.append(UpdateStep("compare-preview", False, result.message))
        return result

    counts = _ahead_behind(root, target.sha)
    if counts is None:
        result.message = (
            f"Could not compare this checkout with {target.name} (git rev-list "
            "failed). Nothing was changed."
        )
        result.steps.append(UpdateStep("compare", False, result.message))
        return result
    if settings.require_signed:
        ok, detail = _verify_signature(root, target)
        result.steps.append(UpdateStep("verify-signature", ok, detail))
        if not ok:
            result.message = (
                f"Refusing to update: {target.name} is not signed by a key this "
                "host trusts (features.updates.require_signed). Nothing was changed."
            )
            return result
    if not _checkout_matches(root, from_ref, branch):
        return checkout_changed("before the update")
    ahead, behind = counts
    if behind == 0:
        result.ok = True
        result.to_ref = result.from_ref
        result.message = "Already up to date; nothing to do."
        return result
    if ahead:
        result.message = "The checkout has local commits and cannot be fast-forwarded."
        result.steps.append(UpdateStep("compare", False, result.message))
        return result

    # git would otherwise overwrite ignored runtime files on a name collision
    to_sha = target.sha
    code, out, err = _git(root, "merge", "--ff-only", "--no-overwrite-ignore", to_sha)
    if code != 0:
        if not _checkout_matches(root, from_ref, branch):
            return checkout_changed("during the fast-forward")
        detail = _failure_detail(err or out)
        result.message = f"Could not fast-forward to {target.name}: {detail}. Nothing was changed."
        result.steps.append(UpdateStep("git-update", False, detail))
        return result
    if not _checkout_matches(root, to_sha, branch):
        return checkout_changed("after the fast-forward")
    result.to_ref = to_sha[:12]
    result.steps.append(
        UpdateStep("git-update", True, f"{result.from_ref} -> {result.to_ref} ({target.name})")
    )

    def _rollback(reason: str) -> UpdateResult:
        if not _checkout_matches(root, to_sha, branch):
            return checkout_changed("before rollback")
        # reset --keep overwrites ignored files on paths being restored
        position = ("-B", branch) if branch else ("--detach",)
        code, out, err = _git(root, "checkout", "--no-overwrite-ignore", *position, from_ref)
        rolled = code == 0
        if rolled and not _checkout_matches(root, from_ref, branch):
            return checkout_changed("during rollback")
        result.rolled_back = rolled
        result.steps.append(
            UpdateStep(
                "rollback", rolled,
                f"restored {result.from_ref}" if rolled else _failure_detail(err or out),
            )
        )
        deps_ok = True
        if rolled:
            # Put the dependency set back too, so a half-applied update
            # doesn't leave newer libraries against older code.
            pip_code, pip_out = _run(
                _pip_install_command(install, root), root, _PIP_TIMEOUT,
                env=_pip_install_env(root),
            )
            if not _checkout_matches(root, from_ref, branch):
                return checkout_changed("during dependency restoration")
            deps_ok = pip_code == 0
            result.steps.append(UpdateStep(
                "rollback-pip-install", deps_ok,
                "previous dependencies restored" if deps_ok else _failure_detail(pip_out),
            ))
        result.ok = False
        if not rolled:
            tail = " ROLLBACK FAILED -- fix the checkout by hand before restarting."
        elif not deps_ok:
            tail = (
                " The checkout was rolled back and the server was NOT restarted, "
                "but reinstalling the previous dependencies FAILED: run "
                f"`pip install -e . -c {CONSTRAINTS_FILE}` in {root} before the "
                "next restart."
            )
        else:
            tail = " The checkout was rolled back and the server was NOT restarted."
        result.message = reason + tail
        return result

    code, out = _run(
        _pip_install_command(install, root), root, _PIP_TIMEOUT, env=_pip_install_env(root),
    )
    if code != 0:
        detail = _failure_detail(out)
        result.steps.append(UpdateStep("pip-install", False, detail))
        return _rollback(f"Dependency install failed: {detail}.")
    if not _checkout_matches(root, to_sha, branch):
        return checkout_changed("during dependency installation")
    pinned = (root / CONSTRAINTS_FILE).is_file()
    result.steps.append(UpdateStep(
        "pip-install", True,
        f"dependencies pinned by {CONSTRAINTS_FILE}" if pinned else "dependencies up to date",
    ))

    # Startup gate. Run in a subprocess so the *new* code loads the config,
    # imports every module and builds the HTTP app -- not the copy this
    # process imported at boot. validate-config alone only imported
    # config.py, so a broken import anywhere else sailed through.
    # relative yaml and state paths belong to the service's working directory
    code, out = _run(
        _startup_check_command(install, config_path), Path("."), _STARTUP_CHECK_TIMEOUT,
        env={**os.environ, "PYTHONSAFEPATH": "1"},
    )
    if code != 0:
        detail = _failure_detail(out)
        result.steps.append(UpdateStep("check-startup", False, detail))
        return _rollback(f"The new revision does not start with your configuration: {detail}")
    result.steps.append(UpdateStep("check-startup", True, "config loads and the server builds"))

    result.drift = config_drift(root, to_sha, config_path)
    if not _checkout_matches(root, to_sha, branch):
        return checkout_changed("during startup validation")
    result.ok = True

    watched = False
    # A unit file on disk does not mean this process runs under it: restarting
    # the unit while `beaconmcp serve` runs by hand would leave this process
    # answering /health and the watchdog calling the update healthy.
    if restart and install.service and install.under_systemd:
        watchdog = None
        if health_url:
            watchdog = _Watchdog(
                health_url=health_url, root=root,
                from_sha=from_ref, to_sha=to_sha, python=install.python,
                pip=_pip_command(install), branch=branch,
            )
        # a fast watchdog can finish before the scheduling command returns
        status = {
            "at": int(time.time()), "from": from_ref, "to": to_sha,
            "outcome": "pending", "revision_verified": False,
        }
        persisted = _write_status(root, status)
        mode = _schedule_restart(install.service, restart_delay, watchdog) if persisted else None
        scheduled = mode in ("watched", "unwatched")
        watched = mode == "watched"
        result.restart_mode = mode
        result.restart_scheduled = scheduled
        result.restart_in_seconds = restart_delay if scheduled else 0
        if mode == "unknown":
            result.code = "restart_unconfirmed"
            result.steps.append(UpdateStep("restart", False, "Restart request interrupted."))
            result.message = (
                f"Updated the checkout from {result.from_ref} to {result.to_ref}. "
                "The restart request was interrupted. Verify the service and its update monitor before retrying."
            )
            return result
        if persisted and not watched:
            status["outcome"] = "unwatched" if scheduled else "restart_not_scheduled"
            persisted = _write_status(root, status)
        if not persisted:
            result.code = "restart_status_unavailable"
            result.steps.append(UpdateStep("write-status", False, f"Could not persist {STATUS_FILE}."))
        result.steps.append(
            UpdateStep(
                "restart", scheduled,
                (
                    f"systemctl restart {install.service} in {restart_delay}s"
                    + (
                        f", rolled back if /health does not answer within {HEALTH_WAIT_SECONDS}s"
                        if watched else ", without a post-restart health check"
                    )
                )
                if scheduled else "restart not scheduled",
            )
        )

    bits = [f"Updated {result.from_ref} -> {result.to_ref} ({target.name})."]
    if result.code == "restart_status_unavailable":
        bits.append(f"Could not record the restart state. Check {STATUS_FILE} and the service manually.")
    if result.restart_scheduled:
        bits.append(
            f"The service restarts in {restart_delay}s to run the new code."
        )
        if watched:
            bits.append(
                f"If it does not answer /health within {HEALTH_WAIT_SECONDS}s it is "
                f"rolled back to {result.from_ref} automatically."
            )
    elif install.service and install.under_systemd:
        bits.append(f"Restart it with: systemctl restart {install.service}")
    else:
        bits.append("Restart the server process to run the new code.")
    if result.drift.new_env_vars:
        bits.append(
            "New environment variables you may need to set in .env: "
            + ", ".join(result.drift.new_env_vars)
        )
    if result.drift.new_config_keys:
        bits.append(
            "New beaconmcp.yaml settings are available: "
            + ", ".join(result.drift.new_config_keys[:10])
        )
    result.message = " ".join(bits)
    return result
