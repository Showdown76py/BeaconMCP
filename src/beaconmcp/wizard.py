"""Interactive configuration editor with a redacted preview and private backups."""

from __future__ import annotations

import base64
import copy
import errno
import io
import json
import os
import secrets
import shlex
import stat
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .config import (
    DEFAULT_ALLOWED_HOSTS, DEFAULT_ALLOWED_ORIGINS,
    MAX_REFRESH_TOKEN_TTL, BMCDevice, Config, ConfigError, OidcConfig, ServerConfig, _ENV_REF,
    _address, _bool, _budget, _distinct_paths, _integer, _resolve_env_refs, _str_list,
    _strip_port, parse_config_yaml, validate_port,
)

try:
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.screen import ModalScreen
    from textual.widgets import (
        Button,
        DataTable,
        Footer,
        Header,
        Input,
        Label,
        ListItem,
        ListView,
        Static,
        Switch,
        TextArea,
    )
except ImportError as _exc:  # pragma: no cover - import guard
    _WIZARD_IMPORT_ERROR = _exc

    # Stubs so the class definitions below can be loaded without textual
    # installed. Actual use is gated by `_WIZARD_IMPORT_ERROR` in
    # `run_wizard`, which prints an install hint and exits.
    class _Stub:
        def __init__(self, *args: Any, **kwargs: Any) -> None: ...
        def __class_getitem__(cls, item: Any) -> type:  # noqa: D401
            return cls

    App = ComposeResult = Binding = _Stub  # type: ignore[assignment,misc]
    Horizontal = Vertical = VerticalScroll = _Stub  # type: ignore[assignment,misc]
    ModalScreen = _Stub  # type: ignore[assignment,misc]
    Button = DataTable = Footer = Header = Input = Label = _Stub  # type: ignore[assignment,misc]
    ListItem = ListView = Static = Switch = TextArea = _Stub  # type: ignore[assignment,misc]
else:
    _WIZARD_IMPORT_ERROR = None


# ---------------------------------------------------------------------------
# Draft data model (lenient mirror of beaconmcp.config dataclasses)
# ---------------------------------------------------------------------------


@dataclass
class PVENodeDraft:
    name: str = ""
    host: str = ""
    token_id: str = ""
    token_secret_env: str = ""  # env var name, rendered as ${NAME}
    # Raw (non-${VAR}) secret read from an existing YAML. Round-trip
    # preservation for users who inlined their token — we re-emit it
    # verbatim if token_secret_env is empty.
    token_secret_literal: str = field(default="", repr=False)


@dataclass
class SSHDefaultsDraft:
    user: str = "root"
    port: int | str = 22
    # Exactly one of these two should be set in a valid draft. Wizard
    # enforces it via the form, but the model accepts both empty so the
    # user can start typing.
    password_env: str = ""
    key_file: str = ""
    password_literal: str = field(default="", repr=False)


@dataclass
class SSHHostDraft:
    name: str = ""
    host: str = ""
    user: str = "root"
    port: int | str = 22
    password_env: str = ""
    key_file: str = ""
    password_literal: str = field(default="", repr=False)
    # Per-host host-key overrides. Empty string means "inherit the global
    # ssh-level setting"; strict is tri-state ("", "true", "false") for the
    # same reason.
    known_hosts: str = ""
    strict_host_key_checking: str = ""


@dataclass
class SSHDraft:
    enabled: bool = True
    vmid_to_ip: str = ""
    inherit_proxmox_nodes: bool = False
    defaults: SSHDefaultsDraft = field(default_factory=SSHDefaultsDraft)
    hosts: list[SSHHostDraft] = field(default_factory=list)
    # Global host-key verification (see beaconmcp.yaml.example). Strict is
    # tri-state: "" (unset) trusts a new host on first use and pins its key,
    # "true" only accepts ~/.ssh/known_hosts, "false" accepts any key.
    known_hosts: str = ""
    strict_host_key_checking: str = ""


@dataclass
class BMCDeviceDraft:
    id: str = ""
    type: str = "hp_ilo"
    host: str = ""
    user: str = ""
    password_env: str = ""
    jump_host: str = ""  # references ssh.hosts[].name
    password_literal: str = field(default="", repr=False)
    system_id: str = ""
    verify_tls: bool = True


@dataclass
class ServerDraft:
    host: str = "127.0.0.1"
    port: int | str = 8420
    allowed_hosts: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_HOSTS))
    allowed_origins: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_ORIGINS))
    trusted_proxies: list[str] = field(default_factory=list)
    clients_file: str = ""
    session_key_env: str = ""  # env var name
    allow_dynamic_registration: bool = False
    # Optional paths; empty string means "use the built-in default"
    # (tokens.db beside clients_file / /opt/beaconmcp/audit.log).
    tokens_db: str = ""
    audit_log: str = ""
    # Named-token lifetime in seconds; empty means the 30-day default.
    named_token_ttl: str = ""
    # OAuth refresh-token idle lifetime in seconds; empty means the 24 h
    # default, which is also the maximum (a sign-in never outlives 24 h).
    refresh_token_ttl: str = ""
    invalid_refresh: str = field(default="", repr=False)


@dataclass
class DashboardDraft:
    enabled: bool = True
    gemini_api_key_env: str = ""  # env var name
    limit_5h_usd: float | str = 2.0
    limit_week_usd: float | str = 10.0
    public_url: str = ""
    mcp_mode: str = "local"  # "local" | "remote"


@dataclass
class ConfigDraft:
    server: ServerDraft = field(default_factory=ServerDraft)
    pve_nodes: list[PVENodeDraft] = field(default_factory=list)
    verify_ssl: bool = True
    # CA bundle path for proxmox.verify_ssl; when set it is written instead
    # of the boolean (verification on, against this CA).
    verify_ssl_ca: str = ""
    ssh: SSHDraft = field(default_factory=SSHDraft)
    bmc_devices: list[BMCDeviceDraft] = field(default_factory=list)
    dashboard: DashboardDraft = field(default_factory=DashboardDraft)
    _source_text: str | None = field(default=None, repr=False)
    _baseline: dict | None = field(default=None, repr=False)

    def referenced_env_vars(self) -> list[str]:
        return _references(parse_config_yaml(render_yaml(self)), self.dashboard.enabled)


def _references(document: dict, dashboard: bool) -> list[str]:
    names: dict[str, None] = {}

    def collect(value: Any, path: tuple = ()) -> None:
        if isinstance(value, dict):
            if path == ("server", "oidc"):
                enabled = value.get("enabled", False)
                if isinstance(enabled, str) and (ref := _ENV_REF.fullmatch(enabled)):
                    names[ref.group(1)] = None
                    enabled = os.environ.get(ref.group(1))
                if not _bool(enabled, "server.oidc.enabled"):
                    return
            for key, child in value.items():
                if path or not str(key).startswith("x-"):
                    collect(child, path + (key,))
        elif isinstance(value, list):
            for child in value:
                collect(child, path)
        elif isinstance(value, str) and (match := _ENV_REF.fullmatch(value)):
            names[match.group(1)] = None

    collect(document)
    server = document.get("server")
    if dashboard and not (isinstance(server, dict) and server.get("session_key")):
        names["BEACONMCP_SESSION_KEY"] = None
    return list(names)


# ---------------------------------------------------------------------------
# YAML rendering — hand-rolled so we control comments and quoting precisely.
# ---------------------------------------------------------------------------


def _q(value: str) -> str:
    """Quote strings using JSON string escaping, which is valid YAML."""
    if not value or any(ch in value for ch in '!@:#&*`{}[]|>?,%\\"\'\n\r\t'):
        return json.dumps(value, ensure_ascii=False)
    try:
        if yaml.safe_load(value) != value:
            return json.dumps(value, ensure_ascii=False)
    except (yaml.YAMLError, ValueError, OverflowError):
        return json.dumps(value, ensure_ascii=False)
    return value


def _env(name: str) -> str:
    value = "${" + name + "}"
    if not _ENV_REF.fullmatch(value):
        raise ConfigError("Enter an environment variable name without braces or a value.")
    return value


def _number(value: str | int, field: str, *, port: bool = False) -> str:
    if isinstance(value, str) and _ENV_REF.fullmatch(value):
        return value
    return str(validate_port(value, field) if port else _integer(value, field))


def _edit_port(value: str) -> int | str:
    try:
        return validate_port(value, "port")
    except ConfigError:
        return value


def _cap(value: str | float, name: str) -> str | float:
    if isinstance(value, str) and _ENV_REF.fullmatch(value):
        return value
    return _budget(value, name)


def _mode(value: str) -> str:
    return value if _ENV_REF.fullmatch(value) else value.lower() or "local"


def _render_draft(draft: ConfigDraft) -> str:
    """Render the subset of fields editable by the wizard."""
    if draft.server.invalid_refresh:
        raise ConfigError(f"server.refresh_token_ttl must be between 1 and {MAX_REFRESH_TOKEN_TTL} seconds.")
    if draft.ssh.strict_host_key_checking not in ("", "true", "false"):
        raise ConfigError("SSH strict host keys must be true, false or empty.")
    if draft.ssh.defaults.password_env and draft.ssh.defaults.key_file:
        raise ConfigError("SSH defaults require one key file or one password variable.")
    if draft.dashboard.mcp_mode not in ("local", "remote") and not _ENV_REF.fullmatch(draft.dashboard.mcp_mode):
        raise ConfigError("Choose local MCP mode for dashboard chat.")
    lines: list[str] = []
    lines.append("# Generated by `beaconmcp init`. Edit freely once saved.")
    lines.append("version: 1")
    lines.append("")

    # Server
    lines.append("server:")
    lines.append(f"  host: {_q(draft.server.host)}")
    lines.append(f"  port: {_number(draft.server.port, 'server.port', port=True)}")
    if draft.server.allowed_hosts:
        lines.append("  allowed_hosts:")
        for h in draft.server.allowed_hosts:
            lines.append(f"    - {_q(h)}")
    if draft.server.allowed_origins:
        lines.append("  allowed_origins:")
        for o in draft.server.allowed_origins:
            lines.append(f"    - {_q(o)}")
    if draft.server.trusted_proxies:
        lines.append("  trusted_proxies:")
        for p in draft.server.trusted_proxies:
            lines.append(f"    - {_q(p)}")
    if draft.server.clients_file:
        lines.append(f"  clients_file: {_q(draft.server.clients_file)}")
    if draft.server.session_key_env:
        lines.append(f"  session_key: {_env(draft.server.session_key_env)}")
    if draft.server.allow_dynamic_registration:
        lines.append("  allow_dynamic_registration: true")
    if draft.server.tokens_db:
        lines.append(f"  tokens_db: {_q(draft.server.tokens_db)}")
    if draft.server.audit_log:
        lines.append(f"  audit_log: {_q(draft.server.audit_log)}")
    if draft.server.named_token_ttl:
        lines.append(f"  named_token_ttl: {_number(draft.server.named_token_ttl, 'server.named_token_ttl')}")
    if draft.server.refresh_token_ttl:
        lines.append(f"  refresh_token_ttl: {_number(draft.server.refresh_token_ttl, 'server.refresh_token_ttl')}")
    lines.append("")

    # Proxmox
    if draft.pve_nodes:
        lines.append("proxmox:")
        if draft.verify_ssl_ca:
            lines.append(f"  verify_ssl: {_q(draft.verify_ssl_ca)}")
        else:
            lines.append(f"  verify_ssl: {'true' if draft.verify_ssl else 'false'}")
        lines.append("  nodes:")
        for n in draft.pve_nodes:
            lines.append(f"    - name: {_q(n.name)}")
            lines.append(f"      host: {_q(n.host)}")
            lines.append(f"      token_id: {_q(n.token_id)}")
            if n.token_secret_env:
                secret = _env(n.token_secret_env)
            elif n.token_secret_literal:
                secret = _q(n.token_secret_literal)
            else:
                secret = '""'
            lines.append(f"      token_secret: {secret}")
        lines.append("")

    # SSH
    if (
        draft.ssh.hosts
        or draft.ssh.inherit_proxmox_nodes
        or draft.ssh.vmid_to_ip
        or draft.ssh.known_hosts
        or draft.ssh.strict_host_key_checking
        or draft.ssh.defaults != SSHDefaultsDraft()
    ):
        lines.append("ssh:")
        if draft.ssh.vmid_to_ip:
            lines.append(f"  vmid_to_ip: {_q(draft.ssh.vmid_to_ip)}")
        d = draft.ssh.defaults
        if draft.ssh.inherit_proxmox_nodes or d != SSHDefaultsDraft():
            lines.append("  defaults:")
            lines.append(f"    user: {_q(d.user)}")
            if d.port != 22:
                lines.append(f"    port: {_number(d.port, 'ssh.defaults.port', port=True)}")
            if d.key_file:
                lines.append(f"    key_file: {_q(d.key_file)}")
            elif d.password_env:
                lines.append(f"    password: {_env(d.password_env)}")
            elif d.password_literal:
                lines.append(f"    password: {_q(d.password_literal)}")
        if draft.ssh.inherit_proxmox_nodes:
            lines.append("  inherit_proxmox_nodes: true")
        if draft.ssh.known_hosts:
            lines.append(f"  known_hosts: {_q(draft.ssh.known_hosts)}")
        if draft.ssh.strict_host_key_checking in ("true", "false"):
            lines.append(
                f"  strict_host_key_checking: {draft.ssh.strict_host_key_checking}"
            )
        if draft.ssh.hosts:
            lines.append("  hosts:")
            for h in draft.ssh.hosts:
                lines.append(f"    - name: {_q(h.name)}")
                lines.append(f"      host: {_q(h.host)}")
                lines.append(f"      user: {_q(h.user)}")
                if h.port != 22:
                    lines.append(f"      port: {_number(h.port, 'ssh.hosts.port', port=True)}")
                if h.key_file:
                    lines.append(f"      key_file: {_q(h.key_file)}")
                elif h.password_env:
                    lines.append(f"      password: {_env(h.password_env)}")
                elif h.password_literal:
                    lines.append(f"      password: {_q(h.password_literal)}")
                if h.known_hosts:
                    lines.append(f"      known_hosts: {_q(h.known_hosts)}")
                if h.strict_host_key_checking in ("true", "false"):
                    lines.append(
                        f"      strict_host_key_checking: {h.strict_host_key_checking}"
                    )
        lines.append("")

    # BMC
    if draft.bmc_devices:
        lines.append("bmc:")
        lines.append("  devices:")
        for b in draft.bmc_devices:
            lines.append(f"    - id: {_q(b.id)}")
            lines.append(f"      type: {_q(b.type)}")
            lines.append(f"      host: {_q(b.host)}")
            lines.append(f"      user: {_q(b.user)}")
            if b.password_env:
                secret = _env(b.password_env)
            elif b.password_literal:
                secret = _q(b.password_literal)
            else:
                secret = '""'
            lines.append(f"      password: {secret}")
            if b.jump_host:
                lines.append(f"      jump_host: {_q(b.jump_host)}")
            if b.system_id:
                lines.append(f"      system_id: {_q(b.system_id)}")
            if b.type != "ipmi":
                lines.append(f"      verify_tls: {'true' if b.verify_tls else 'false'}")
        lines.append("")

    # Features (dashboard). Only emit when the user has departed from the
    # defaults — keeps the generated file readable.
    dash = draft.dashboard
    non_default = (
        not dash.enabled
        or dash.gemini_api_key_env
        or dash.public_url
        or dash.mcp_mode != "local"
        or dash.limit_5h_usd != 2.0
        or dash.limit_week_usd != 10.0
    )
    if non_default or not draft.ssh.enabled:
        lines.append("features:")
        if not draft.ssh.enabled:
            lines.extend(["  ssh:", "    enabled: false"])
    if non_default:
        lines.append("  dashboard:")
        lines.append(f"    enabled: {'true' if dash.enabled else 'false'}")
        if dash.gemini_api_key_env:
            lines.append(f"    gemini_api_key: {_env(dash.gemini_api_key_env)}")
        if dash.public_url:
            lines.append(f"    public_url: {_q(dash.public_url)}")
        if dash.mcp_mode and dash.mcp_mode != "local":
            lines.append(f"    mcp_mode: {_q(dash.mcp_mode)}")
        if dash.limit_5h_usd != 2.0 or dash.limit_week_usd != 10.0:
            lines.append("    limits:")
            lines.append(f"      per_5h_usd: {_cap(dash.limit_5h_usd, '5-hour limit')}")
            lines.append(f"      per_week_usd: {_cap(dash.limit_week_usd, 'weekly limit')}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# YAML loading — inverse of render_yaml. Preserves ${VAR} placeholders
# rather than resolving them so the draft round-trips cleanly.
# ---------------------------------------------------------------------------


def _split_secret(value: Any) -> tuple[str, str]:
    if not isinstance(value, str) or not value:
        return "", ""
    match = _ENV_REF.fullmatch(value)
    return (match.group(1), "") if match else ("", value)


_MISSING = object()


def _merge_edits(original: Any, before: Any, after: Any) -> Any:
    """Apply only edits to represented fields; retain unedited YAML values."""
    if before == after:
        return copy.deepcopy(original) if original is not _MISSING else _MISSING
    if isinstance(after, dict) or isinstance(before, dict):
        original = original if isinstance(original, dict) else {}
        before = before if isinstance(before, dict) else {}
        after = after if isinstance(after, dict) else {}
        result = copy.deepcopy(original)
        for key in before.keys() | after.keys():
            value = _merge_edits(original.get(key, _MISSING),
                                 before.get(key, _MISSING), after.get(key, _MISSING))
            if value is _MISSING:
                result.pop(key, None)
            else:
                result[key] = value
        return result if result or after else _MISSING
    if isinstance(after, list):
        # Preserve unrepresented attributes of retained inventory entries.
        # A renamed identity is intentionally treated as a new entry: do
        # not transfer unknown configuration to a potentially different target.
        for identity in ("name", "id"):
            if after and all(isinstance(item, dict) and identity in item for item in after):
                def index(rows: Any) -> dict:
                    if not isinstance(rows, list):
                        return {}
                    return {row[identity]: row for row in rows
                            if isinstance(row, dict) and identity in row}
                originals, baselines = index(original), index(before)
                return [_merge_edits(originals.get(row[identity], _MISSING),
                                     baselines.get(row[identity], _MISSING), row)
                        for row in after]
    return copy.deepcopy(after) if after is not _MISSING else _MISSING


def _patch_scalars(source: str, original: dict, merged: dict) -> str | None:
    replacements: list[tuple[int, int, str]] = []

    def walk(node: yaml.Node, old: Any, new: Any) -> bool:
        if old == new:
            return True
        if isinstance(node, yaml.MappingNode) and isinstance(old, dict) and isinstance(new, dict):
            if old.keys() != new.keys():
                return False
            children = {key.value: item for key, item in node.value}
            return all(old[k] == new[k] or (k in children and walk(children[k], old[k], new[k])) for k in old)
        if isinstance(node, yaml.SequenceNode) and isinstance(old, list) and isinstance(new, list):
            return len(old) == len(new) and all(walk(child, a, b) for child, a, b in zip(node.value, old, new))
        if not isinstance(node, yaml.ScalarNode) or not isinstance(new, (str, int, float, bool)):
            return False
        replacements.append((node.start_mark.index, node.end_mark.index, json.dumps(new, ensure_ascii=False)))
        return True

    if not walk(yaml.compose(source, Loader=yaml.SafeLoader), original, merged):
        return None
    candidate = source
    for start, end, value in sorted(replacements, reverse=True):
        candidate = candidate[:start] + value + candidate[end:]
    try:
        # aliases can make a single edit affect other fields
        return candidate if parse_config_yaml(candidate) == merged else None
    except ConfigError:
        return None


def _inherited_targets(document: dict) -> set[tuple]:
    ssh = document.get("ssh", {})
    if not ssh.get("inherit_proxmox_nodes"):
        return set()
    defaults = ssh.get("defaults", {})
    names = {host["name"] for host in ssh.get("hosts", [])}
    addresses = {host["host"] for host in ssh.get("hosts", [])}
    targets = set()
    for node in document.get("proxmox", {}).get("nodes", []):
        address = _strip_port(node["host"]).strip("[]")
        if node["name"] in names or address in addresses:
            continue
        addresses.add(address)
        targets.add((node["name"], address, defaults.get("user"), defaults.get("port", 22)))
    return targets


def render_yaml(draft: ConfigDraft) -> str:
    rendered = _render_draft(draft)
    if draft._source_text is None or draft._baseline is None:
        return rendered
    current = parse_config_yaml(rendered)
    source = draft._source_text
    if current == draft._baseline:
        return source
    defaults = draft.ssh.defaults
    if (defaults.password_literal and not defaults.password_env and not defaults.key_file
            and _inherited_targets(current) - _inherited_targets(draft._baseline)):
        raise ConfigError("Provide an SSH credential variable or key file before changing inherited targets.")
    original = parse_config_yaml(source)
    merged = _merge_edits(original, draft._baseline, current)
    if patched := _patch_scalars(source, original, merged):
        return patched
    if any(isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for t in yaml.scan(source)):
        raise ConfigError("This edit would rewrite YAML anchors. Edit the structure in a text editor.")
    return yaml.safe_dump(merged, sort_keys=False, allow_unicode=True)


_SECRETS = {"password", "token_secret", "client_secret", "session_key", "gemini_api_key"}


def preview_yaml(draft: ConfigDraft) -> str:
    def hide(value: Any, key: str = "") -> Any:
        if key in {"infrastructure", "allow", "clients"} or key.startswith("x-"):
            return "(omitted)"
        if key == "oidc" and isinstance(value, dict):
            return {k: hide(v, k) for k, v in value.items() if k in OidcConfig.__dataclass_fields__}
        if key in _SECRETS:
            return value if isinstance(value, str) and _ENV_REF.fullmatch(value) else "***"
        if key == "redirect_uri" and isinstance(value, str):
            return value.partition("?")[0]
        if isinstance(value, dict):
            return {k: hide(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [hide(item) for item in value]
        return value

    raw = parse_config_yaml(render_yaml(draft))
    return yaml.safe_dump(hide(raw), sort_keys=False, allow_unicode=True)


def load_yaml_into_draft(path: Path) -> ConfigDraft:
    """Keep placeholders and hidden fields intact until the operator changes them."""
    draft = ConfigDraft()
    source = _existing_text(path)
    if source is None:
        raise ConfigError("The selected configuration no longer exists.")
    raw = parse_config_yaml(source)

    def flag(value: Any, name: str) -> bool:
        if isinstance(value, str) and (ref := _ENV_REF.fullmatch(value)):
            if ref.group(1) not in os.environ:
                raise ConfigError(f"{name}: set the referenced variable before editing this switch")
            value = os.environ[ref.group(1)]
        return _bool(value, name)

    def strict(value: Any) -> str:
        return "" if value is None else str(flag(value, "strict_host_key_checking")).lower()

    draft.server.host = ServerConfig().host
    draft.server.allowed_hosts = []
    draft.server.allowed_origins = []
    server = raw.get("server") or {}
    if isinstance(server, dict):
        if server.get("host"):
            draft.server.host = str(server["host"])
        if "port" in server:
            draft.server.port = server["port"]
        draft.server.allowed_hosts = _str_list(server.get("allowed_hosts"), "server.allowed_hosts")
        draft.server.allowed_origins = _str_list(server.get("allowed_origins"), "server.allowed_origins")
        proxies = server.get("trusted_proxies")
        if isinstance(proxies, list):
            draft.server.trusted_proxies = [str(p) for p in proxies if p]
        sk_env, _ = _split_secret(server.get("session_key"))
        draft.server.session_key_env = sk_env
        draft.server.allow_dynamic_registration = flag(
            server.get("allow_dynamic_registration", False), "server.allow_dynamic_registration",
        )
        draft.server.clients_file = str(server.get("clients_file") or "")
        draft.server.tokens_db = str(server.get("tokens_db") or "")
        draft.server.audit_log = str(server.get("audit_log") or "")
        # ``0`` is meaningful (never expires) -- only absence means default.
        draft.server.named_token_ttl = (
            str(server.get("named_token_ttl"))
            if server.get("named_token_ttl") is not None
            else ""
        )
        draft.server.refresh_token_ttl = (
            str(server.get("refresh_token_ttl"))
            if server.get("refresh_token_ttl") is not None
            else ""
        )

    proxmox = raw.get("proxmox") or {}
    if isinstance(proxmox, dict):
        verify = proxmox.get("verify_ssl", not proxmox.get("nodes"))
        if isinstance(verify, str) and verify.strip().lower() not in (
            "", "0", "1", "true", "false", "yes", "no", "on", "off",
        ):
            draft.verify_ssl = True
            draft.verify_ssl_ca = verify.strip()
        else:
            draft.verify_ssl = str(verify).strip().lower() in ("1", "true", "yes", "on")
        for node in proxmox.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            env_name, literal = _split_secret(node.get("token_secret"))
            draft.pve_nodes.append(PVENodeDraft(
                name=str(node.get("name") or ""),
                host=str(node.get("host") or ""),
                token_id=str(node.get("token_id") or ""),
                token_secret_env=env_name,
                token_secret_literal=literal,
            ))

    ssh = raw.get("ssh")
    if isinstance(ssh, dict):
        draft.ssh.enabled = True
        draft.ssh.vmid_to_ip = str(ssh.get("vmid_to_ip") or "")
        draft.ssh.inherit_proxmox_nodes = flag(ssh.get("inherit_proxmox_nodes", False), "ssh.inherit_proxmox_nodes")
        draft.ssh.known_hosts = str(ssh.get("known_hosts") or "")
        draft.ssh.strict_host_key_checking = strict(ssh.get("strict_host_key_checking"))
        defaults = ssh.get("defaults") or {}
        if isinstance(defaults, dict):
            draft.ssh.defaults.user = str(defaults.get("user") or "root")
            draft.ssh.defaults.port = defaults.get("port", 22)
            draft.ssh.defaults.key_file = str(defaults.get("key_file") or "")
            env_name, literal = _split_secret(defaults.get("password"))
            draft.ssh.defaults.password_env = env_name
            draft.ssh.defaults.password_literal = literal
        for host in ssh.get("hosts") or []:
            if not isinstance(host, dict):
                continue
            env_name, literal = _split_secret(host.get("password"))
            strict_raw = host.get("strict_host_key_checking")
            draft.ssh.hosts.append(SSHHostDraft(
                name=str(host.get("name") or ""),
                host=str(host.get("host") or ""),
                user=str(host.get("user") or "root"),
                port=host.get("port", 22),
                password_env=env_name,
                password_literal=literal,
                key_file=str(host.get("key_file") or ""),
                known_hosts=str(host.get("known_hosts") or ""),
                strict_host_key_checking=strict(strict_raw),
            ))
    else:
        # No ssh block means SSH is disabled in the saved config.
        draft.ssh.enabled = False

    bmc = raw.get("bmc") or {}
    if isinstance(bmc, dict):
        for dev in bmc.get("devices") or []:
            if not isinstance(dev, dict):
                continue
            env_name, literal = _split_secret(dev.get("password"))
            draft.bmc_devices.append(BMCDeviceDraft(
                id=str(dev.get("id") or ""),
                type=str(dev.get("type") or "hp_ilo"),
                host=str(dev.get("host") or ""),
                user=str(dev.get("user") or ""),
                password_env=env_name,
                password_literal=literal,
                jump_host=str(dev.get("jump_host") or ""),
                system_id=str(dev.get("system_id") or ""),
                verify_tls=flag(dev.get("verify_tls", False), "bmc.devices.verify_tls"),
            ))

    features = raw.get("features") or {}
    if isinstance(features, dict):
        if isinstance(features.get("ssh"), dict) and "enabled" in features["ssh"]:
            draft.ssh.enabled = flag(features["ssh"]["enabled"], "features.ssh.enabled")
        dash_raw = features.get("dashboard") or {}
        if isinstance(dash_raw, dict):
            draft.dashboard.enabled = flag(dash_raw.get("enabled", True), "features.dashboard.enabled")
            gk_env, _ = _split_secret(dash_raw.get("gemini_api_key"))
            draft.dashboard.gemini_api_key_env = gk_env
            if dash_raw.get("public_url"):
                draft.dashboard.public_url = str(dash_raw["public_url"])
            if dash_raw.get("mcp_mode"):
                draft.dashboard.mcp_mode = _mode(str(dash_raw["mcp_mode"]).strip())
            limits = dash_raw.get("limits") or {}
            if isinstance(limits, dict):
                if "per_5h_usd" in limits:
                    draft.dashboard.limit_5h_usd = _cap(limits["per_5h_usd"], "5-hour limit")
                if "per_week_usd" in limits:
                    draft.dashboard.limit_week_usd = _cap(limits["per_week_usd"], "weekly limit")

    draft._source_text = source
    draft._baseline = parse_config_yaml(_render_draft(draft))
    return draft


# ---------------------------------------------------------------------------
# Textual app
# ---------------------------------------------------------------------------

SECTIONS = [
    ("proxmox", "Proxmox nodes"),
    ("ssh", "SSH"),
    ("bmc", "BMC devices"),
    ("server", "Server"),
    ("dashboard", "Dashboard"),
    ("preview", "Preview"),
    ("save", "Review & save"),
]


CSS = """
Screen {
    layout: vertical;
}

#body {
    layout: horizontal;
    height: 1fr;
}

#sidebar {
    width: 24;
    border-right: solid $primary-background;
    padding: 1;
}

#sidebar ListView {
    background: $surface;
    height: auto;
}

#main {
    width: 1fr;
    padding: 1 2;
}

#preview {
    width: 55;
    padding: 1;
    border-left: solid $primary-background;
}

Screen.compact #preview {
    display: none;
}

Screen.compact #sidebar {
    width: 19;
    padding: 0 1;
}

Screen.compact .form-actions Button {
    min-width: 9;
}

ModalScreen {
    align: center middle;
}

#modal-box {
    max-width: 86;
    height: auto;
    max-height: 100%;
    background: $panel;
    border: round $accent;
    padding: 1 2;
}

#modal-error {
    color: $error;
}

#preview-title {
    color: $text-muted;
    text-style: bold;
    margin-bottom: 1;
}

#preview-area {
    background: $surface;
    border: solid $primary-background;
    height: 1fr;
}

.section-heading {
    text-style: bold;
    color: $accent;
    margin-bottom: 1;
}

.hint {
    color: $text-muted;
    margin-bottom: 1;
}

DataTable {
    height: auto;
    max-height: 12;
    margin: 1 0;
}

/* In-panel list editors (allowed_hosts, allowed_origins, ...). Without
   a bound, TextArea defaults to 1fr and several of them in the same
   VerticalScroll fight each other into unusable thin strips. */
.list-area {
    height: 7;
    margin-bottom: 1;
}

.field-label {
    color: $text-muted;
    text-style: bold;
    margin-top: 1;
}

.form-row {
    layout: horizontal;
    height: auto;
    margin: 0 0 1 0;
}

.form-row Label {
    width: 16;
    padding: 1 1 0 0;
}

.form-row Input {
    width: 1fr;
}

.form-actions {
    layout: horizontal;
    height: auto;
    margin-top: 1;
}

.form-actions Button {
    margin-right: 1;
}

Switch {
    margin-right: 1;
}
"""


# ---------------------------------------------------------------------------
# Modals — forms for add/edit flows
# ---------------------------------------------------------------------------


class _FormModal(ModalScreen[dict[str, str] | None]):
    """Generic modal with a list of (label, key, initial) fields.

    Returns a dict of entered values on Save, or None on Cancel.
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("ctrl+s", "save", "Save"),
    ]

    def __init__(
        self,
        title: str,
        fields: list[tuple[str, str, str]],
        hint: str = "",
        existing: PVENodeDraft | SSHHostDraft | BMCDeviceDraft | None = None,
    ) -> None:
        super().__init__()
        self._title = title
        self._fields = fields
        self._hint = hint
        self._existing = existing

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="modal-box"):
            yield Static(self._title, classes="section-heading", markup=False)
            if self._hint:
                yield Static(self._hint, classes="hint")
            if self._literal():
                yield Static(
                    "This entry has a hidden inline credential. Leave the variable blank to retain it "
                    "for the same target, or enter a new variable name.",
                    classes="hint",
                )
            for label, key, initial in self._fields:
                with Horizontal(classes="form-row"):
                    yield Label(label + ":")
                    yield Input(value=initial, id=f"f-{key}")
            yield Static("", id="modal-error", markup=False)
            with Horizontal(classes="form-actions"):
                yield Button("Save", id="ok", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        first = self.query(Input).first()
        if first is not None:
            first.focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "ok":
            self.action_save()

    def action_save(self) -> None:
        out: dict[str, str] = {}
        for _label, key, _initial in self._fields:
            out[key] = self.query_one(f"#f-{key}", Input).value.strip()
        try:
            self._validate(out)
        except ConfigError as exc:
            error = self.query_one("#modal-error", Static)
            error.update(str(exc))
            error.scroll_visible()
            return
        self.dismiss(out)

    def _literal(self) -> str:
        if isinstance(self._existing, PVENodeDraft):
            return self._existing.token_secret_literal
        return self._existing.password_literal if self._existing else ""

    def _validate(self, fields: dict[str, str]) -> None:
        for key in ("name", "id", "host", "user", "token_id", "type"):
            if key in fields and not fields[key]:
                raise ConfigError(f"Enter a value for {key}.")
        _address(fields["host"], "host", port="port" not in fields)
        if "port" in fields:
            fields["port"] = _number(fields["port"] or "22", "SSH port", port=True)
            if fields["strict_host_key_checking"].lower() not in ("", "true", "false"):
                raise ConfigError("Strict host keys must be true, false or empty.")
        if "type" in fields:
            if fields["type"] not in ("hp_ilo", "ipmi", "idrac", "supermicro", "redfish"):
                raise ConfigError("Choose a supported BMC type.")
            BMCDevice(
                id=fields["id"], host=fields["host"], user=fields["user"], type=fields["type"],
                password="pending", jump_host=fields["jump_host"] or None,
                system_id=fields["system_id"] or None, verify_tls=_bool(fields["verify_tls"], "verify_tls"),
            )
        name = fields.get("password_env") or fields.get("token_secret_env")
        if name:
            if fields.get("key_file"):
                raise ConfigError("Choose either a key file or a password variable.")
            _env(name)
        elif not fields.get("key_file"):
            if not self._literal():
                raise ConfigError("Enter the name of the credential variable.")
            for key in ("name", "id", "type", "host", "user", "port", "token_id"):
                if key in fields and str(getattr(self._existing, key)) != fields[key]:
                    raise ConfigError("Target changed. Provide a credential variable for this target.")

    def action_cancel(self) -> None:
        self.dismiss(None)


# ---------------------------------------------------------------------------
# Section panels — each renders into the centre pane
# ---------------------------------------------------------------------------


class _ProxmoxPanel(Static):
    def __init__(self, draft: ConfigDraft, on_change: Callable[[], None]) -> None:
        super().__init__()
        self.draft = draft
        self.on_change = on_change

    def compose(self) -> ComposeResult:
        yield Static("Proxmox nodes", classes="section-heading")
        yield Static(
            "Enter one API address per Proxmox node. A CA bundle takes precedence over the TLS switch. "
            "Optional SSH inheritance uses the same host without the API port.",
            classes="hint",
        )
        with Horizontal(classes="form-row"):
            yield Label("verify_ssl:")
            yield Switch(value=self.draft.verify_ssl, id="pve-verify-ssl")
        with Horizontal(classes="form-row"):
            yield Label("CA bundle:")
            yield Input(
                value=self.draft.verify_ssl_ca,
                placeholder="copy of /etc/pve/pve-root-ca.pem (verifies the self-signed cert)",
                id="pve-verify-ca",
            )
        yield DataTable(id="pve-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(classes="form-actions"):
            yield Button("Add", id="pve-add", variant="primary")
            yield Button("Edit", id="pve-edit")
            yield Button("Delete", id="pve-delete", variant="error")

    def on_mount(self) -> None:
        table = self.query_one("#pve-table", DataTable)
        table.add_columns("name", "host", "token_id", "secret env")
        self._refresh_table()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "pve-verify-ssl":
            self.draft.verify_ssl = event.value
            self.on_change()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "pve-verify-ca":
            self.draft.verify_ssl_ca = event.value.strip()
            self.on_change()

    def _refresh_table(self) -> None:
        table = self.query_one("#pve-table", DataTable)
        table.clear()
        for n in self.draft.pve_nodes:
            table.add_row(
                n.name or "—",
                n.host or "—",
                n.token_id or "—",
                f"${{{n.token_secret_env}}}" if n.token_secret_env else "—",
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "pve-add":
            self._open_form(None)
        elif event.button.id == "pve-edit":
            idx = self._selected_row()
            if idx is not None:
                self._open_form(idx)
        elif event.button.id == "pve-delete":
            idx = self._selected_row()
            if idx is not None:
                del self.draft.pve_nodes[idx]
                self._refresh_table()
                self.on_change()

    def _selected_row(self) -> int | None:
        table = self.query_one("#pve-table", DataTable)
        if table.cursor_row is None or not self.draft.pve_nodes:
            return None
        idx = table.cursor_row
        if 0 <= idx < len(self.draft.pve_nodes):
            return idx
        return None

    def _open_form(self, idx: int | None) -> None:
        existing = self.draft.pve_nodes[idx] if idx is not None else PVENodeDraft()
        default_env = existing.token_secret_env or (
            f"PVE{len(self.draft.pve_nodes) + 1}_TOKEN_SECRET" if idx is None else ""
        )
        modal = _FormModal(
            existing=existing,
            title="Proxmox node" if idx is None else f"Edit {existing.name or 'node'}",
            hint=(
                "host: LAN IP of the node (e.g. 10.0.0.1). token_id: the "
                "Proxmox API token ID in user@realm!tokenname shape. The "
                "secret stays in .env. Enter its variable name here."
            ),
            fields=[
                ("name", "name", existing.name),
                ("host", "host", existing.host),
                ("token id", "token_id", existing.token_id or "root@pam!beaconmcp"),
                ("secret env", "token_secret_env", default_env),
            ],
        )

        def after(result: dict[str, str] | None) -> None:
            if result is None:
                return
            entry = PVENodeDraft(
                name=result["name"],
                host=result["host"],
                token_id=result["token_id"],
                token_secret_env=result["token_secret_env"],
                token_secret_literal="" if result["token_secret_env"] else existing.token_secret_literal,
            )
            if idx is None:
                self.draft.pve_nodes.append(entry)
            else:
                self.draft.pve_nodes[idx] = entry
            self._refresh_table()
            self.on_change()

        self.app.push_screen(modal, after)


class _SSHPanel(Static):
    def __init__(self, draft: ConfigDraft, on_change: Callable[[], None]) -> None:
        super().__init__()
        self.draft = draft
        self.on_change = on_change

    def compose(self) -> ComposeResult:
        yield Static("SSH capability", classes="section-heading")
        yield Static(
            "Enable inheritance to reach Proxmox nodes using one SSH account. "
            "Explicit hosts take precedence.",
            classes="hint",
        )

        ssh = self.draft.ssh
        with Horizontal(classes="form-row"):
            yield Label("Enable SSH:")
            yield Switch(value=ssh.enabled, id="ssh-enabled")
        with Horizontal(classes="form-row"):
            yield Label("vmid_to_ip:")
            yield Input(
                value=ssh.vmid_to_ip,
                placeholder="e.g. 192.168.1.{id} (leave empty to disable)",
                id="ssh-vmid",
            )
        with Horizontal(classes="form-row"):
            yield Label("Inherit PVE nodes:")
            yield Switch(value=ssh.inherit_proxmox_nodes, id="ssh-inherit")

        yield Static("Host-key verification", classes="section-heading")
        yield Static(
            "Default: trust a new host on first contact and pin its key "
            "(refused if it changes later). Point known_hosts at an OpenSSH "
            "file to pin keys yourself; strict = true uses ~/.ssh/known_hosts, "
            "false accepts any key. Hosts can override per-entry in their form.",
            classes="hint",
        )
        with Horizontal(classes="form-row"):
            yield Label("known_hosts:")
            yield Input(
                value=ssh.known_hosts,
                placeholder="/etc/beaconmcp/known_hosts (empty uses strict setting)",
                id="ssh-known-hosts",
            )
        with Horizontal(classes="form-row"):
            yield Label("Strict host keys:")
            yield Input(
                value=ssh.strict_host_key_checking,
                placeholder="empty = pin on first use, true, or false (accept any)",
                id="ssh-strict",
            )

        yield Static("Default credentials", classes="section-heading")
        if ssh.defaults.password_literal:
            yield Static("A hidden inline password is retained for existing SSH targets.", classes="hint")
        yield Static(
            "Used for inherited Proxmox entries. Provide exactly one of "
            "key_file OR password (env var name).",
            classes="hint",
        )
        with Horizontal(classes="form-row"):
            yield Label("Default user:")
            yield Input(value=ssh.defaults.user, id="ssh-def-user")
        with Horizontal(classes="form-row"):
            yield Label("Default port:")
            yield Input(value=str(ssh.defaults.port), id="ssh-def-port")
        with Horizontal(classes="form-row"):
            yield Label("Key file:")
            yield Input(
                value=ssh.defaults.key_file,
                placeholder="~/.ssh/beaconmcp",
                id="ssh-def-key",
            )
        with Horizontal(classes="form-row"):
            yield Label("Password env:")
            yield Input(
                value=ssh.defaults.password_env,
                placeholder="(only if no key_file)",
                id="ssh-def-pw",
            )

        yield Static("Explicit hosts", classes="section-heading")
        yield Static(
            "Include remote hosts and SSH account overrides for individual nodes.",
            classes="hint",
        )
        yield DataTable(id="ssh-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(classes="form-actions"):
            yield Button("Add host", id="ssh-add", variant="primary")
            yield Button("Edit", id="ssh-edit")
            yield Button("Delete", id="ssh-delete", variant="error")

    def on_mount(self) -> None:
        table = self.query_one("#ssh-table", DataTable)
        table.add_columns("name", "host", "user", "auth")
        self._refresh_table()

    def _refresh_table(self) -> None:
        table = self.query_one("#ssh-table", DataTable)
        table.clear()
        for h in self.draft.ssh.hosts:
            auth = h.key_file or (f"${{{h.password_env}}}" if h.password_env else "—")
            table.add_row(h.name or "—", h.host or "—", h.user or "—", auth)

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "ssh-enabled":
            self.draft.ssh.enabled = event.value
        elif event.switch.id == "ssh-inherit":
            self.draft.ssh.inherit_proxmox_nodes = event.value
        self.on_change()

    def on_input_changed(self, event: Input.Changed) -> None:
        ssh = self.draft.ssh
        if event.input.id == "ssh-vmid":
            ssh.vmid_to_ip = event.value.strip()
        elif event.input.id == "ssh-known-hosts":
            ssh.known_hosts = event.value.strip()
        elif event.input.id == "ssh-strict":
            ssh.strict_host_key_checking = event.value.strip().lower()
        elif event.input.id == "ssh-def-user":
            ssh.defaults.user = event.value.strip()
        elif event.input.id == "ssh-def-port":
            ssh.defaults.port = _edit_port(event.value.strip() or "22")
        elif event.input.id == "ssh-def-key":
            ssh.defaults.key_file = event.value.strip()
        elif event.input.id == "ssh-def-pw":
            ssh.defaults.password_env = event.value.strip()
        self.on_change()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ssh-add":
            self._open_form(None)
        elif event.button.id == "ssh-edit":
            idx = self._selected_row()
            if idx is not None:
                self._open_form(idx)
        elif event.button.id == "ssh-delete":
            idx = self._selected_row()
            if idx is not None:
                del self.draft.ssh.hosts[idx]
                self._refresh_table()
                self.on_change()

    def _selected_row(self) -> int | None:
        table = self.query_one("#ssh-table", DataTable)
        if table.cursor_row is None or not self.draft.ssh.hosts:
            return None
        idx = table.cursor_row
        if 0 <= idx < len(self.draft.ssh.hosts):
            return idx
        return None

    def _open_form(self, idx: int | None) -> None:
        existing = self.draft.ssh.hosts[idx] if idx is not None else SSHHostDraft()
        modal = _FormModal(
            existing=existing,
            title="SSH host" if idx is None else f"Edit {existing.name or 'host'}",
            hint=(
                "Provide one key file or one password variable. "
                "Leave port empty for 22. known_hosts / strict host keys "
                "(true/false) are optional overrides of the global SSH "
                "settings; leave empty to inherit."
            ),
            fields=[
                ("name", "name", existing.name),
                ("host", "host", existing.host),
                ("user", "user", existing.user),
                ("port", "port", str(existing.port) if existing.port and existing.port != 22 else ""),
                ("key_file", "key_file", existing.key_file),
                ("password env", "password_env", existing.password_env),
                ("known_hosts", "known_hosts", existing.known_hosts),
                (
                    "strict host keys",
                    "strict_host_key_checking",
                    existing.strict_host_key_checking,
                ),
            ],
        )

        def after(result: dict[str, str] | None) -> None:
            if result is None:
                return
            port = result["port"]
            key = result["key_file"]
            pw = result["password_env"]
            strict = result["strict_host_key_checking"].strip().lower()
            entry = SSHHostDraft(
                name=result["name"],
                host=result["host"],
                user=result["user"],
                port=port if _ENV_REF.fullmatch(port) else int(port),
                key_file=key,
                password_env=pw,
                password_literal="" if pw or key else existing.password_literal,
                known_hosts=result["known_hosts"].strip(),
                strict_host_key_checking=strict,
            )
            if idx is None:
                self.draft.ssh.hosts.append(entry)
            else:
                self.draft.ssh.hosts[idx] = entry
            self._refresh_table()
            self.on_change()

        self.app.push_screen(modal, after)


class _BMCPanel(Static):
    def __init__(self, draft: ConfigDraft, on_change: Callable[[], None]) -> None:
        super().__init__()
        self.draft = draft
        self.on_change = on_change

    def compose(self) -> ComposeResult:
        yield Static("BMC devices", classes="section-heading")
        yield Static(
            "Choose a controller and its connection settings. SSH tunnels are available only for HP iLO.",
            classes="hint",
        )
        yield DataTable(id="bmc-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(classes="form-actions"):
            yield Button("Add", id="bmc-add", variant="primary")
            yield Button("Edit", id="bmc-edit")
            yield Button("Delete", id="bmc-delete", variant="error")

    def on_mount(self) -> None:
        table = self.query_one("#bmc-table", DataTable)
        table.add_columns("id", "type", "host", "TLS", "system ID", "jump host")
        self._refresh_table()

    def _refresh_table(self) -> None:
        table = self.query_one("#bmc-table", DataTable)
        table.clear()
        for d in self.draft.bmc_devices:
            tls = "n/a" if d.type == "ipmi" else ("verified" if d.verify_tls else "off")
            table.add_row(d.id or "—", d.type, d.host or "—", tls, d.system_id or "—", d.jump_host or "—")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "bmc-add":
            self._open_form(None)
        elif event.button.id == "bmc-edit":
            idx = self._selected_row()
            if idx is not None:
                self._open_form(idx)
        elif event.button.id == "bmc-delete":
            idx = self._selected_row()
            if idx is not None:
                del self.draft.bmc_devices[idx]
                self._refresh_table()
                self.on_change()

    def _selected_row(self) -> int | None:
        table = self.query_one("#bmc-table", DataTable)
        if table.cursor_row is None or not self.draft.bmc_devices:
            return None
        idx = table.cursor_row
        if 0 <= idx < len(self.draft.bmc_devices):
            return idx
        return None

    def _open_form(self, idx: int | None) -> None:
        existing = self.draft.bmc_devices[idx] if idx is not None else BMCDeviceDraft()
        default_env = existing.password_env or (
            f"BMC{len(self.draft.bmc_devices) + 1}_PASSWORD" if idx is None else ""
        )
        modal = _FormModal(
            existing=existing,
            title="BMC device" if idx is None else f"Edit {existing.id or 'device'}",
            hint=(
                "Choose hp_ilo, ipmi, idrac, supermicro or redfish. TLS verification applies to HTTPS. "
                "Set the exact system ID for a multi-system Redfish, iDRAC or Supermicro controller. "
                "For iLO, enter the SSH host name to tunnel through."
            ),
            fields=[
                ("id", "id", existing.id),
                ("type", "type", existing.type),
                ("host", "host", existing.host),
                ("user", "user", existing.user or "Administrator"),
                ("password env", "password_env", default_env),
                ("verify TLS", "verify_tls", str(existing.verify_tls).lower()),
                ("system ID", "system_id", existing.system_id),
                ("jump_host", "jump_host", existing.jump_host),
            ],
        )

        def after(result: dict[str, str] | None) -> None:
            if result is None:
                return
            entry = BMCDeviceDraft(
                id=result["id"],
                type=result["type"] or "hp_ilo",
                host=result["host"],
                user=result["user"],
                password_env=result["password_env"],
                password_literal="" if result["password_env"] else existing.password_literal,
                system_id=result["system_id"],
                verify_tls=_bool(result["verify_tls"], "verify_tls"),
                jump_host=result["jump_host"],
            )
            if idx is None:
                self.draft.bmc_devices.append(entry)
            else:
                self.draft.bmc_devices[idx] = entry
            self._refresh_table()
            self.on_change()

        self.app.push_screen(modal, after)


class _ServerPanel(Static):
    def __init__(self, draft: ConfigDraft, on_change: Callable[[], None]) -> None:
        super().__init__()
        self.draft = draft
        self.on_change = on_change

    def compose(self) -> ComposeResult:
        yield Static("Server", classes="section-heading")
        yield Static(
            "Bind address/port, DNS-rebinding allowlist + CORS origins. "
            "One entry per line for the list fields. trusted_proxies accepts "
            "IPs/CIDRs and the token 'cloudflare'.",
            classes="hint",
        )
        srv = self.draft.server
        with Horizontal(classes="form-row"):
            yield Label("host:")
            yield Input(value=srv.host, id="srv-host", placeholder="127.0.0.1")
        with Horizontal(classes="form-row"):
            yield Label("port:")
            yield Input(value=str(srv.port), id="srv-port", placeholder="8420")
        yield Static("allowed_hosts (one per line)", classes="field-label")
        yield TextArea(
            "\n".join(srv.allowed_hosts),
            id="srv-hosts",
            show_line_numbers=False,
            classes="list-area",
        )
        yield Static("allowed_origins (one per line)", classes="field-label")
        yield TextArea(
            "\n".join(srv.allowed_origins),
            id="srv-origins",
            show_line_numbers=False,
            classes="list-area",
        )
        yield Static("trusted_proxies (one per line)", classes="field-label")
        yield TextArea(
            "\n".join(srv.trusted_proxies),
            id="srv-trusted-proxies",
            show_line_numbers=False,
            classes="list-area",
        )
        yield Static(
            "Dashboard session key variable. Blank uses the existing key or BEACONMCP_SESSION_KEY.",
            classes="field-label",
        )
        yield Input(
            value=srv.session_key_env,
            id="srv-sessionkey",
            placeholder="BEACONMCP_SESSION_KEY",
        )
        with Horizontal(classes="form-row"):
            yield Label("Dynamic reg:")
            yield Switch(
                value=srv.allow_dynamic_registration, id="srv-dynreg"
            )
        yield Static(
            "Dynamic registration lets clients without a pre-provisioned "
            "client_id (notably ChatGPT) self-register via a dashboard-minted "
            "slug. Off by default.",
            classes="hint",
        )
        yield Static(
            "Client registry. The service must be able to replace files in this directory.",
            classes="field-label",
        )
        yield Input(value=srv.clients_file, id="srv-clients", placeholder="/opt/beaconmcp/clients.json")
        yield Static(
            "tokens_db stores named API tokens across "
            "restarts. Empty = tokens.db beside clients_file.",
            classes="field-label",
        )
        yield Input(
            value=srv.tokens_db,
            id="srv-tokens-db",
            placeholder="/opt/beaconmcp/tokens.db",
        )
        yield Static(
            "Audit log. Leave blank for /opt/beaconmcp/audit.log or use '-' for stderr only.",
            classes="field-label",
        )
        yield Input(
            value=srv.audit_log,
            id="srv-audit-log",
            placeholder="/opt/beaconmcp/audit.log",
        )
        yield Static(
            "Named API token lifetime in seconds. Leave blank for 30 days. "
            "Use 0 for tokens that only expire upon revocation. Internal "
            "session bearers stay 24 h.",
            classes="field-label",
        )
        yield Input(
            value=srv.named_token_ttl,
            id="srv-named-ttl",
            placeholder="2592000",
        )
        yield Static(
            "OAuth refresh token idle lifetime in seconds. Automatic sign-in lasts up to "
            "24 hours. Choose 1 to 86400 seconds or leave blank for 24 hours.",
            classes="field-label",
        )
        yield Input(
            value=srv.invalid_refresh or srv.refresh_token_ttl,
            id="srv-refresh-ttl",
            placeholder="86400",
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        srv = self.draft.server
        if event.input.id == "srv-host":
            srv.host = event.value.strip()
        elif event.input.id == "srv-port":
            srv.port = _edit_port(event.value.strip())
        elif event.input.id == "srv-sessionkey":
            srv.session_key_env = event.value.strip()
        elif event.input.id == "srv-clients":
            srv.clients_file = event.value.strip()
        elif event.input.id == "srv-tokens-db":
            srv.tokens_db = event.value.strip()
        elif event.input.id == "srv-audit-log":
            srv.audit_log = event.value.strip()
        elif event.input.id == "srv-named-ttl":
            srv.named_token_ttl = event.value.strip()
        elif event.input.id == "srv-refresh-ttl":
            raw = event.value.strip()
            try:
                valid = not raw or _ENV_REF.fullmatch(raw) or 0 < _integer(raw, "refresh_token_ttl") <= MAX_REFRESH_TOKEN_TTL
            except ConfigError:
                valid = False
            srv.refresh_token_ttl = raw if valid else ""
            srv.invalid_refresh = "" if valid else raw
        self.on_change()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "srv-dynreg":
            self.draft.server.allow_dynamic_registration = event.value
            self.on_change()

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        lines = [line.strip() for line in event.text_area.text.splitlines() if line.strip()]
        if event.text_area.id == "srv-hosts":
            self.draft.server.allowed_hosts = lines
        elif event.text_area.id == "srv-origins":
            self.draft.server.allowed_origins = lines
        elif event.text_area.id == "srv-trusted-proxies":
            self.draft.server.trusted_proxies = lines
        self.on_change()


class _DashboardPanel(Static):
    def __init__(self, draft: ConfigDraft, on_change: Callable[[], None]) -> None:
        super().__init__()
        self.draft = draft
        self.on_change = on_change

    def compose(self) -> ComposeResult:
        yield Static("Dashboard", classes="section-heading")
        yield Static(
            "The dashboard works without Gemini. Chat requires a Gemini API key and local MCP mode. "
            "An exported GEMINI_API_KEY takes precedence over this form.",
            classes="hint",
        )
        dash = self.draft.dashboard
        with Horizontal(classes="form-row"):
            yield Label("Enabled:")
            yield Switch(value=dash.enabled, id="dash-enabled")
        yield Static("Gemini API key env (${VAR} name)")
        yield Input(
            value=dash.gemini_api_key_env,
            id="dash-gemini",
            placeholder="Optional variable name, such as GEMINI_API_KEY",
        )
        with Horizontal(classes="form-row"):
            yield Label("Public URL:")
            yield Input(
                value=dash.public_url,
                id="dash-url",
                placeholder="https://beacon.example.com",
            )
        with Horizontal(classes="form-row"):
            yield Label("MCP mode:")
            yield Input(
                value=dash.mcp_mode,
                id="dash-mode",
                placeholder="local (remote chat is unsupported)",
            )
        yield Static(
            "Gemini chat spending caps in USD. Set a limit to 0 to disable that cap.",
            classes="hint",
        )
        with Horizontal(classes="form-row"):
            yield Label("5h limit $:")
            yield Input(
                value=str(dash.limit_5h_usd),
                id="dash-5h",
                placeholder="2.0",
            )
        with Horizontal(classes="form-row"):
            yield Label("Weekly limit $:")
            yield Input(
                value=str(dash.limit_week_usd),
                id="dash-week",
                placeholder="10.0",
            )

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "dash-enabled":
            self.draft.dashboard.enabled = event.value
            self.on_change()

    def on_input_changed(self, event: Input.Changed) -> None:
        dash = self.draft.dashboard
        if event.input.id == "dash-gemini":
            dash.gemini_api_key_env = event.value.strip()
        elif event.input.id == "dash-url":
            dash.public_url = event.value.strip()
        elif event.input.id == "dash-mode":
            dash.mcp_mode = _mode(event.value.strip())
        elif event.input.id in ("dash-5h", "dash-week"):
            try:
                val = _budget(event.value, "limit")
            except ConfigError:
                val = event.value.strip()
            if event.input.id == "dash-5h":
                dash.limit_5h_usd = val
            else:
                dash.limit_week_usd = val
        self.on_change()


def _save_error(exc: Exception) -> str:
    if isinstance(exc, ConfigError):
        return str(exc)
    if isinstance(exc, ValueError):
        return "Check for changed or invalid files and reopen the editor."
    return f"Check file access, storage and permissions ({type(exc).__name__})."


class _SavePanel(Static):
    def __init__(
        self,
        draft: ConfigDraft,
        yaml_path: Path,
        env_path: Path,
        on_save: Callable[[Path, Path], None],
    ) -> None:
        super().__init__()
        self.draft = draft
        self.yaml_path = yaml_path
        self.env_path = env_path
        self.on_save = on_save

    def compose(self) -> ComposeResult:
        yield Static("Review & save", classes="section-heading")
        yield Static(
            f"YAML will be written to: {self.yaml_path}\n"
            f".env will be extended at: {self.env_path}",
            classes="hint", markup=False,
        )
        yield Static(
            "Existing YAML is backed up privately before replacement. Structural edits can reformat comments. "
            "A new dashboard gets a random session key only when both files are new and no key is set. "
            "For an existing service, keep the original key.",
            classes="hint",
        )
        if self.env_path != self.yaml_path.parent / ".env":
            yield Static("Export variables from the custom environment file before running the CLI.", classes="hint")
        yield Static("Environment variables", classes="section-heading")
        try:
            refs = self.draft.referenced_env_vars()
        except ConfigError as exc:
            yield Static(str(exc), markup=False)
        else:
            yield Static("\n".join(f"  - {n}" for n in refs) if refs else "(none)")
        with Horizontal(classes="form-actions"):
            yield Button("Save config", id="save", variant="primary")
            yield Button("Close", id="cancel")
        yield Static("", id="save-status", classes="hint", markup=False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.app.exit()
        elif event.button.id == "save":
            try:
                self.on_save(self.yaml_path, self.env_path)
                self.query_one("#save-status", Static).update(
                    f"Saved. Complete the empty entries in {self.env_path}, then run\n"
                    f"beaconmcp check-startup --config {shlex.quote(str(self.yaml_path))}"
                )
            except Exception as exc:  # noqa: BLE001
                self.query_one("#save-status", Static).update(
                    f"Save failed. {_save_error(exc)}"
                )


# ---------------------------------------------------------------------------
# Main app
# ---------------------------------------------------------------------------


class ConfigWizardApp(App[None]):
    CSS = CSS
    TITLE = "BeaconMCP configuration"
    SUB_TITLE = "beaconmcp init"

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("ctrl+s", "quick_save", "Save"),
    ]

    def __init__(
        self,
        yaml_path: Path,
        env_path: Path,
        draft: ConfigDraft | None = None,
    ) -> None:
        super().__init__()
        self.draft = draft if draft is not None else ConfigDraft()
        self.yaml_path = yaml_path
        self.env_path = env_path
        self._expected_yaml = self.draft._source_text
        if self._expected_yaml is None:
            self._expected_yaml = _existing_text(yaml_path)
        self._current_section = "proxmox"

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with Horizontal(id="body"):
            with Vertical(id="sidebar"):
                yield Static("Sections", classes="section-heading")
                yield ListView(
                    *[ListItem(Label(label), id=f"sect-{key}") for key, label in SECTIONS],
                    id="sections",
                )
                yield Static("", classes="hint")
                yield Static(
                    "Tip: arrow keys to move, enter to open a section, "
                    "tab to jump between panes.",
                    classes="hint",
                )
            with VerticalScroll(id="main"):
                yield Static("Select a section on the left.", id="main-content")
            with Vertical(id="preview"):
                yield Static("YAML preview · sensitive fields hidden", id="preview-title")
                yield TextArea("", id="preview-area", read_only=True, show_line_numbers=False)
        yield Footer()

    def on_mount(self) -> None:
        lv = self.query_one("#sections", ListView)
        lv.focus()
        self._show_section("proxmox")
        self._refresh_preview()

    def on_resize(self, event) -> None:
        self.screen.set_class(event.size.width < 120, "compact")

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        item_id = event.item.id or ""
        if not item_id.startswith("sect-"):
            return
        self._show_section(item_id[len("sect-"):])

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        # Highlight on arrow keys also swaps the panel, so the user doesn't
        # have to press enter to preview each section.
        if event.item is None:
            return
        item_id = event.item.id or ""
        if item_id.startswith("sect-"):
            self._show_section(item_id[len("sect-"):])

    def _show_section(self, key: str) -> None:
        self._current_section = key
        container = self.query_one("#main", VerticalScroll)
        container.remove_children()
        panel: Static
        if key == "proxmox":
            panel = _ProxmoxPanel(self.draft, self._refresh_preview)
        elif key == "ssh":
            panel = _SSHPanel(self.draft, self._refresh_preview)
        elif key == "bmc":
            panel = _BMCPanel(self.draft, self._refresh_preview)
        elif key == "server":
            panel = _ServerPanel(self.draft, self._refresh_preview)
        elif key == "dashboard":
            panel = _DashboardPanel(self.draft, self._refresh_preview)
        elif key == "preview":
            panel = TextArea(self._preview(), id="review-area", read_only=True, show_line_numbers=False)
        elif key == "save":
            panel = _SavePanel(
                self.draft, self.yaml_path, self.env_path, self._write_files
            )
        else:
            panel = Static("Unknown section.")
        container.mount(panel)

    def _preview(self) -> str:
        try:
            return preview_yaml(self.draft)
        except ConfigError as exc:
            return f"Cannot preview this change. {exc}"

    def _refresh_preview(self) -> None:
        self.query_one("#preview-area", TextArea).text = self._preview()

    def action_quick_save(self) -> None:
        # Triggered by Ctrl+S anywhere in the app. Doesn't exit — user can
        # keep editing. Status gets reflected on the save panel if open.
        try:
            self._write_files(self.yaml_path, self.env_path)
        except Exception as exc:  # noqa: BLE001
            self.notify(f"Save failed. {_save_error(exc)}", severity="error")
        else:
            self.notify("Saved. Complete any missing variables and run check-startup before serving.")

    def _write_files(self, yaml_path: Path, env_path: Path) -> None:
        _distinct_paths({"configuration": yaml_path, "environment": env_path})
        rendered = render_yaml(self.draft)
        document = parse_config_yaml(rendered)
        cfg = _validate_for_save(document, yaml_path, env_path)
        dashboard = cfg.features.dashboard.enabled
        names = _references(document, dashboard)
        baseline = parse_config_yaml(_render_draft(self.draft))
        save_paths = (yaml_path, env_path) if names else (yaml_path,)
        with _save_locks(*save_paths):
            if _existing_text(yaml_path) != self._expected_yaml:
                raise ConfigError("Configuration changed on disk. Reopen it before saving.")
            if rendered != self._expected_yaml:
                _backup_existing(yaml_path, expected=self._expected_yaml)
            change = _merge_env_placeholders(
                env_path, names, generate_session_key=dashboard and self._expected_yaml is None,
            )
            try:
                if rendered != self._expected_yaml:
                    _atomic_private_write(
                        yaml_path, rendered.encode("utf-8"), preserve_mode=True,
                        expected=self._expected_yaml,
                    )
            except BaseException:
                if change is not None:
                    try:
                        change.rollback()
                    except (OSError, ValueError, ConfigError):
                        raise ConfigError(
                            "YAML save failed. Check the environment file before retrying. "
                            "It changed or could not be restored."
                        ) from None
                raise
        self._expected_yaml = rendered
        self.draft._source_text = rendered
        self.draft._baseline = baseline


def _validate_for_save(document: dict, path: Path, env: Path) -> Config:
    from .dashboard.db import db_path

    def pending(value: Any, key: str = "") -> Any:
        # credentials may still be empty placeholders until the operator supplies them
        if key in _SECRETS and isinstance(value, str) and _ENV_REF.fullmatch(value):
            return "pending"
        if isinstance(value, dict):
            return {k: pending(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [pending(item) for item in value]
        return value

    resolved = _resolve_env_refs(pending(document), path=path)
    cfg = Config._build(resolved, source_path=path).effective()
    files = {
        "environment": env,
        "server.clients_file": cfg.server.clients_file,
        "server.tokens_db": cfg.server.tokens_db,
        "BEACONMCP_DASHBOARD_DB": db_path(),
    }
    if cfg.server.audit_log != "-":
        files["server.audit_log"] = Path(cfg.server.audit_log).expanduser()
    _distinct_paths(files)
    return cfg


@contextmanager
def _save_locks(*paths: Path):
    import fcntl

    with ExitStack() as cleanup:
        parents = {
            _save_target(path)[0].parent if path.is_symlink() else path.resolve().parent
            for path in paths
        }
        for parent in sorted(parents):
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            cleanup.callback(os.close, directory)
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ConfigError("Another editor is saving. Wait and retry.") from None
        yield


def _save_target(path: Path) -> tuple[Path, os.stat_result | None]:
    path = path.absolute()
    try:
        entry = path.lstat()
    except FileNotFoundError:
        entry = None
    alias = entry if entry is not None and stat.S_ISLNK(entry.st_mode) else None
    if alias is not None and os.geteuid() == 0:
        # Never acquire a new privileged write target through a symlink in
        # an untrusted directory. An operator can provide the intended real
        # path explicitly when running the wizard as root.
        if alias.st_uid != 0 or any(
            p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in path.parents
        ):
            raise PermissionError("privileged symlink save: specify the real configuration path")
    target = (path.resolve(strict=True) if alias is not None
              else path.parent.resolve(strict=True) / path.name)
    if alias is not None and os.geteuid() == 0:
        direct = Path(os.path.abspath(path.parent / os.readlink(path)))
        if direct != target:
            raise PermissionError("privileged chained symlink save: specify the real configuration path")
        if any(p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in target.parents):
            raise PermissionError("privileged symlink target is not in a trusted directory")
    return target, alias


def _fingerprint(info: os.stat_result | None) -> tuple | None:
    if info is None:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_gid)


def _existing_text(path: Path) -> str | None:
    try:
        target, _ = _save_target(path)
        fd = os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConfigError("Expected a regular configuration file.")
        return stream.read().decode("utf-8")


def _atomic_private_write(
    path: Path, data: bytes, *, preserve_mode: bool = False, expected: Any = _MISSING,
    retain_group_read: bool = False,
) -> None:
    """Replace a regular file, retaining the owner's access policy for YAML.

    Resolve an existing symlink rather than replace the link itself. New
    files and backups stay private. Existing service files can retain group read.
    """
    path = path.absolute()
    target, alias = _save_target(path)
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = f".{target.name}.{secrets.token_hex(16)}"
    temporary_created = False
    try:
        def current() -> os.stat_result | None:
            try:
                return os.stat(target.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                return None

        previous = current()
        if previous is not None and not stat.S_ISREG(previous.st_mode):
            raise ValueError("configuration target must be a regular file")
        if retain_group_read and previous is not None and stat.S_IMODE(previous.st_mode) == 0o640:
            preserve_mode = True
        acl = None
        actual = None
        if previous is not None and (expected is not _MISSING or preserve_mode):
            fd = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
            with os.fdopen(fd, "r", encoding="utf-8", newline="") as old:
                opened = os.fstat(old.fileno())
                if (opened.st_dev, opened.st_ino) != (previous.st_dev, previous.st_ino):
                    raise ValueError("configuration changed on disk; reopen it before saving")
                if expected is not _MISSING:
                    actual = old.read()
                if preserve_mode and hasattr(os, "getxattr"):
                    # Plain mode bits can represent an ACL's mask rather
                    # than the owning group's permissions. Preserve a Linux
                    # POSIX ACL, or fail before replacing the old file.
                    try:
                        acl = os.getxattr(old.fileno(), "system.posix_acl_access")
                    except OSError as exc:
                        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
                            raise
        if expected is not _MISSING and actual != expected:
            raise ValueError("configuration changed on disk; reopen it before saving")
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=directory)
        temporary_created = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            if previous is not None:
                owned = os.fstat(stream.fileno())
                if (owned.st_uid, owned.st_gid) != (previous.st_uid, previous.st_gid):
                    # If preserving a service account's ownership fails,
                    # abort the save rather than make its config unreadable.
                    os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
                if preserve_mode:
                    os.fchmod(stream.fileno(), stat.S_IMODE(previous.st_mode) & 0o777)
                    if acl is not None:
                        os.setxattr(stream.fileno(), "system.posix_acl_access", acl)
                    elif hasattr(os, "removexattr"):
                        # Discard an inherited directory ACL when the
                        # original file had none.
                        try:
                            os.removexattr(stream.fileno(), "system.posix_acl_access")
                        except OSError as exc:
                            if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
                                raise
            os.fsync(stream.fileno())
        if (path.resolve(strict=alias is not None) != target
                or _fingerprint(current()) != _fingerprint(previous)
                or (os.fstat(directory).st_dev, os.fstat(directory).st_ino)
                != (target.parent.stat().st_dev, target.parent.stat().st_ino)):
            raise ValueError("configuration changed on disk; reopen it before saving")
        if alias is not None and _fingerprint(path.lstat()) != _fingerprint(alias):
            raise ValueError("configuration symlink changed on disk; reopen it before saving")
        os.replace(name, target.name, src_dir_fd=directory, dst_dir_fd=directory)
        temporary_created = False
    finally:
        try:
            if temporary_created:
                os.unlink(name, dir_fd=directory)
        finally:
            os.close(directory)


def _backup_existing(path: Path, *, expected: Any = _MISSING) -> None:
    """Back up existing bytes privately and fail the save if backup fails."""
    if expected is None or not path.exists():
        return
    previous = path.read_bytes() if expected is _MISSING else expected.encode("utf-8")
    fd, backup = tempfile.mkstemp(prefix=f"{path.name}.bak.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(previous)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(backup)
        raise


@dataclass(frozen=True)
class _EnvironmentChange:
    path: Path
    old: str | None = field(repr=False)
    written: str = field(repr=False)
    identity: os.stat_result

    def rollback(self) -> None:
        if _existing_text(self.path) != self.written or _fingerprint(self.path.stat()) != _fingerprint(self.identity):
            raise ConfigError("The environment file changed.")
        if self.old is None:
            if self.path.is_symlink():
                raise ConfigError("The environment file changed.")
            self.path.unlink()
        else:
            _atomic_private_write(
                self.path, self.old.encode("utf-8"), expected=self.written, retain_group_read=True,
            )


def _merge_env_placeholders(
    env_path: Path, names: list[str], *, generate_session_key: bool = False,
) -> _EnvironmentChange | None:
    from dotenv.parser import parse_stream

    if not names:
        return None
    old = _existing_text(env_path)
    existing = set()
    for binding in parse_stream(io.StringIO(old or "")):
        if binding.error:
            raise ConfigError(f"Invalid environment file near line {binding.original.line}.")
        if binding.key:
            existing.add(binding.key)
    entries = []
    for name in dict.fromkeys(names):
        _env(name)
        if name in existing:
            continue
        value = ""
        if name == "BEACONMCP_SESSION_KEY" and generate_session_key and old is None and name not in os.environ:
            value = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        entries.append(f"{name}={value}\n")
    if not entries:
        return None
    current = old or ""
    if current and not current.endswith("\n"):
        current += "\n"
    current += "\n# fill missing values before starting BeaconMCP\n" + "".join(entries)
    env_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _atomic_private_write(env_path, current.encode("utf-8"), expected=old, retain_group_read=True)
    return _EnvironmentChange(env_path, old, current, env_path.stat())


def run_wizard(
    yaml_path: Path | None = None,
    env_path: Path | None = None,
    *,
    start_blank: bool = False,
) -> int:
    if _WIZARD_IMPORT_ERROR is not None:
        print(
            "The editor requires Textual. From a reviewed checkout run\n"
            "  python -m pip install -c constraints.txt '.[wizard]'",
            file=sys.stderr,
        )
        return 1

    yaml_path = yaml_path or Path(os.environ.get("BEACONMCP_CONFIG", "beaconmcp.yaml"))
    env_path = env_path or yaml_path.parent / ".env"

    draft: ConfigDraft | None = None
    try:
        if yaml_path.exists() and not start_blank:
            draft = load_yaml_into_draft(yaml_path)
        app = ConfigWizardApp(yaml_path=yaml_path, env_path=env_path, draft=draft)
    except (ConfigError, OSError, UnicodeError, ValueError, TypeError) as exc:
        problem = str(exc) if isinstance(exc, ConfigError) else type(exc).__name__
        print(
            f"ERROR: Cannot edit {yaml_path}. {problem}\n"
            "No files changed. Check the path, permissions and YAML before retrying.",
            file=sys.stderr,
        )
        return 1

    app.run()
    return 0
