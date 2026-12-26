"""Configuration loader for BeaconMCP.

Loads a YAML config file (``beaconmcp.yaml``) that describes the
infrastructure topology: Proxmox nodes, BMC devices (HP iLO / IPMI / ...),
SSH credentials, server settings, and feature toggles. Secrets are kept
out of the YAML by referencing environment variables with
``${VAR_NAME}`` placeholders that are resolved at load time.

A legacy path is preserved: if no YAML is found but ``PVE1_HOST`` is set
in the environment, the loader synthesizes an equivalent structure from
the old ``PVE*_``, ``ILO_``, and ``SSH_`` variables and emits a
``DeprecationWarning``. The legacy path is removed in 2.1.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
import re
import sys
import warnings
from collections.abc import Collection
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit

import yaml

from .access import ROLES, AccessPolicy

_logger = logging.getLogger("beaconmcp.config")

# Upper bound for ``server.refresh_token_ttl``: an OAuth sign-in never
# outlives 24 h (``auth.TokenStore.SESSION_LIFETIME``), so a longer refresh
# token would be a lie. Kept here, not imported, so the loader stays free of
# the auth module.
MAX_REFRESH_TOKEN_TTL = 3600 * 24
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
DEFAULT_ALLOWED_ORIGINS = ("https://claude.ai", "https://chat.openai.com", "https://gemini.google.com")


# --- Dataclasses -----------------------------------------------------------


@dataclass
class PVENode:
    name: str
    host: str
    token_id: str
    token_secret: str


def is_redfish_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and value not in (".", "..")
        and re.fullmatch(r"[a-zA-Z0-9._~:@!$&'()*+,=-]+", value) is not None
    )


@dataclass
class BMCDevice:
    id: str
    type: str  # "hp_ilo" | "ipmi" | "idrac" | "supermicro" | "redfish"
    host: str
    user: str
    password: str
    jump_host: str | None = None
    verify_tls: bool = False
    system_id: str | None = None

    def __post_init__(self) -> None:
        key = f"bmc.devices[{self.id}]"
        if self.jump_host is not None:
            if self.type != "hp_ilo":
                raise ConfigError(f"{key}.jump_host is only supported by hp_ilo.")
            if not isinstance(self.jump_host, str) or not self.jump_host.strip():
                raise ConfigError(f"{key}.jump_host must name an SSH host.")
        if self.system_id is not None:
            if self.type not in ("redfish", "idrac", "supermicro"):
                raise ConfigError(f"{key}.system_id requires a Redfish device.")
            if not is_redfish_id(self.system_id):
                raise ConfigError(
                    f"{key}.system_id must be a single Redfish identifier. "
                    "Quote numeric IDs to preserve leading zeros."
                )


@dataclass
class SSHHost:
    """One SSH target declared under ``ssh.hosts[]`` in beaconmcp.yaml.

    Each host carries its own connection parameters (host, port, user) and
    authentication material. Exactly one of ``password`` or ``key_file`` must
    be provided — enforced at load time.
    """

    name: str
    host: str
    user: str
    port: int = 22
    password: str | None = None
    key_file: str | None = None
    # Per-host host-key verification overrides. When unset (None) the host
    # inherits the global ``ssh.known_hosts`` / ``ssh.strict_host_key_checking``
    # settings. Set these on a single host (e.g. a public-internet VPS) to
    # enforce strict checking there while trusted-LAN nodes stay permissive.
    known_hosts: str | None = None
    strict_host_key_checking: bool | None = None


@dataclass
class SSHDefaults:
    """Default credentials applied by ``ssh.inherit_proxmox_nodes``.

    When :attr:`SSHConfig.inherit_proxmox_nodes` is true, each declared
    Proxmox node that isn't already covered by an explicit ``ssh.hosts[]``
    entry gets one synthesized from the node's address + these defaults.
    Exactly one of ``password`` or ``key_file`` is required — same rule as
    an explicit host entry.
    """

    user: str
    port: int = 22
    password: str | None = None
    key_file: str | None = None


@dataclass
class SSHConfig:
    hosts: list[SSHHost] = field(default_factory=list)
    # Template for resolving bare numeric IDs (VMIDs) to IP addresses,
    # e.g. "192.168.1.{id}". None disables the numeric-ID fallback.
    # The resolved IP must match the ``host`` field of one of ``hosts``;
    # otherwise the SSH client returns an actionable error.
    vmid_to_ip: str | None = None
    # Default SSH credentials, consumed when ``inherit_proxmox_nodes`` is on.
    defaults: SSHDefaults | None = None
    # When true, synthesize an ``ssh.hosts[]`` entry for every declared
    # Proxmox node that isn't already covered by an explicit ``hosts[]``
    # entry. Synthesized entries inherit address from ``proxmox.nodes[].host``
    # and credentials from ``ssh.defaults``. Restores the pre-2.0 ergonomic
    # where a single credential block covered every Proxmox node.
    inherit_proxmox_nodes: bool = False
    # Path to an OpenSSH-style known_hosts file. When set, asyncssh verifies
    # every connection's host key against this file and refuses unknown
    # keys (no TOFU).
    known_hosts: str | None = None
    # Tri-state, see ssh.client.host_key_policy:
    # * None (unset): trust on first use. A new host's key is recorded in a
    #   managed known_hosts file beside clients.json; a changed key is refused.
    # * True: only keys already in ``~/.ssh/known_hosts``.
    # * False: accept any key (explicit opt-out, trusted lab networks only).
    strict_host_key_checking: bool | None = None


OIDC_TOKEN_AUTH_METHODS = ("client_secret_basic", "client_secret_post")
# ``client: "*"`` in an allow rule = every client, DCR-registered ones included
OIDC_WILDCARD = "*"
AUTH_MODES = ("builtin", "both", "sso")
OIDC_RULE_KEYS = ("client", "emails", "groups", "subjects")


@dataclass
class OidcRule:
    """one ``server.oidc.allow`` entry: who may authorize ``client``.

    a rule matches when any of its lists matches the id_token claims.
    ``client`` is an exact client id or ``*`` for every client. no client
    (None) = identity rule: the account signs in as itself.
    """

    client: str | None
    emails: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    subjects: list[str] = field(default_factory=list)


@dataclass
class OidcConfig:
    """sso on /oauth/authorize via an external OIDC provider (Ory Hydra, Keycloak...).

    an extra way through the human step, next to TOTP and passkeys. off by
    default; deny by default, only ``allow`` rules let an account in.
    """

    enabled: bool = False
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    scopes: list[str] = field(default_factory=lambda: ["openid", "email", "profile"])
    # button text on the authorize page
    label: str = "SSO"
    # None = <public base>/oauth/oidc/callback, from the request host
    redirect_uri: str | None = None
    token_auth_method: str = "client_secret_basic"
    groups_claim: str = "groups"
    require_email_verified: bool = True
    allow: list[OidcRule] = field(default_factory=list)

    @property
    def identity_rules(self) -> list[OidcRule]:
        return [r for r in self.allow if r.client is None]


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 8420
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_origins: list[str] = field(default_factory=list)
    trusted_proxies: list[str] = field(default_factory=list)
    clients_file: Path = Path("/opt/beaconmcp/clients.json")
    session_key: str | None = None
    # Enables the OAuth Dynamic Client Registration path used by clients
    # that cannot accept a pre-provisioned client_id/client_secret pair
    # (notably ChatGPT). Still gated by a single-use bootstrap slug minted
    # from the dashboard — a human with a TOTP mints every slug, and each
    # slug can only register one client. Off by default.
    allow_dynamic_registration: bool = False
    # Staging directory used by ``proxmox_upload_file`` /
    # ``proxmox_download_file`` to exchange files larger than the QEMU
    # Guest Agent 1MB cap. Files placed here (e.g. via SCP, dashboard, or
    # a ``proxmox_download_file`` call) are referenced by basename when
    # uploading; downloads land here under the requested basename.
    transfers_dir: Path = Path("~/.cache/beaconmcp/transfers").expanduser()
    # Hard cap (MB) for large-file transfer tools. Sized for typical config
    # / blob payloads; raise if you regularly move ISO-grade artefacts.
    transfers_max_mb: int = 500
    # SQLite file persisting *named* API tokens across restarts (see
    # ``auth.TokenStore``). ``None`` means ``tokens.db`` next to
    # ``clients_file``. The BEACONMCP_TOKENS_DB env var overrides this.
    tokens_db: Path | None = None
    # JSON-lines audit log path. ``None`` means ``/opt/beaconmcp/audit.log``;
    # set to ``-`` to disable the file and keep stderr only. The
    # BEACONMCP_AUDIT_LOG env var overrides this.
    audit_log: str | None = None
    # Lifetime, in seconds, of *named* API tokens (dashboard ``/app/tokens``).
    # ``None`` means the ``auth.TokenStore`` default (30 days). Internal
    # session bearers always use the fixed 24 h TTL. The
    # BEACONMCP_NAMED_TOKEN_TTL env var overrides this.
    named_token_ttl: int | None = None
    # Idle lifetime, in seconds, of OAuth refresh tokens (``authorization_code``
    # clients such as claude.ai). Each refresh rotates the token and restarts
    # this clock, but no sign-in outlives 24 h (``auth.TokenStore.
    # SESSION_LIFETIME``), so the value is capped there. ``None`` means the
    # default (24 h); ``0`` (never expires) is rejected. The
    # BEACONMCP_REFRESH_TOKEN_TTL env var overrides this.
    refresh_token_ttl: int | None = None
    # Tools that ask for a yes/no confirmation through form elicitation when
    # the client supports it. ``None`` uses the selected confirm_profile.
    confirm_tools: list[str] | None = None
    # When true, a tool that needs confirmation is refused (not run) if the
    # client cannot show the dialog (no form elicitation, claude.ai today).
    confirm_strict: bool = False
    oidc: OidcConfig = field(default_factory=OidcConfig)
    # how humans sign in: builtin (client secret + 2FA), both, or sso only
    auth_mode: str = "builtin"
    # Choose the default tool list independently from confirm_strict.
    confirm_profile: str = "default"
    access: AccessPolicy | None = None

    def transport_allowlists(self) -> tuple[list[str], list[str]]:
        def resolve(key: str, configured: list[str], defaults: tuple[str, ...], *, origins: bool = False) -> list[str]:
            if configured:
                return configured
            raw = os.environ.get(key, "").strip()
            if not raw:
                return list(defaults)
            items = [item.strip() for item in raw.split(",") if item.strip()]
            if not items:
                raise ConfigError(f"{key}: expected one or more entries")
            return _allowlist(items, key, origins=origins)

        return (
            resolve("BEACONMCP_ALLOWED_HOSTS", self.allowed_hosts, DEFAULT_ALLOWED_HOSTS),
            resolve("BEACONMCP_ALLOWED_ORIGINS", self.allowed_origins, DEFAULT_ALLOWED_ORIGINS, origins=True),
        )

    @property
    def sso_identity(self) -> bool:
        """sso users can sign in as themselves (dashboard, own connectors, open dcr)."""
        return (
            self.auth_mode != "builtin"
            and self.oidc.enabled
            and bool(self.oidc.identity_rules)
        )

    @property
    def builtin_login(self) -> bool:
        return self.auth_mode != "sso"


@dataclass
class DashboardConfig:
    enabled: bool = True
    gemini_api_key: str = ""
    limit_5h_usd: float = 2.0
    limit_week_usd: float = 10.0
    public_url: str | None = None
    mcp_mode: str = "local"  # "local" | "remote"

    def effective(self) -> DashboardConfig:
        from .dashboard import is_enabled

        mode = os.environ.get("BEACONMCP_DASHBOARD_MCP_MODE", self.mcp_mode).strip().lower()
        if mode not in ("local", "remote"):
            raise ConfigError("BEACONMCP_DASHBOARD_MCP_MODE must be local or remote")
        public = os.environ.get("BEACONMCP_DASHBOARD_PUBLIC_URL", self.public_url)

        def limit(key: str, default: float) -> float:
            raw = os.environ.get(key, "").strip()
            return _budget(raw, key) if raw else default

        return replace(
            self,
            enabled=is_enabled(self.enabled),
            gemini_api_key=os.environ.get("GEMINI_API_KEY", self.gemini_api_key),
            public_url=_public_url(public, "BEACONMCP_DASHBOARD_PUBLIC_URL"),
            mcp_mode=mode,
            limit_5h_usd=limit("BEACONMCP_DASHBOARD_LIMIT_5H_USD", self.limit_5h_usd),
            limit_week_usd=limit("BEACONMCP_DASHBOARD_LIMIT_WEEK_USD", self.limit_week_usd),
        )


@dataclass
class UpdatesConfig:
    """Update checking and self-update.

    ``enabled`` is the network-egress switch: turning it off means the
    server never contacts the git remote, which is what an air-gapped or
    change-controlled deployment wants. ``allow_self_update`` keeps the
    check but removes the ability to apply one from the dashboard or over
    MCP -- appropriate when updates go through a deployment pipeline.
    """

    enabled: bool = True
    allow_self_update: bool = True
    #: What an update moves to. "branch": the tip of the remote default
    #: branch (every merged PR). "release": the newest ``vX.Y.Z`` tag.
    channel: str = "branch"
    #: Refuse an update whose target is not signed by a key this host
    #: trusts: ``git verify-tag`` on the release tag, or ``git
    #: verify-commit`` on the branch tip. Trust comes from the service
    #: user's git/GPG setup (keyring or ``gpg.ssh.allowedSignersFile``).
    require_signed: bool = False


UPDATE_CHANNELS = ("branch", "release")


@dataclass
class FeaturesConfig:
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    ssh_enabled: bool = True
    updates: UpdatesConfig = field(default_factory=UpdatesConfig)


@dataclass
class Config:
    server: ServerConfig
    pve_nodes: list[PVENode]
    bmc_devices: list[BMCDevice]
    ssh: SSHConfig | None
    features: FeaturesConfig
    #: ``True`` / ``False``, or the path of a CA bundle used to verify the
    #: Proxmox API certificate (handed to requests' ``verify`` as is).
    verify_ssl: bool | str
    infrastructure: dict
    #: YAML file this config was loaded from, or ``None`` on the legacy
    #: env-var path. The self-update flow needs it to re-validate the
    #: operator's *actual* config against newly pulled code.
    source_path: Path | None = None

    # --- Loading ----------------------------------------------------------

    @classmethod
    def load(cls, config_path: Path | None = None) -> Config:
        """Load config from YAML.

        Resolution order for the YAML path:
            1. ``config_path`` argument (CLI ``--config`` flag)
            2. ``BEACONMCP_CONFIG`` environment variable
            3. ``./beaconmcp.yaml``
            4. ``/etc/beaconmcp/config.yaml``

        If no YAML is found, falls back to the legacy env-var loader with
        a ``DeprecationWarning``.
        """
        path = cls._resolve_config_path(config_path)
        if path is not None:
            return cls._from_yaml(path)
        if os.environ.get("PVE1_HOST"):
            warnings.warn(
                "No beaconmcp.yaml found; falling back to legacy environment "
                "variables (PVE1_*, PVE2_*, ILO_*, SSH_*). This path is "
                "deprecated and will be removed in 2.1. Migrate to "
                "beaconmcp.yaml (see beaconmcp.yaml.example).",
                DeprecationWarning,
                stacklevel=2,
            )
            return cls._from_legacy_env()
        _logger.error(
            "No configuration file found. Create beaconmcp.yaml in the "
            "working directory or set BEACONMCP_CONFIG. See beaconmcp.yaml.example."
        )
        sys.exit(1)

    @classmethod
    def from_env(cls) -> Config:
        """Deprecated alias for :meth:`load`.

        Kept so existing call sites (``server.py``) keep working through the
        refactor. Prefer ``Config.load()`` in new code.
        """
        return cls.load()

    @staticmethod
    def _resolve_config_path(override: Path | None) -> Path | None:
        if override is not None:
            if not override.exists():
                _logger.error("Config file %s does not exist.", override)
                sys.exit(1)
            return override
        env_path = os.environ.get("BEACONMCP_CONFIG", "").strip()
        if env_path:
            p = Path(env_path)
            if p.exists():
                return p
            _logger.error(
                "BEACONMCP_CONFIG=%s points at a missing file.", env_path
            )
            sys.exit(1)
        for candidate in (Path("beaconmcp.yaml"), Path("/etc/beaconmcp/config.yaml")):
            if candidate.exists():
                return candidate
        return None

    @classmethod
    def resolve_clients_file(cls, override: Path | None = None,
                             config: Config | None = None) -> Path:
        """Resolve the same client store for CLI and HTTP, without requiring
        unrelated infrastructure secrets when managing identities offline."""
        if override is not None:
            return override.expanduser()
        env = os.environ.get("BEACONMCP_CLIENTS_FILE")
        if env:
            return _path(env, "BEACONMCP_CLIENTS_FILE")
        if config is not None:
            return config.server.clients_file.expanduser()
        path = cls._resolve_config_path(None)
        if path is not None:
            raw = _read_yaml(path)
            server = raw.get("server")
            if server is None:
                server = {}
            if not isinstance(server, dict):
                raise ConfigError("Expected configuration and server mappings")
            value = server.get("clients_file", str(ServerConfig().clients_file))
            value = _resolve_env_refs(value, path=path, _crumbs=("server", "clients_file"))
            return _path(value, "server.clients_file")
        return ServerConfig().clients_file

    @classmethod
    def resolve_auth_audit_log(cls, clients: Path) -> str:
        # revocation must still work when unrelated infrastructure secrets are offline
        path = cls._resolve_config_path(None)
        server = _mapping(_read_yaml(path).get("server"), "server") if path else {}
        audit = os.environ.get("BEACONMCP_AUDIT_LOG")
        if not audit and path:
            audit = _optional_text(_resolve_env_refs(
                server.get("audit_log"), path=path, _crumbs=("server", "audit_log"),
            ), "server.audit_log")
        audit = (audit or "/opt/beaconmcp/audit.log").strip()
        token_path = os.environ.get("BEACONMCP_TOKENS_DB") or server.get("tokens_db")
        if path and token_path:
            token_path = _resolve_env_refs(token_path, path=path, _crumbs=("server", "tokens_db"))
        tokens = _path(token_path, "server.tokens_db") if token_path else clients.parent / "tokens.db"
        _check_state_paths(clients, tokens, audit, path)
        return audit

    def effective(self, *, host: str | None = None, port: int | None = None) -> Config:
        """Resolve runtime overrides before creating state or serving requests."""
        server = self.server
        clients = self.resolve_clients_file(config=self)
        override = os.environ.get("BEACONMCP_TOKENS_DB")
        tokens = _path(override, "BEACONMCP_TOKENS_DB") if override else server.tokens_db or clients.parent / "tokens.db"
        audit = (os.environ.get("BEACONMCP_AUDIT_LOG") or server.audit_log or "/opt/beaconmcp/audit.log").strip()
        _check_state_paths(clients, tokens, audit, self.source_path)

        def ttl(key: str, default: int | None) -> int | None:
            raw = os.environ.get(key)
            if not raw:
                return default
            value = _integer(raw, key)
            if key == "BEACONMCP_REFRESH_TOKEN_TTL" and not 1 <= value <= MAX_REFRESH_TOKEN_TTL:
                raise ConfigError(f"{key} must be between 1 and {MAX_REFRESH_TOKEN_TTL} seconds")
            if value < 0:
                raise ConfigError(f"{key} must be non-negative")
            return value

        hosts, origins = server.transport_allowlists()
        if host is None:
            host = os.environ.get("BEACONMCP_HOST") or server.host
        if port is None:
            port = os.environ.get("BEACONMCP_PORT") or server.port
        resolved = replace(
            server,
            host=_address(host, "BEACONMCP_HOST / server.host"),
            port=validate_port(port, "BEACONMCP_PORT / server.port"),
            clients_file=clients, tokens_db=tokens, audit_log=audit,
            session_key=os.environ.get("BEACONMCP_SESSION_KEY", server.session_key),
            named_token_ttl=ttl("BEACONMCP_NAMED_TOKEN_TTL", server.named_token_ttl),
            refresh_token_ttl=ttl("BEACONMCP_REFRESH_TOKEN_TTL", server.refresh_token_ttl),
            allowed_hosts=hosts, allowed_origins=origins,
        )
        features = replace(self.features, dashboard=self.features.dashboard.effective())
        if resolved.allow_dynamic_registration and not features.dashboard.enabled:
            raise ConfigError(
                "server.allow_dynamic_registration requires features.dashboard.enabled "
                "(BEACONMCP_DASHBOARD_ENABLED overrides it)"
            )
        return replace(self, server=resolved, features=features)

    @property
    def ssh_available(self) -> bool:
        return bool(self.features.ssh_enabled and self.ssh and self.ssh.hosts)

    @classmethod
    def _from_yaml(cls, path: Path) -> Config:
        resolved = _resolve_env_refs(_read_yaml(path), path=path)
        return cls._build(resolved, source_path=path)

    @classmethod
    def _from_legacy_env(cls) -> Config:
        """Synthesize an equivalent YAML structure from legacy env vars."""
        raw: dict[str, Any] = {"version": 1, "proxmox": {"nodes": []}}

        # Walk PVE1..PVE9
        for i in range(1, 10):
            host = os.environ.get(f"PVE{i}_HOST", "")
            tok_id = os.environ.get(f"PVE{i}_TOKEN_ID", "")
            tok_sec = os.environ.get(f"PVE{i}_TOKEN_SECRET", "")
            if host and tok_id and tok_sec:
                raw["proxmox"]["nodes"].append({
                    "name": f"pve{i}",
                    "host": host,
                    "token_id": tok_id,
                    "token_secret": tok_sec,
                })

        raw["proxmox"]["verify_ssl"] = os.environ.get("PVE_VERIFY_SSL", "false")

        ilo_host = os.environ.get("ILO_HOST", "")
        if ilo_host:
            # BMC jump-host tunneling now requires an ssh.hosts[] entry
            # (credentials live there). The legacy env path can no longer
            # synthesize one, so emit BMC without jump_host and warn if the
            # user had configured ILO_JUMP_HOST.
            if os.environ.get("ILO_JUMP_HOST"):
                warnings.warn(
                    "ILO_JUMP_HOST is no longer honored via env vars: the "
                    "jump-host now references an ssh.hosts[] entry whose "
                    "credentials must come from beaconmcp.yaml. iLO will "
                    "be contacted directly; migrate to YAML to restore "
                    "tunneling.",
                    DeprecationWarning,
                    stacklevel=3,
                )
            raw["bmc"] = {
                "devices": [
                    {
                        "id": "ilo",
                        "type": "hp_ilo",
                        "host": ilo_host,
                        "user": os.environ.get("ILO_USER", ""),
                        "password": os.environ.get("ILO_PASSWORD", ""),
                    }
                ]
            }

        ssh_user = os.environ.get("SSH_USER", "")
        ssh_pw = os.environ.get("SSH_PASSWORD", "")
        if ssh_user and ssh_pw:
            warnings.warn(
                "SSH credentials in environment variables (SSH_USER / "
                "SSH_PASSWORD) are no longer supported: the new multi-host "
                "model requires hosts to be declared under 'ssh.hosts:' in "
                "beaconmcp.yaml. SSH tools will NOT be registered in this "
                "legacy-env session. Migrate to the YAML config.",
                DeprecationWarning,
                stacklevel=3,
            )

        infra_path = Path(os.environ.get("INFRA_YAML_PATH", "infrastructure.yaml"))
        if infra_path.exists():
            raw["infrastructure"] = _read_yaml(infra_path, check_version=False)

        return cls._build(raw)

    @classmethod
    def _build(cls, raw: dict, *, source_path: Path | None = None) -> Config:
        proxmox_raw = _mapping(raw.get("proxmox"), "proxmox")
        nodes_raw = _entries(proxmox_raw.get("nodes"), "proxmox.nodes")

        pve_nodes = [
            PVENode(
                name=_required(n, "name", "proxmox.nodes"),
                host=_address(_required(n, "host", "proxmox.nodes"), "proxmox.nodes.host", port=True),
                token_id=_required(n, "token_id", "proxmox.nodes"),
                token_secret=_required(n, "token_secret", "proxmox.nodes"),
            )
            for n in nodes_raw
        ]

        if len({node.name for node in pve_nodes}) != len(pve_nodes):
            raise ConfigError("duplicate Proxmox node name")

        bmc = _mapping(raw.get("bmc"), "bmc")
        bmc_raw = _entries(bmc.get("devices"), "bmc.devices")
        bmc_devices: list[BMCDevice] = []
        seen_ids: set[str] = set()
        for d in bmc_raw:
            device_id = _required(d, "id", "bmc.devices")
            if device_id in seen_ids:
                raise ConfigError(f"Duplicate BMC device id: {device_id!r}")
            seen_ids.add(device_id)
            backend = _required(d, "type", "bmc.devices")
            if backend not in ("hp_ilo", "ipmi", "idrac", "supermicro", "redfish"):
                raise ConfigError("bmc.devices.type: expected hp_ilo, ipmi, idrac, supermicro or redfish")
            bmc_devices.append(
                BMCDevice(
                    id=device_id,
                    type=backend,
                    host=_address(_required(d, "host", "bmc.devices"), "bmc.devices.host", port=True),
                    user=_required(d, "user", f"bmc.devices[{device_id}]"),
                    password=_required(d, "password", f"bmc.devices[{device_id}]"),
                    jump_host=d.get("jump_host"),
                    system_id=d.get("system_id"),
                    # Was declared on the dataclass but never read from the
                    # YAML, so `verify_tls: true` silently did nothing and
                    # every Redfish call went out with certificate
                    # verification disabled. Parse it for real.
                    verify_tls=_bool(d.get("verify_tls", False), f"bmc.devices[{device_id}].verify_tls"),
                )
            )

        ssh_raw = _mapping(raw.get("ssh"), "ssh")
        ssh: SSHConfig | None = None
        if ssh_raw:
            # Reject the legacy single-credential shape explicitly so existing
            # deployments get a clear migration pointer instead of a confusing
            # "missing field" error.
            if (
                "hosts" not in ssh_raw
                and "defaults" not in ssh_raw
                and ("user" in ssh_raw or "password" in ssh_raw)
            ):
                raise ConfigError(
                    "ssh: legacy shape with top-level 'user'/'password' is no "
                    "longer supported. Migrate to 'ssh.hosts:' + optional "
                    "'ssh.defaults:' + 'ssh.inherit_proxmox_nodes:' — see "
                    "beaconmcp.yaml.example."
                )

            defaults: SSHDefaults | None = None
            defaults_raw = _mapping(ssh_raw.get("defaults"), "ssh.defaults")
            if defaults_raw:
                d_password = _optional_text(defaults_raw.get("password"), "ssh.defaults.password")
                d_key_file = _optional_text(defaults_raw.get("key_file"), "ssh.defaults.key_file")
                if bool(d_password) == bool(d_key_file):
                    raise ConfigError(
                        "ssh.defaults: provide exactly one of 'password' or "
                        "'key_file' (got "
                        + ("both" if d_password and d_key_file else "neither")
                        + ")."
                    )
                defaults = SSHDefaults(
                    user=_required(defaults_raw, "user", "ssh.defaults"),
                    port=validate_port(defaults_raw.get("port", 22), "ssh.defaults.port"),
                    password=d_password,
                    key_file=d_key_file,
                )

            inherit_flag = _bool(ssh_raw.get("inherit_proxmox_nodes", False), "ssh.inherit_proxmox_nodes")
            if inherit_flag and defaults is None:
                raise ConfigError(
                    "ssh.inherit_proxmox_nodes: requires 'ssh.defaults:' with "
                    "user + password/key_file — the synthesized entries need "
                    "credentials to authenticate."
                )

            hosts_raw = _entries(ssh_raw.get("hosts"), "ssh.hosts")
            # An 'ssh:' section with neither 'hosts' nor 'inherit_proxmox_nodes'
            # would load into an empty SSH config -- equivalent to no SSH at
            # all. Be explicit so the user notices the mis-config early.
            if not hosts_raw and not inherit_flag:
                raise ConfigError(
                    "ssh: either declare at least one 'ssh.hosts[]' entry or "
                    "set 'ssh.inherit_proxmox_nodes: true' (with 'ssh.defaults'). "
                    "Remove the 'ssh:' section entirely to disable SSH."
                )

            ssh_hosts: list[SSHHost] = []
            seen_names: set[str] = set()
            seen_addresses: set[str] = set()
            for h in hosts_raw:
                host_name = _required(h, "name", "ssh.hosts")
                if host_name in seen_names:
                    raise ConfigError(
                        f"ssh.hosts: duplicate name {host_name!r}."
                    )
                seen_names.add(host_name)
                password = _optional_text(h.get("password"), "ssh.hosts.password")
                key_file = _optional_text(h.get("key_file"), "ssh.hosts.key_file")
                if bool(password) == bool(key_file):
                    raise ConfigError(
                        f"ssh.hosts[{host_name}]: provide exactly one of "
                        "'password' or 'key_file' (got "
                        + ("both" if password and key_file else "neither")
                        + ")."
                    )
                host_addr = _address(_required(h, "host", "ssh.hosts"), "ssh.hosts.host")
                seen_addresses.add(host_addr)
                host_strict_raw = h.get("strict_host_key_checking")
                ssh_hosts.append(
                    SSHHost(
                        name=host_name,
                        host=host_addr,
                        user=_required(h, "user", f"ssh.hosts[{host_name}]"),
                        port=validate_port(h.get("port", 22), "ssh.hosts.port"),
                        password=password,
                        key_file=key_file,
                        known_hosts=_optional_text(h.get("known_hosts"), "ssh.hosts.known_hosts"),
                        strict_host_key_checking=(
                            None if host_strict_raw is None
                            else _bool(host_strict_raw, f"ssh.hosts[{host_name}].strict_host_key_checking")
                        ),
                    )
                )

            # Synthesize ssh.hosts[] entries for Proxmox nodes that aren't
            # already covered by an explicit declaration. Skip a node when it
            # already matches an explicit entry by name OR by address, so an
            # operator who wants different creds for a specific node just
            # declares it explicitly and the inheritance leaves it alone.
            if inherit_flag and defaults is not None:
                for node in pve_nodes:
                    # proxmox can include an API port, SSH has a separate port
                    address = _strip_port(node.host).strip("[]")
                    if node.name in seen_names or address in seen_addresses:
                        continue
                    ssh_hosts.append(
                        SSHHost(
                            name=node.name,
                            host=address,
                            user=defaults.user,
                            port=defaults.port,
                            password=defaults.password,
                            key_file=defaults.key_file,
                        )
                    )
                    seen_names.add(node.name)
                    seen_addresses.add(address)

            template = _optional_text(ssh_raw.get("vmid_to_ip"), "ssh.vmid_to_ip")
            if template and not re.fullmatch(r"[^{}]*\{id\}[^{}]*", template):
                raise ConfigError("ssh.vmid_to_ip must contain exactly one {id} placeholder")
            ssh = SSHConfig(
                hosts=ssh_hosts,
                vmid_to_ip=template,
                defaults=defaults,
                inherit_proxmox_nodes=inherit_flag,
                known_hosts=_optional_text(ssh_raw.get("known_hosts"), "ssh.known_hosts"),
                strict_host_key_checking=(
                    None if ssh_raw.get("strict_host_key_checking") is None
                    else _bool(ssh_raw["strict_host_key_checking"], "ssh.strict_host_key_checking")
                ),
            )

        srv_raw = _mapping(raw.get("server"), "server")
        confirm_tools = _confirmation_tools(srv_raw.get("confirm_tools"))
        tokens_db = _optional_text(srv_raw.get("tokens_db"), "server.tokens_db")
        server = ServerConfig(
            host=validate_bind_host(srv_raw.get("host", "0.0.0.0")),
            port=validate_port(srv_raw.get("port", 8420), "server.port"),
            allowed_hosts=_allowlist(srv_raw.get("allowed_hosts"), "server.allowed_hosts"),
            allowed_origins=_allowlist(srv_raw.get("allowed_origins"), "server.allowed_origins", origins=True),
            trusted_proxies=_parse_trusted_proxies(srv_raw.get("trusted_proxies")),
            clients_file=_path(
                srv_raw.get("clients_file", "/opt/beaconmcp/clients.json"), "server.clients_file"
            ),
            session_key=_optional_text(srv_raw.get("session_key"), "server.session_key"),
            allow_dynamic_registration=_bool(
                srv_raw.get("allow_dynamic_registration", False), "server.allow_dynamic_registration"
            ),
            transfers_dir=_path(
                srv_raw.get("transfers_dir", "~/.cache/beaconmcp/transfers"), "server.transfers_dir"
            ),
            transfers_max_mb=_integer(srv_raw.get("transfers_max_mb", 500), "server.transfers_max_mb"),
            tokens_db=_path(tokens_db, "server.tokens_db") if tokens_db else None,
            audit_log=_optional_text(srv_raw.get("audit_log"), "server.audit_log"),
            named_token_ttl=(
                _integer(srv_raw["named_token_ttl"], "server.named_token_ttl")
                if srv_raw.get("named_token_ttl") is not None
                else None
            ),
            refresh_token_ttl=(
                _integer(srv_raw["refresh_token_ttl"], "server.refresh_token_ttl")
                if srv_raw.get("refresh_token_ttl") is not None
                else None
            ),
            access=_parse_access(srv_raw["access"]) if "access" in srv_raw else None,
            confirm_profile=_parse_confirm_profile(srv_raw.get("confirm_profile")),
            confirm_tools=confirm_tools,
            confirm_strict=_bool(srv_raw.get("confirm_strict", False), "server.confirm_strict"),
            oidc=_parse_oidc(srv_raw.get("oidc")),
        )
        if server.transfers_max_mb <= 0:
            raise ConfigError("server.transfers_max_mb must be positive")
        server.auth_mode = _parse_auth_mode(srv_raw.get("auth_mode"), server.oidc)
        if server.named_token_ttl is not None and server.named_token_ttl < 0:
            raise ConfigError(
                "server.named_token_ttl: must be >= 0 seconds "
                "(0 = named tokens never expire, revoke-only)."
            )
        if server.refresh_token_ttl is not None and not (
            0 < server.refresh_token_ttl <= MAX_REFRESH_TOKEN_TTL
        ):
            raise ConfigError(
                "server.refresh_token_ttl: must be between 1 and "
                f"{MAX_REFRESH_TOKEN_TTL} seconds (24 h). A sign-in never outlives "
                "24 h; 0 (never expires) is not supported."
            )

        feat_raw = _mapping(raw.get("features"), "features")
        dash_raw = _mapping(feat_raw.get("dashboard"), "features.dashboard")
        limits_raw = _mapping(dash_raw.get("limits"), "features.dashboard.limits")
        mode = _text(dash_raw.get("mcp_mode", "local"), "features.dashboard.mcp_mode").lower()
        if mode not in ("local", "remote"):
            raise ConfigError("features.dashboard.mcp_mode must be local or remote")
        dashboard = DashboardConfig(
            enabled=_bool(dash_raw.get("enabled", True), "features.dashboard.enabled"),
            gemini_api_key=_optional_text(dash_raw.get("gemini_api_key"), "features.dashboard.gemini_api_key") or "",
            limit_5h_usd=_budget(limits_raw.get("per_5h_usd", 2.0), "features.dashboard.limits.per_5h_usd"),
            limit_week_usd=_budget(limits_raw.get("per_week_usd", 10.0), "features.dashboard.limits.per_week_usd"),
            public_url=_public_url(dash_raw.get("public_url"), "features.dashboard.public_url"),
            mcp_mode=mode,
        )
        updates_raw = _mapping(feat_raw.get("updates"), "features.updates")
        ssh_feature = _mapping(feat_raw.get("ssh"), "features.ssh")
        update_channel = _text(updates_raw.get("channel", "branch"), "features.updates.channel").lower()
        if update_channel not in UPDATE_CHANNELS:
            raise ConfigError(
                f"features.updates.channel: expected one of {', '.join(UPDATE_CHANNELS)}"
            )
        features = FeaturesConfig(
            dashboard=dashboard,
            ssh_enabled=_bool(ssh_feature.get("enabled", True), "features.ssh.enabled"),
            updates=UpdatesConfig(
                enabled=_bool(updates_raw.get("enabled", True), "features.updates.enabled"),
                allow_self_update=_bool(updates_raw.get("allow_self_update", True), "features.updates.allow_self_update"),
                channel=update_channel,
                require_signed=_bool(updates_raw.get("require_signed", False), "features.updates.require_signed"),
            ),
        )

        # Cross-capability validation ----------------------------------------

        # Require at least one capability to be configured. An empty server
        # would only expose security_end_session, which is useless in isolation.
        if not pve_nodes and not bmc_devices and not (features.ssh_enabled and ssh and ssh.hosts):
            raise ConfigError(
                "at least one capability must be configured: add entries "
                "under 'proxmox.nodes:', 'ssh.hosts:', or 'bmc.devices:' "
                "in beaconmcp.yaml."
            )

        # SSH host names and Proxmox node names are allowed to match: the
        # two live in separate tool namespaces (``ssh_*`` vs ``proxmox_*``)
        # so there is no routing ambiguity. Letting them match removes the
        # need for synthetic suffixes like ``pve1-ssh`` and lets
        # ``ssh.inherit_proxmox_nodes`` auto-declare hosts cleanly.

        # BMC jump_host now references ssh.hosts[].name (was proxmox.nodes[].name
        # in pre-2.0 shape). Validate the reference exists so the user gets a
        # load-time error instead of a runtime BMCTunnelError at first use.
        ssh_host_names = {h.name for h in ssh.hosts} if ssh else set()
        for d in bmc_devices:
            if d.jump_host and not features.ssh_enabled:
                raise ConfigError("BMC jump_host requires features.ssh.enabled")
            if d.jump_host and d.jump_host not in ssh_host_names:
                raise ConfigError(
                    f"bmc.devices[{d.id}].jump_host={d.jump_host!r} does not "
                    "match any ssh.hosts[].name. Declare the jump host under "
                    "ssh.hosts (with user and password/key_file) so BMC "
                    "tunneling can authenticate."
                )

        return cls(
            server=server,
            pve_nodes=pve_nodes,
            bmc_devices=bmc_devices,
            ssh=ssh,
            features=features,
            verify_ssl=_verify_ssl(proxmox_raw.get("verify_ssl", False)),
            infrastructure=_mapping(raw.get("infrastructure"), "infrastructure"),
            source_path=source_path,
        )

    # --- Accessors --------------------------------------------------------

    def get_node(self, name: str) -> PVENode | None:
        for node in self.pve_nodes:
            if node.name == name:
                return node
        return None

    def get_node_host(self, name: str) -> str | None:
        """Resolve a node name to a bare hostname suitable for SSH.

        ``proxmox.nodes[].host`` may carry a port (e.g. ``pve1.example.com:8006``
        or ``pve1.example.com:443``) for the Proxmox API, but SSH and
        BMC-over-SSH-tunnel clients always need the bare hostname — asyncssh
        treats the ``host:port`` string as a literal DNS label and fails to
        resolve. Strip the port here so every caller gets a usable value.
        """
        node = self.get_node(name)
        if node is None:
            return None
        return _strip_port(node.host)

    def get_bmc_device(self, device_id: str) -> BMCDevice | None:
        for d in self.bmc_devices:
            if d.id == device_id:
                return d
        return None

    def get_ssh_host(self, name: str) -> SSHHost | None:
        """Look up an SSH host by declared name (``ssh.hosts[].name``).

        Returns ``None`` when SSH is disabled or no host matches.
        """
        if not self.ssh:
            return None
        for h in self.ssh.hosts:
            if h.name == name:
                return h
        return None

    def get_ssh_host_by_address(self, address: str) -> SSHHost | None:
        """A shared address cannot uniquely select an SSH identity."""
        if not self.ssh:
            return None
        matches = [h for h in self.ssh.hosts if h.host == address]
        return matches[0] if len(matches) == 1 else None

    def redacted(self) -> dict:
        """Return a dict suitable for printing/logging with secrets masked."""
        def mask(value: str) -> str:
            return "***" if value else ""

        return {
            "server": {
                "host": self.server.host,
                "port": self.server.port,
                "allowed_hosts": self.server.allowed_hosts,
                "allowed_origins": self.server.allowed_origins,
                "trusted_proxies": self.server.trusted_proxies,
                "clients_file": str(self.server.clients_file),
                "session_key": mask(self.server.session_key or ""),
                "allow_dynamic_registration": self.server.allow_dynamic_registration,
                "transfers_dir": str(self.server.transfers_dir),
                "transfers_max_mb": self.server.transfers_max_mb,
                "tokens_db": (
                    str(self.server.tokens_db)
                    if self.server.tokens_db
                    else "(default: tokens.db beside clients_file)"
                ),
                "audit_log": self.server.audit_log
                or "(default: /opt/beaconmcp/audit.log)",
                "named_token_ttl": (
                    "(default: 30 days)"
                    if self.server.named_token_ttl is None
                    else (
                        "0 (never expires, revoke-only)"
                        if self.server.named_token_ttl == 0
                        else self.server.named_token_ttl
                    )
                ),
                "refresh_token_ttl": (
                    "(default: 24 h)"
                    if self.server.refresh_token_ttl is None
                    else self.server.refresh_token_ttl
                ),
                "access": {
                    "default_role": self.server.access.default_role if self.server.access else "admin",
                    "overrides": len(self.server.access.clients) if self.server.access else 0,
                },
                "confirm_profile": self.server.confirm_profile,
                "confirm_tools": (
                    f"({self.server.confirm_profile} list)" if self.server.confirm_tools is None
                    else self.server.confirm_tools
                ),
                "confirm_strict": self.server.confirm_strict,
                "auth_mode": self.server.auth_mode,
                "oidc": (
                    {
                        "enabled": True,
                        "issuer": self.server.oidc.issuer,
                        "client_id": self.server.oidc.client_id,
                        "client_secret": mask(self.server.oidc.client_secret),
                        "scopes": self.server.oidc.scopes,
                        "redirect_uri": (
                            self.server.oidc.redirect_uri.partition("?")[0] if self.server.oidc.redirect_uri
                            else "(default: <public base>/oauth/oidc/callback)"
                        ),
                        "token_auth_method": self.server.oidc.token_auth_method,
                        "require_email_verified": self.server.oidc.require_email_verified,
                        "allow_rules": len(self.server.oidc.allow),
                        "identity_rules": len(self.server.oidc.identity_rules),
                    }
                    if self.server.oidc.enabled
                    else {"enabled": False}
                ),
            },
            "proxmox": {
                "verify_ssl": self.verify_ssl,
                "nodes": [
                    {
                        "name": n.name,
                        "host": n.host,
                        "token_id": mask(n.token_id),
                        "token_secret": mask(n.token_secret),
                    }
                    for n in self.pve_nodes
                ],
            },
            "bmc": {
                "devices": [
                    {
                        "id": d.id,
                        "type": d.type,
                        "host": d.host,
                        "user": d.user,
                        "password": mask(d.password),
                        "jump_host": d.jump_host,
                        "system_id": d.system_id,
                        "verify_tls": d.verify_tls,
                    }
                    for d in self.bmc_devices
                ],
            },
            "ssh": (
                {
                    "vmid_to_ip": self.ssh.vmid_to_ip,
                    "known_hosts": self.ssh.known_hosts,
                    "strict_host_key_checking": self.ssh.strict_host_key_checking,
                    "hosts": [
                        {
                            "name": h.name,
                            "host": h.host,
                            "port": h.port,
                            "user": h.user,
                            "password": mask(h.password) if h.password else None,
                            "key_file": h.key_file,
                        }
                        for h in self.ssh.hosts
                    ],
                }
                if self.ssh
                else None
            ),
            "features": {
                "dashboard": {
                    "enabled": self.features.dashboard.enabled,
                    "gemini_api_key": mask(self.features.dashboard.gemini_api_key),
                    "limit_5h_usd": self.features.dashboard.limit_5h_usd,
                    "limit_week_usd": self.features.dashboard.limit_week_usd,
                    "public_url": self.features.dashboard.public_url,
                    "mcp_mode": self.features.dashboard.mcp_mode,
                },
                "ssh_enabled": self.features.ssh_enabled,
                "updates": {
                    "enabled": self.features.updates.enabled,
                    "allow_self_update": self.features.updates.allow_self_update,
                    "channel": self.features.updates.channel,
                    "require_signed": self.features.updates.require_signed,
                },
            },
            "infrastructure": f"({len(self.infrastructure)} entries omitted)",
        }


# --- Helpers ---------------------------------------------------------------


class ConfigError(Exception):
    pass


class StatePathError(ConfigError):
    def __init__(self, field: str, reason: str) -> None:
        self.field = field
        super().__init__(f"{field}: {reason}")


class _ConfigLoader(yaml.SafeLoader):
    def construct_document(self, node: yaml.Node) -> Any:
        # inspect the original keys before safe loader expands merge aliases
        ancestors = set()
        remaining = 100_000

        def visit(item: yaml.Node) -> None:
            nonlocal remaining
            remaining -= 1
            if remaining < 0 or len(ancestors) > 64:
                raise ConfigError("configuration is too large or deeply nested")
            if item in ancestors:
                raise ConfigError("recursive YAML references are not supported")
            ancestors.add(item)
            if isinstance(item, yaml.MappingNode):
                keys = set()
                for key, value in item.value:
                    if not isinstance(key, yaml.ScalarNode):
                        raise ConfigError(f"expected a scalar key on line {key.start_mark.line + 1}")
                    name = "<<" if key.tag == "tag:yaml.org,2002:merge" else self.construct_object(key)
                    if name in keys:
                        raise ConfigError(f"duplicate YAML key on line {key.start_mark.line + 1}")
                    keys.add(name)
                    visit(value)
            elif isinstance(item, yaml.SequenceNode):
                for child in item.value:
                    visit(child)
            ancestors.remove(item)

        visit(node)
        return super().construct_document(node)


def parse_config_yaml(text: str, *, check_version: bool = True) -> dict:
    try:
        raw = yaml.load(text, Loader=_ConfigLoader)
    except yaml.YAMLError as exc:
        # parser messages can quote the offending secret and adjacent lines
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ConfigError(f"invalid YAML{where}") from None
    except (RecursionError, ValueError, OverflowError, TypeError):
        raise ConfigError("invalid or deeply nested YAML") from None
    if not isinstance(raw, dict):
        raise ConfigError("top-level YAML must be a mapping")
    version = raw.get("version", 1)
    if check_version and not (type(version) is int and version == 1 or version == "1"):
        raise ConfigError("unsupported configuration version, expected version 1")
    if check_version:
        _check_config_keys(raw)
    return raw


def _read_yaml(path: Path, *, check_version: bool = True) -> dict:
    try:
        return parse_config_yaml(path.read_text(encoding="utf-8"), check_version=check_version)
    except (OSError, UnicodeError):
        raise ConfigError(f"could not read {path} as UTF-8") from None
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from None


_ENV_REF = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")

_CLOUDFLARE_PROXY_CIDRS: tuple[str, ...] = (
    # Snapshot from https://www.cloudflare.com/ips/
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)


def _resolve_env_refs(
    value: Any, *, path: Path, _crumbs: tuple[str, ...] = ()
) -> Any:
    """Walk the loaded YAML and replace ``${VAR}`` placeholders with env values.

    Raises :class:`ConfigError` if a referenced variable is not set, with the
    full dotted path to the offending leaf for debuggability.
    """
    if isinstance(value, dict):
        if _crumbs == ("server", "oidc"):
            enabled = _resolve_env_refs(
                value.get("enabled", False), path=path, _crumbs=(*_crumbs, "enabled"),
            )
            if not _bool(enabled, "server.oidc.enabled"):
                return {"enabled": False}
        return {
            k: _resolve_env_refs(v, path=path, _crumbs=_crumbs + (str(k),))
            for k, v in value.items()
            if _crumbs or not (isinstance(k, str) and k.startswith("x-"))
        }
    if isinstance(value, list):
        return [
            _resolve_env_refs(v, path=path, _crumbs=_crumbs + (f"[{i}]",))
            for i, v in enumerate(value)
        ]
    if isinstance(value, str):
        m = _ENV_REF.fullmatch(value)
        if m:
            env_name = m.group(1)
            location = ".".join(_crumbs) or "<root>"
            if _crumbs[:1] == ("infrastructure",):
                location = "infrastructure"
            elif _crumbs[:3] == ("server", "access", "clients"):
                location = "server.access.clients"
            if env_name not in os.environ:
                raise ConfigError(
                    f"{path}: environment variable ${{{env_name}}} referenced "
                    f"at '{location}' is not set."
                )
            resolved = os.environ[env_name]
            # Reject empty values here rather than letting _required() later
            # blame the YAML ("missing required field") — the YAML is fine,
            # the .env placeholder is just unfilled.
            if resolved == "":
                raise ConfigError(
                    f"{path}: environment variable ${{{env_name}}} referenced "
                    f"at '{location}' is set but empty. Fill in a value in "
                    f"your .env (or unset the variable to get a clearer error)."
                )
            return resolved
    return value


_CONFIG_FIELDS: dict[str, Collection[str]] = {
    "": {"version", "server", "proxmox", "bmc", "ssh", "features", "infrastructure"},
    "server": ServerConfig.__dataclass_fields__,
    "server.access": {"default_role", "clients"},
    "server.oidc": OidcConfig.__dataclass_fields__,
    "server.oidc.allow": OIDC_RULE_KEYS,
    "proxmox": {"nodes", "verify_ssl"},
    "proxmox.nodes": PVENode.__dataclass_fields__,
    "ssh": SSHConfig.__dataclass_fields__,
    "ssh.hosts": SSHHost.__dataclass_fields__,
    "ssh.defaults": SSHDefaults.__dataclass_fields__,
    "bmc": {"devices"},
    "bmc.devices": BMCDevice.__dataclass_fields__,
    "features": {"dashboard", "ssh", "updates"},
    "features.ssh": {"enabled"},
    "features.dashboard": {"enabled", "gemini_api_key", "limits", "public_url", "mcp_mode"},
    "features.dashboard.limits": {"per_5h_usd", "per_week_usd"},
    "features.updates": UpdatesConfig.__dataclass_fields__,
}


def _check_config_keys(raw: dict) -> None:
    # report all misspellings before resolving any credentials
    unknown = []

    def visit(value: Any, section: str, location: str) -> None:
        fields = _CONFIG_FIELDS.get(section)
        if not fields:
            return
        if isinstance(value, list):
            for i, row in enumerate(value):
                if isinstance(row, dict):
                    visit(row, section, f"{location}[{i}]")
            return
        if not isinstance(value, dict):
            return
        if section == "server.oidc":
            enabled = value.get("enabled")
            if isinstance(enabled, str) and (ref := _ENV_REF.fullmatch(enabled)):
                enabled = os.environ.get(ref.group(1))
            if str(enabled).strip().lower() not in _TRUE_STRINGS:
                return
        for i, (name, child) in enumerate(value.items(), 1):
            if name in fields:
                visit(child, f"{section}.{name}".lstrip("."), f"{location}.{name}".lstrip("."))
            elif not section and isinstance(name, str) and name.startswith("x-"):
                continue
            elif section == "ssh" and name in ("user", "password") and not {"hosts", "defaults"} & value.keys():
                continue  # preserve the legacy credential migration hint
            else:
                label = name if isinstance(name, str) and re.fullmatch(r"[a-z][a-z_0-9]{0,62}", name) else f"entry #{i}"
                unknown.append(f"{location}.{label}".lstrip("."))

    visit(raw, "", "")
    if unknown:
        raise ConfigError(
            "unknown key(s): " + ", ".join(unknown)
            + ". Correct misspellings. Prefix standalone top-level extension or anchor blocks with x-."
        )


def _mapping(value: Any, key: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{key}: expected a mapping")
    return value


def _entries(value: Any, key: str) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{key}: expected a list of mappings")
    for i, row in enumerate(value):
        if not isinstance(row, dict):
            raise ConfigError(f"{key}[{i}]: expected a mapping")
    return value


def _text(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ConfigError(f"{key}: expected a nonempty string, quote numeric and boolean values")
    return value


def _optional_text(value: Any, key: str) -> str | None:
    return None if value is None or value == "" else _text(value, key)


def _path(value: Any, key: str) -> Path:
    try:
        return Path(_text(value, key)).expanduser()
    except RuntimeError:
        raise ConfigError(f"{key}: could not expand the configured home directory") from None


def _check_state_paths(clients: Path, tokens: Path, audit: str, config: Path | None) -> None:
    from .dashboard.db import db_path

    files = {
        "server.clients_file": clients,
        "server.tokens_db": tokens,
        "BEACONMCP_DASHBOARD_DB": db_path(),
        "environment": (config.parent if config else Path.cwd()) / ".env",
    }
    if audit != "-":
        files["server.audit_log"] = _path(audit, "server.audit_log")
    if config:
        files["configuration"] = config
    _distinct_paths(files)


def _distinct_paths(files: dict[str, Path]) -> None:
    seen = {}
    for key, path in files.items():
        if str(path) == ":memory:":
            raise StatePathError(key, "expected a persistent file")
        try:
            resolved = path.resolve()
            if resolved.exists():
                if not resolved.is_file():
                    raise StatePathError(key, "expected a file")
                info = resolved.stat()
                identity = (info.st_dev, info.st_ino)
            else:
                identity = resolved
        except (OSError, RuntimeError):
            raise StatePathError(key, "could not resolve the configured path") from None
        if identity in seen:
            raise ConfigError(f"{key} and {seen[identity]} must not use the same file")
        seen[identity] = key


def _integer(value: Any, key: str) -> int:
    if type(value) is int or (isinstance(value, str) and re.fullmatch(r"[+-]?[0-9]{1,19}", value.strip())):
        parsed = int(value)
        if -(2**63) <= parsed < 2**63:
            return parsed
    raise ConfigError(f"{key}: expected an integer")


def validate_port(value: Any, key: str) -> int:
    port = _integer(value, key)
    if not 1 <= port <= 65535:
        raise ConfigError(f"{key} must be between 1 and 65535")
    return port


def _budget(value: Any, key: str) -> float:
    if isinstance(value, (str, float)) or type(value) is int:
        try:
            amount = float(value)
        except (ValueError, OverflowError):
            pass
        else:
            if math.isfinite(amount) and amount >= 0:
                return amount
    raise ConfigError(f"{key}: expected a finite non-negative amount")


def _address(value: Any, key: str, *, port: bool = False) -> str:
    address = _text(value, key)
    invalid = ConfigError(f"{key}: expected a host name or IP" + (" with optional port" if port else ""))
    if re.search(r"[\s/?#@\\]", address) or not address.isprintable():
        raise invalid
    if address.count(":") > 1 and not address.startswith("["):
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            raise invalid from None
        return address
    try:
        parsed = urlparse("//" + address)
        number = parsed.port
    except ValueError:
        raise invalid from None
    if not parsed.hostname or address.endswith(":") or number == 0 or (number is not None and not port):
        raise invalid
    if "[" in address or "]" in address:
        if not re.fullmatch(r"\[[^\[\]]+\](?::[0-9]+)?", address):
            raise invalid
        if not port:
            return address[1:-1]
    return address


def validate_bind_host(value: Any) -> str:
    return _address(value, "server.host")


def _required(obj: dict, key: str, ctx: str) -> str:
    if key not in obj or obj[key] in (None, ""):
        raise ConfigError(f"{ctx}: missing required field '{key}'.")
    value = _text(obj[key], f"{ctx}.{key}")
    if key not in {"token_secret", "password", "client_secret"} and (
        not value.isprintable() or value.strip() != value
    ):
        raise ConfigError(f"{ctx}.{key}: remove control characters or surrounding whitespace")
    return value


def _str_list(value: Any, ctx: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ConfigError(f"{ctx}: expected a list of strings.")
    return [_text(v, f"{ctx}[{i}]").strip() for i, v in enumerate(value)]


_AUTHORITY = re.compile(r"(?:[a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]{1,5})?")


def _allowlist(value: Any, key: str, *, origins: bool = False) -> list[str]:
    items = _str_list(value, key)
    for i, item in enumerate(items):
        authority = item.removesuffix(":*")
        if origins:
            scheme, _, authority = authority.partition("://")
            if scheme not in ("http", "https"):
                raise ConfigError(f"{key}[{i}]: expected an HTTP or HTTPS origin")
        if not _AUTHORITY.fullmatch(authority):
            raise ConfigError(f"{key}[{i}]: expected a host with an optional port")
        _address(authority, f"{key}[{i}]", port=True)
        if item.endswith(":*") and urlsplit("//" + authority).port is not None:
            raise ConfigError(f"{key}[{i}]: use a port or :*")
    return items


def _public_url(value: Any, key: str) -> str | None:
    public = _optional_text(value, key)
    if not public:
        return None
    origin = public.removesuffix("/")
    if origin.endswith(":*"):
        raise ConfigError(f"{key}: a public endpoint needs a concrete port")
    _allowlist([origin], key, origins=True)
    return origin


def _confirmation_tools(value: Any) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise ConfigError("server.confirm_tools must be a list")
    tools = _str_list(value, "server.confirm_tools")
    if tools:
        from .tool_annotations import TOOL_ANNOTATIONS

        for i, tool in enumerate(tools):
            if tool not in TOOL_ANNOTATIONS:
                raise ConfigError(f"server.confirm_tools[{i}]: unknown tool name")
    return tools


def _parse_access(value: Any) -> AccessPolicy:
    if not isinstance(value, dict) or value.keys() - {"default_role", "clients"}:
        raise ConfigError("server.access must be a mapping with default_role and optional clients.")
    default = value.get("default_role")
    if default not in ROLES:
        raise ConfigError("server.access.default_role must be observer, operator or admin.")
    clients = value.get("clients", {})
    if not isinstance(clients, dict) or not all(
        isinstance(owner, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", owner) and role in ROLES
        for owner, role in clients.items()
    ):
        raise ConfigError("server.access.clients must map client IDs to observer, operator or admin.")
    return AccessPolicy(default, clients)


def _parse_confirm_profile(value: Any) -> str:
    if value is None:
        return "default"
    if not isinstance(value, str) or value not in ("default", "extended"):
        raise ConfigError("server.confirm_profile: expected 'default' or 'extended'.")
    return value


def _parse_auth_mode(raw: Any, oidc: OidcConfig) -> str:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return "both" if oidc.enabled else "builtin"
    mode = str(raw).strip().lower()
    if mode not in AUTH_MODES:
        raise ConfigError(
            f"server.auth_mode: expected one of {', '.join(AUTH_MODES)}"
        )
    if mode == "builtin" and oidc.enabled:
        raise ConfigError(
            "server.auth_mode: builtin with server.oidc enabled is ambiguous. "
            "use both, or turn server.oidc off."
        )
    if mode != "builtin" and not oidc.enabled:
        raise ConfigError(f"server.auth_mode: {mode} needs server.oidc enabled.")
    if mode == "sso" and not oidc.identity_rules:
        raise ConfigError(
            "server.auth_mode: sso needs at least one server.oidc.allow rule "
            "without `client` (who may sign in as themselves)."
        )
    return mode


def _oidc_rule_client(entry: dict[str, Any], rctx: str) -> str | None:
    if "client" not in entry:
        return None
    raw = entry.get("client")
    # yaml turns a bare ``client: *`` into an alias error, a list/number is a typo
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigError(
            f"{rctx}.client: a client id, \"*\" (quoted) for every client, "
            "or leave the key out for an identity rule."
        )
    client = raw.strip()
    if OIDC_WILDCARD in client and client != OIDC_WILDCARD:
        # no globbing: "abc*" would look like a prefix match it isn't
        raise ConfigError(
            f"{rctx}.client: ambiguous pattern. Use an exact client id "
            f"or \"*\" alone for every client."
        )
    return client


def _oidc_url(value: Any, key: str, *, issuer: bool = False) -> str:
    url = _text(value, key)
    invalid = ConfigError(f"{key}: expected an https URL without credentials (http only for localhost)")
    try:
        parsed = urlsplit(url)
        local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        valid = (
            (parsed.scheme == "https" or (parsed.scheme == "http" and local))
            and _AUTHORITY.fullmatch(parsed.netloc)
            and parsed.port != 0
            and url.isascii() and url.isprintable()
            and not re.search(r"[\s\\#]", url)
            and not (issuer and "?" in url)
        )
    except ValueError:
        raise invalid from None
    if not valid:
        raise invalid
    return url


def _parse_oidc(raw: Any) -> OidcConfig:
    """``server.oidc``. validated only when enabled, so a parked block never breaks boot."""
    if raw is None:
        return OidcConfig()
    if not isinstance(raw, dict):
        raise ConfigError("server.oidc: expected a mapping.")
    if not _bool(raw.get("enabled", False), "server.oidc.enabled"):
        return OidcConfig()

    ctx = "server.oidc"
    if raw.keys() - _CONFIG_FIELDS[ctx]:
        raise ConfigError(f"{ctx}: unknown key(s)")
    issuer = _oidc_url(raw.get("issuer"), f"{ctx}.issuer", issuer=True)
    redirect_uri = _optional_text(raw.get("redirect_uri"), f"{ctx}.redirect_uri")
    if redirect_uri is not None:
        redirect_uri = _oidc_url(redirect_uri, f"{ctx}.redirect_uri")
    method = _text(raw.get("token_auth_method", "client_secret_basic"), f"{ctx}.token_auth_method").strip()
    if method not in OIDC_TOKEN_AUTH_METHODS:
        raise ConfigError(
            f"{ctx}.token_auth_method: expected one of "
            f"{', '.join(OIDC_TOKEN_AUTH_METHODS)}"
        )
    scopes = _str_list(raw.get("scopes"), f"{ctx}.scopes") or [
        "openid", "email", "profile",
    ]
    if "openid" not in scopes:
        scopes.insert(0, "openid")

    allow_raw = raw.get("allow")
    if not isinstance(allow_raw, list) or not allow_raw:
        raise ConfigError(
            f"{ctx}.allow: at least one rule is required (nobody gets in otherwise)."
        )
    rules: list[OidcRule] = []
    for i, entry in enumerate(allow_raw):
        rctx = f"{ctx}.allow[{i}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{rctx}: expected a mapping.")
        # a misspelt `client` must not silently turn into an identity rule
        if entry.keys() - set(OIDC_RULE_KEYS):
            raise ConfigError(
                f"{rctx}: unknown key(s). "
                f"expected {', '.join(OIDC_RULE_KEYS)}."
            )
        rule = OidcRule(
            client=_oidc_rule_client(entry, rctx),
            emails=[e.lower() for e in _str_list(entry.get("emails"), f"{rctx}.emails")],
            groups=_str_list(entry.get("groups"), f"{rctx}.groups"),
            subjects=_str_list(entry.get("subjects"), f"{rctx}.subjects"),
        )
        if not (rule.emails or rule.groups or rule.subjects):
            raise ConfigError(
                f"{rctx}: list at least one of emails, groups or subjects."
            )
        rules.append(rule)

    return OidcConfig(
        enabled=True,
        issuer=issuer,
        client_id=_required(raw, "client_id", ctx).strip(),
        client_secret=_required(raw, "client_secret", ctx),
        scopes=scopes,
        label=(_optional_text(raw.get("label"), f"{ctx}.label") or "SSO").strip(),
        redirect_uri=redirect_uri,
        token_auth_method=method,
        groups_claim=_text(raw.get("groups_claim", "groups"), f"{ctx}.groups_claim").strip(),
        require_email_verified=_bool(raw.get("require_email_verified", True), "server.oidc.require_email_verified"),
        allow=rules,
    )


def _bool(value: Any, key: str = "boolean") -> bool:
    # The old loader treated an explicitly empty YAML scalar as false.
    # Missing keys still get their configured defaults at each call site.
    # In particular, do not newly enable self-update or SSH for an empty key.
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{key}: expected an explicit boolean value")


_TRUE_STRINGS = ("1", "true", "yes", "on")
_FALSE_STRINGS = ("", "0", "false", "no", "off")


def _verify_ssl(value: Any) -> bool | str:
    """Parse ``proxmox.verify_ssl``: a boolean or the path of a CA bundle.

    A path is the way to verify a cluster's self-signed certificate (copy
    ``/etc/pve/pve-root-ca.pem`` to the BeaconMCP host). Anything else is
    rejected: silently reading a mistyped path as ``false`` would turn TLS
    verification off without a word.
    """
    if isinstance(value, bool) or value is None:
        return bool(value)
    raw = str(value).strip()
    if raw.lower() in _TRUE_STRINGS:
        return True
    if raw.lower() in _FALSE_STRINGS:
        return False
    path = os.path.expanduser(raw)
    if os.path.isfile(path) or os.path.isdir(path):
        return path
    raise ConfigError(
        "proxmox.verify_ssl: expected true, false or an existing CA bundle path"
    )


def _parse_trusted_proxies(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(
            "server.trusted_proxies: must be a list of IPs/CIDRs or 'cloudflare'."
        )

    out: list[str] = []
    seen: set[str] = set()
    for i, item in enumerate(value):
        if not isinstance(item, str):
            raise ConfigError(
                f"server.trusted_proxies[{i}]: must be a string (IP, CIDR, or 'cloudflare')."
            )
        token = item.strip()
        if not token:
            raise ConfigError(f"server.trusted_proxies[{i}]: expected an IP, CIDR or cloudflare")
        if token.lower() == "cloudflare":
            for cidr in _CLOUDFLARE_PROXY_CIDRS:
                if cidr not in seen:
                    out.append(cidr)
                    seen.add(cidr)
            continue
        try:
            ipaddress.ip_network(token, strict=False)
        except ValueError:
            raise ConfigError(f"server.trusted_proxies[{i}]: expected an IP, CIDR or cloudflare") from None
        if token not in seen:
            out.append(token)
            seen.add(token)
    return out


def _strip_port(host: str) -> str:
    """Return ``host`` without a trailing ``:port`` component.

    Handles IPv6 bracket literals (``[::1]:8006`` -> ``[::1]``) and regular
    hostnames (``pve1.example.com:8006`` -> ``pve1.example.com``). Leaves
    the value unchanged when no port is present.
    """
    if not host:
        return host
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            return host[: end + 1]
        return host
    head, sep, tail = host.rpartition(":")
    if host.count(":") == 1 and sep and tail.isdigit():
        return head
    return host
