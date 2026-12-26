import argparse
import logging
import os
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from .health import MARKER, local_health_url as _local_health_url, matches as _healthy


def _configure_logging() -> None:
    """Wire root logging so ``logging.getLogger('beaconmcp.*')`` emits to stderr.

    Honours ``BEACONMCP_LOG_LEVEL`` (default ``INFO``). Runs once at CLI
    entry before any module-level ``_logger`` call can fire. Keeps the
    format compact so journalctl stays readable.
    """
    if not logging.getLogger().handlers:
        level_name = os.environ.get("BEACONMCP_LOG_LEVEL", "INFO").upper()
        level = logging.getLevelNamesMapping().get(level_name, logging.INFO)
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
            stream=sys.stderr,
        )


class _AuditHandler(logging.FileHandler):
    def _open(self):
        def private_file(path: str, flags: int) -> int:
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OSError("expected a dedicated log file")
                os.fchmod(fd, 0o600)
            except BaseException:
                os.close(fd)
                raise
            return fd

        return open(self.baseFilename, self.mode, encoding=self.encoding, opener=private_file)


def _configure_audit_log(config_path: str | None = None) -> None:
    """Route the ``beaconmcp.audit`` logger to a dedicated JSON-lines file.

    Resolution order: ``BEACONMCP_AUDIT_LOG`` env var, then
    ``server.audit_log`` from the YAML (``config_path``), then
    ``/opt/beaconmcp/audit.log``. Each :func:`beaconmcp.audit.emit` call
    already produces one JSON object, so the handler uses a bare
    ``%(message)s`` formatter. ``propagate`` is left on so the same line
    still reaches journalctl; set the value to ``-`` to disable the file
    and keep stderr only.

    Called by the commands that emit audit events (``serve``, ``auth
    revoke``) rather than at import, so a plain ``--help`` or
    ``validate-config`` never touches /opt.
    """
    audit_logger = logging.getLogger("beaconmcp.audit")
    if any(isinstance(h, logging.FileHandler) for h in audit_logger.handlers):
        return  # already wired
    path = (
        os.environ.get("BEACONMCP_AUDIT_LOG")
        or config_path
        or "/opt/beaconmcp/audit.log"
    ).strip()
    if not path or path == "-":
        return
    try:
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        handler = _AuditHandler(target, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        audit_logger.addHandler(handler)
        audit_logger.setLevel(logging.INFO)
    except Exception:  # noqa: BLE001 -- audit file is best-effort
        logging.getLogger("beaconmcp").warning(
            "could not open audit log at %s; auditing to stderr only", path,
        )


def _apply_legacy_env_shim() -> None:
    """Propagate deprecated TARKAMCP_* env vars to their BEACONMCP_* counterparts.

    Removed in the next minor release (2.1.0). Emits a one-line stderr warning
    the first time a legacy variable is seen so existing deployments keep
    working through one upgrade cycle.
    """
    legacy = [k for k in os.environ if k.startswith("TARKAMCP_")]
    if not legacy:
        return
    for key in legacy:
        new_key = "BEACONMCP_" + key[len("TARKAMCP_"):]
        if new_key not in os.environ:
            os.environ[new_key] = os.environ[key]
    logging.getLogger("beaconmcp").warning(
        "TARKAMCP_* environment variables are deprecated (found: %s). "
        "Rename to BEACONMCP_*; the legacy names will be removed in 2.1.",
        ", ".join(sorted(legacy)),
    )


_logger = logging.getLogger("beaconmcp")


# Edge header set by Cloudflare on every request it proxies. Its presence on a
# request that reached us *without* a usable Authorization header is the
# fingerprint of a Cloudflare WAF / Access / Bot-management rule stripping or
# blocking the header before it ever reached the app.
_CF_EDGE_HEADER = "cf-ray"
_CF_HINT = (
    "Request arrived via Cloudflare (cf-ray present) without an Authorization "
    "header -- a WAF/Access/Bot-Fight-Mode rule may be stripping or blocking it; "
    "see docs/cloudflare.md"
)

# A public /mcp endpoint gets scanned continuously, and every one of those
# unauthenticated hits carries a cf-ray. Logging each one hands any anonymous
# caller a journal-flooding lever, so the warning is throttled: it exists to
# tell an operator "your edge is eating the header", which one line per
# interval conveys just as well as ten thousand.
_CF_LOG_INTERVAL_SECONDS = 300.0
_cf_log_state = {"last": 0.0, "suppressed": 0}
_cf_log_lock = threading.Lock()

#: How long a stop waits for in-flight requests before cancelling them.
#: uvicorn waits forever by default, so one request that never finishes (a
#: stalled upload, a long tool call) held every restart until systemd's
#: 90 s stop timeout SIGKILLed the process, skipping the app's shutdown.
_SHUTDOWN_GRACE_SECONDS = 10


def _log_cloudflare_unauthorized(cf_ray: str) -> None:
    now = time.monotonic()
    with _cf_log_lock:
        elapsed = now - _cf_log_state["last"]
        if _cf_log_state["last"] and elapsed < _CF_LOG_INTERVAL_SECONDS:
            _cf_log_state["suppressed"] += 1
            return
        suppressed = _cf_log_state["suppressed"]
        _cf_log_state["last"] = now
        _cf_log_state["suppressed"] = 0

    _logger.warning(
        "Unauthorized MCP request proxied by Cloudflare (cf-ray=%s) with no "
        "valid Authorization header. A Cloudflare WAF/Access/Bot-Fight-Mode "
        "rule is likely stripping or blocking it. See docs/cloudflare.md.%s",
        cf_ray,
        f" ({suppressed} similar suppressed)" if suppressed else "",
    )


def _oauth_server_metadata(issuer: str, *, open_registration: bool = False) -> dict:
    """RFC 8414 authorization-server metadata for the main issuer."""
    # registration_endpoint only with open dcr (sso identity on): those
    # clients can only be authorized through sso. otherwise clients come
    # from the CLI or a dashboard slug
    extra = (
        {"registration_endpoint": f"{issuer}/oauth/register"}
        if open_registration else {}
    )
    return {
        **extra,
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code", "refresh_token", "client_credentials",
        ],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }


def _build_unauthorized_body(headers, *, error: str) -> dict:
    """Build the JSON body for a 401 on an MCP/OAuth-protected request.

    For a plain direct request (curl, a misconfigured client) the body stays
    minimal: ``{"error": "unauthorized"}``. When the request carries
    Cloudflare's ``cf-ray`` edge header but no usable bearer, that strongly
    signals an edge rule ate the ``Authorization`` header, so we enrich the
    body with a ``hint`` pointing at the Cloudflare guide and emit a throttled
    warning (the operator sees this in ``journalctl -u beaconmcp``). The 401
    status and ``WWW-Authenticate`` header are set by the caller and never
    change -- OAuth discovery depends on them.
    """
    body: dict[str, str] = {"error": error}
    cf_ray = headers.get(_CF_EDGE_HEADER)
    if cf_ray:
        body["hint"] = _CF_HINT
        _log_cloudflare_unauthorized(cf_ray)
    return body


def main():
    parser = argparse.ArgumentParser(description="BeaconMCP - Proxmox MCP Server")
    sub = parser.add_subparsers(dest="command")

    # --- serve (default) ---
    doctor_parser = sub.add_parser("doctor", help="Check Proxmox version, SSH echo (may pin host keys) and BMC power")
    doctor_parser.add_argument(
        "--config", type=Path, default=None,
        help="Path to beaconmcp.yaml (overrides BEACONMCP_CONFIG and the default search)",
    )

    serve_parser = sub.add_parser("serve", help="Start the MCP HTTP server")
    serve_parser.add_argument("--config", type=Path, help="Path to beaconmcp.yaml")
    # No argparse defaults here: _cmd_serve falls back to BEACONMCP_PORT /
    # BEACONMCP_HOST, then server.port / server.host from the YAML. A default
    # on the flag would always win and silently ignore the YAML value.
    serve_parser.add_argument(
        "--port", type=int, default=None,
        help="HTTP port (default: BEACONMCP_PORT, then server.port, then 8420)",
    )
    serve_parser.add_argument(
        "--host", default=None,
        help="HTTP bind address (default: BEACONMCP_HOST, then server.host, then 0.0.0.0)",
    )

    # --- validate-config ---
    validate_parser = sub.add_parser(
        "validate-config", help="Parse and print the resolved config (secrets redacted)"
    )
    validate_parser.add_argument(
        "--config", type=Path, default=None,
        help="Path to beaconmcp.yaml (overrides BEACONMCP_CONFIG and the default search)",
    )

    # --- check-startup (self-update gate) ---
    check_parser = sub.add_parser(
        "check-startup",
        help="Load the config and build the whole server without serving it "
             "(the gate a self-update must pass before restarting)",
    )
    check_parser.add_argument(
        "--config", type=Path, default=None,
        help="Path to beaconmcp.yaml (overrides BEACONMCP_CONFIG and the default search)",
    )

    # --- init (interactive TUI wizard) ---
    init_parser = sub.add_parser(
        "init",
        help="Interactive editor for beaconmcp.yaml (requires the wizard extra)",
    )
    init_parser.add_argument(
        "--config", type=Path, default=None,
        help="YAML path to create or edit (default: ./beaconmcp.yaml)",
    )
    init_parser.add_argument(
        "--env", type=Path,
        help="File for missing placeholders (default: .env beside the YAML)",
    )
    init_parser.add_argument(
        "--blank", action="store_true",
        help="Start from an empty draft even if the YAML already exists "
             "(the existing file is only overwritten when you save)",
    )

    # --- auth ---
    auth_parser = sub.add_parser("auth", help="Manage OAuth client credentials")
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True)

    create_parser = auth_sub.add_parser("create", help="Create a new client")
    create_parser.add_argument("--name", required=True, help="Client name (e.g. 'Assistant Web', 'My iPhone')")
    create_parser.add_argument("--clients-file", type=Path, default=None, help="Path to clients.json")

    list_parser = auth_sub.add_parser("list", help="List all clients")
    list_parser.add_argument("--clients-file", type=Path, default=None, help="Path to clients.json")

    revoke_parser = auth_sub.add_parser("revoke", help="Revoke a client")
    revoke_parser.add_argument("client_id", help="Client ID to revoke")
    revoke_parser.add_argument("--clients-file", type=Path, default=None, help="Path to clients.json")
    for action in (create_parser, list_parser, revoke_parser):
        action.add_argument("--config", type=Path, help="Read client settings from this YAML file")

    args = parser.parse_args()

    from .config import ConfigError

    try:
        _load_environment(args)
        _dispatch(args)
    except ConfigError as exc:
        parser.exit(1, f"ERROR: {exc}\n")
    except (OSError, UnicodeError) as exc:
        parser.exit(1, f"ERROR: cannot access configuration or state ({type(exc).__name__}). Check permissions and file formats.\n")


def _load_environment(args) -> None:
    # server.py reads config while importing, so resolve the selected directory first
    override = getattr(args, "config", None)
    config = override or os.environ.get("BEACONMCP_CONFIG") or os.environ.get("TARKAMCP_CONFIG")
    if config is None and args.command != "init" and not Path("beaconmcp.yaml").exists():
        system = Path("/etc/beaconmcp/config.yaml")
        if system.exists():
            config = system
    selected = Path(config or "beaconmcp.yaml")
    env_path = getattr(args, "env", None) or selected.parent / ".env"
    load_dotenv(dotenv_path=env_path, override=False)
    if override is not None and args.command != "init":
        os.environ["BEACONMCP_CONFIG"] = str(override)
    _apply_legacy_env_shim()
    _configure_logging()


def _dispatch(args) -> None:
    if args.command is None or args.command == "serve":
        _cmd_serve(args)
    elif args.command == "auth":
        _cmd_auth(args)
    elif args.command == "doctor":
        _cmd_doctor(args)
    elif args.command == "validate-config":
        _cmd_validate_config(args)
    elif args.command == "check-startup":
        _cmd_check_startup(args)
    elif args.command == "init":
        _cmd_init(args)


def _cmd_init(args):
    from .wizard import run_wizard

    yaml_path = args.config if args.config else Path(os.environ.get("BEACONMCP_CONFIG", "beaconmcp.yaml"))
    env_path = args.env or yaml_path.parent / ".env"
    sys.exit(run_wizard(yaml_path=yaml_path, env_path=env_path, start_blank=args.blank))



def _valid_pve_token_id(identifier: str) -> bool:
    account, _, token = identifier.partition("!")
    user, _, realm = account.rpartition("@")
    return bool(user and realm and token and "!" not in token and not any(c.isspace() for c in identifier))


def _cmd_doctor(args):
    import asyncio
    import re
    from collections import Counter

    from .bmc import build_registry, diagnose_device
    from .config import Config
    from .dashboard.passkeys import webauthn_installed
    from .proxmox.client import ProxmoxClient
    from .ssh.client import SSHClient, host_key_policy

    cfg = Config.load(config_path=args.config).effective()
    counts = Counter()

    def report(status: str, label: str, message: str) -> None:
        counts[status] += 1
        print(f"{status.upper():7} {label}: {message}")

    print("BeaconMCP connectivity checks")
    if error := _dashboard_key_error(cfg):
        report("error", "Dashboard", error)
    if cfg.features.dashboard.enabled and cfg.features.dashboard.mcp_mode == "remote":
        report("warning", "Dashboard", "Chat requires local MCP mode.")

    if cfg.pve_nodes:
        proxmox = ProxmoxClient(cfg)
        for node in cfg.pve_nodes:
            label = f"Proxmox {node.name}"
            if not _valid_pve_token_id(node.token_id):
                report("error", label, "Expected token_id in user@realm!name format.")
                continue
            try:
                reply = proxmox.get(node.name, "version")
            except Exception:
                reply = None
            version = reply.get("version") if isinstance(reply, dict) and "error" not in reply else None
            if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,4}(?:[.-][0-9]{1,6}){1,4}", version):
                report("error", label, "No valid version response. Check API address, TLS and credentials.")
            elif cfg.verify_ssl is False:
                report("warning", label, f"PVE {version} responded without certificate verification.")
            else:
                report("ok", label, f"PVE {version} responded.")

    async def check_remote() -> None:
        if cfg.ssh_available:
            client = SSHClient(cfg)
            for host in cfg.ssh.hosts:
                label = f"SSH {host.name}"
                mode = host_key_policy(cfg, host).mode
                if mode == "tofu":
                    print(f"        {label} pins new host keys on first use.")
                try:
                    async with asyncio.timeout(10):
                        reply = await client.exec_command(host.name, "echo OK", timeout=5)
                    success = (
                        isinstance(reply, dict) and "error" not in reply and reply.get("exit_code") == 0
                        and isinstance(reply.get("stdout"), str) and reply["stdout"].strip() == "OK"
                    )
                except Exception:
                    success = False
                if not success:
                    report("error", label, "No successful echo. Check the host key, login and shell access.")
                elif mode == "any":
                    report("warning", label, "Echo succeeded without verifying the SSH host key.")
                else:
                    report("ok", label, "Echo succeeded.")
        elif cfg.ssh:
            print("        SSH disabled. Skipping configured hosts.")

        if cfg.bmc_devices:
            registry = build_registry(cfg)
            for device in cfg.bmc_devices:
                result = await diagnose_device(registry, device.id, timeout=8.0)
                label = f"BMC {device.id}"
                state = result["power_status"]
                prefix = f"power {state}. " if state != "unknown" else ""
                report(result["status"], label, prefix + result["message"])
                if result["suggestion"]:
                    print("        " + result["suggestion"])

    asyncio.run(check_remote())
    if webauthn_installed():
        report("ok", "Passkeys", "webauthn installed. Browser support also requires HTTPS or loopback.")
    else:
        report("warning", "Passkeys", "webauthn missing. From a reviewed checkout run python -m pip install -c constraints.txt .")
    print(f"{counts['ok']} passed, {counts['warning']} warnings, {counts['error']} failed.")
    if counts["error"]:
        sys.exit(1)


def _dashboard_key_error(cfg) -> str | None:
    if not cfg.features.dashboard.enabled:
        return None
    if not (cfg.server.session_key or "").strip():
        return "BEACONMCP_SESSION_KEY is required to enable the dashboard. Generate once with openssl rand -base64 32."
    from .dashboard.session import load_session_key

    try:
        load_session_key(cfg.server.session_key)
    except RuntimeError:
        return "BEACONMCP_SESSION_KEY must be 32 bytes encoded as base64."
    return None


def _cmd_validate_config(args):
    import yaml

    from .config import Config

    cfg = Config.load(config_path=args.config).effective()
    if error := _dashboard_key_error(cfg):
        print(f"WARNING: {error}", file=sys.stderr)
    if any(not _valid_pve_token_id(node.token_id) for node in cfg.pve_nodes):
        print("WARNING: Proxmox token_id must use user@realm!name format.", file=sys.stderr)
    if (cfg.pve_nodes and cfg.verify_ssl is False) or any(
        not device.verify_tls and device.type != "ipmi" for device in cfg.bmc_devices
    ):
        print("WARNING: TLS certificate checks are disabled on some infrastructure endpoints.", file=sys.stderr)
    if cfg.features.dashboard.enabled and cfg.features.dashboard.mcp_mode == "remote":
        print("WARNING: dashboard chat requires local MCP mode.", file=sys.stderr)

    print(yaml.safe_dump(cfg.redacted(), sort_keys=False, allow_unicode=True))
    print(
        f"OK: loaded {len(cfg.pve_nodes)} Proxmox node(s), "
        f"{len(cfg.bmc_devices)} BMC device(s), "
        f"SSH {'enabled' if cfg.ssh_available else 'disabled'}, "
        f"dashboard {'enabled' if cfg.features.dashboard.enabled else 'disabled'}.",
        file=sys.stderr,
    )


def _cmd_check_startup(args):
    """Import every module and build the HTTP app against this config.

    This is the gate a self-update must pass before it restarts the
    service: ``validate-config`` only imports ``config.py``, so a broken
    import anywhere else would sail through it and take the server down.
    Nothing is served and no live state is touched: the token store, the
    dashboard database and the audit log point at a scratch directory, and
    the clients file is a copy.
    """
    import shutil
    import tempfile
    from .config import Config, ConfigError

    cfg = Config.load(config_path=args.config).effective()
    if error := _dashboard_key_error(cfg):
        raise ConfigError(f"the server does not start with this configuration. {error}")

    with tempfile.TemporaryDirectory(prefix="beaconmcp-check-") as tmp:
        scratch = Path(tmp)
        clients_src = cfg.server.clients_file
        clients_copy = scratch / "clients.json"
        if clients_src.is_file():
            shutil.copyfile(clients_src, clients_copy)
        os.environ["BEACONMCP_CLIENTS_FILE"] = str(clients_copy)
        os.environ["BEACONMCP_TOKENS_DB"] = str(scratch / "tokens.db")
        os.environ["BEACONMCP_DASHBOARD_DB"] = str(scratch / "dashboard.db")
        os.environ["BEACONMCP_AUDIT_LOG"] = "-"
        try:
            import asyncio

            import httpx

            from .server import mcp

            app = _run_http(mcp, "127.0.0.1", 0, serve=False)

            async def _probe() -> httpx.Response:
                # Run the app's lifespan too: that is where the MCP session
                # manager starts, and a failure there is a failed start.
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://127.0.0.1",
                    ) as http:
                        return await http.get("/health")

            response = asyncio.run(_probe())
            if not _healthy(response.status_code, response.content):
                raise RuntimeError(f"Unexpected /health response (HTTP {response.status_code})")
        except Exception as exc:
            raise ConfigError(
                f"the server does not start with this configuration ({type(exc).__name__}). "
                "Check dependencies, client registry and state permissions."
            ) from None
    print("OK: configuration loads, every module imports and /health answers.")


def _cmd_serve(args):
    from .config import ConfigError
    from .server import config, mcp

    cfg = config.effective(host=getattr(args, "host", None), port=getattr(args, "port", None))
    if error := _dashboard_key_error(cfg):
        raise ConfigError(error)
    _configure_audit_log(cfg.server.audit_log)
    _run_http(mcp, cfg.server.host, cfg.server.port)


def _terminal_text(value: str) -> str:
    return "".join(char if char.isprintable() else "?" for char in value)


def _cmd_auth(args):
    from .auth import OPEN_DCR_SOURCE, ClientStore
    from .config import Config, ConfigError

    clients = Config.resolve_clients_file(getattr(args, "clients_file", None))
    store = ClientStore(clients)

    if args.auth_command == "create":
        import pyotp
        import qrcode

        if not args.name.strip() or not args.name.isprintable():
            raise ConfigError("--name must contain printable text")
        client_id, client_secret, totp_secret = store.create(args.name)
        provisioning_uri = pyotp.TOTP(totp_secret).provisioning_uri(
            name=client_id, issuer_name="BeaconMCP"
        )
        qr = qrcode.QRCode(border=1)
        qr.add_data(provisioning_uri)
        qr.make(fit=True)

        print()
        print("  Client created.")
        print()
        print(f"  Name:          {args.name}")
        print(f"  Client ID:     {client_id}")
        print(f"  Client Secret: {client_secret}")
        print()
        print("  --- 2FA / Authenticator app ---")
        print("  Scan this QR code with your authenticator (Google Authenticator, Authy, 1Password, ...):")
        print()
        qr.print_ascii(invert=True)
        print()
        print(f"  Manual seed (if the scan fails) : {totp_secret}")
        print(f"  otpauth URI                     : {provisioning_uri}")
        print()
        print("  The Client Secret and the TOTP seed are NOT shown again.")
        print("  Save them now or you will have to recreate the client.")
        print()

    elif args.auth_command == "list":
        clients = store.list_clients()
        if not clients:
            print("No clients registered.")
            return
        print(f"\n{'Client ID':<30} {'Name':<25} {'Kind':<10} {'Created'}")
        print("-" * 86)
        from datetime import datetime
        for c in clients:
            try:
                created = datetime.fromtimestamp(c["created_at"]).strftime("%Y-%m-%d %H:%M")
            except (ValueError, OverflowError, OSError):
                created = "unknown"
            if c.get("sso_subject"):
                kind = "sso user"
            elif c.get("registration_source") == OPEN_DCR_SOURCE:
                kind = "dcr"
            elif c.get("owner_client_id"):
                kind = "connector"
            else:
                kind = "builtin"
            print(f"{_terminal_text(c['client_id']):<30} {_terminal_text(c['name'][:25]):<25} {kind:<10} {created}")
            if c.get("sso_subject"):
                # the name comes from the IdP; the subject is what identifies them
                print(f"{'':<30} sso subject: {_terminal_text(c['sso_subject'])}")
        print()

    elif args.auth_command == "revoke":
        from . import audit

        if not args.client_id.isprintable():
            raise ConfigError("expected a printable client ID")
        _configure_audit_log(Config.resolve_auth_audit_log(clients))
        if store.revoke(args.client_id):
            audit.emit("auth.client.revoke", client_id=args.client_id, via="cli")
            print(f"Client {args.client_id} revoked.")
        else:
            print(f"Client {args.client_id} not found.")
            sys.exit(1)


_METRICS_EXACT_PATHS = frozenset({
    "/", "/mcp", "/health", "/metrics",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/oauth/authorize", "/oauth/authorize/finalize",
    "/oauth/passkey/options", "/oauth/passkey/verify",
    "/oauth/passkey/register/options", "/oauth/passkey/register/verify",
    "/oauth/token", "/oauth/register", "/oauth/logo/generic",
    "/oauth/oidc/start", "/oauth/oidc/callback",
})
# Checked in order; the first prefix wins and its stripped form is the label.
# The variable tail is a credential or a slug (single-use capability) for
# several of these, so it must never reach the label.
_METRICS_PREFIXES = (
    "/app/api/conversations",
    "/app/",
    "/static/",
    "/transfers/upload/",
    "/transfers/download/",
    "/oauth/logo/",
    "/mcp/c/",
    "/.well-known/oauth-protected-resource/mcp/c/",
    "/.well-known/oauth-authorization-server/as/",
    "/oauth/register/c/",
)


def _metrics_path_label(path: str) -> str:
    """Closed-set label for beaconmcp_http_requests_total.

    The middleware runs before auth, so unauthenticated probes of arbitrary
    paths must not create new series. Anything unknown is ``other``.
    """
    if path in _METRICS_EXACT_PATHS:
        return path
    for prefix in _METRICS_PREFIXES:
        if path.startswith(prefix):
            return prefix.rstrip("/")
    return "other"


def _run_http(mcp, host: str, port: int, *, serve: bool = True):
    """Run the MCP server over Streamable HTTP with OAuth client credentials.

    ``serve=False`` builds and returns the Starlette app without printing
    the banner or binding a port (``beaconmcp check-startup``).
    """
    import asyncio
    import datetime as _dt
    import secrets
    import sqlite3
    import uvicorn
    from contextlib import asynccontextmanager
    from dataclasses import dataclass
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
    from starlette.routing import Mount, Route

    from urllib.parse import urlencode

    from . import audit
    from . import auth
    from . import access, confirm, oauth_ui
    from . import oidc
    from .client_identity import LogoResolver, identify
    from . import transfers
    from .auth import (
        TOTP_REPLAY_MESSAGE,
        ClientStore,
        CodeStore,
        RefreshTokenError,
        TokenStore,
        TotpResult,
        current_bearer_token,
    )
    from .hostguard import HostGuardMiddleware
    from .ratelimit import (
        RateLimiter,
        TotpLockout,
        client_ip,
        forwarded_host,
        forwarded_scheme,
    )
    from .server import config, transport_security
    from . import updates

    updates.configure(config.features.updates, health_url=_local_health_url(host, port), capture_startup=serve)
    # The same list the SDK enforces for CORS, including its built-in default
    # when beaconmcp.yaml leaves server.allowed_origins empty: OAuth
    # redirects to claude.ai must keep working out of the box.
    redirect_origins = list(transport_security.allowed_origins or [])

    from .metrics import REGISTRY, auth_events, http_requests

    class MetricsMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            path = _metrics_path_label(request.url.path)

            try:
                response = await call_next(request)
                status = str(response.status_code)
                return response
            except Exception:
                status = "500"
                raise
            finally:
                http_requests.inc(path=path, status=status)

    # Per-IP rate limit for auth-adjacent endpoints. Numbers sized so a
    # human-driven login (with a few retries) always fits, while automated
    # brute-force dies fast. TOTP lockout already guards per-client; this
    # covers the "wrong client_id" probing the TOTP guard can't see.
    _token_limiter = RateLimiter(limit=30, window_seconds=60.0)
    _login_limiter = RateLimiter(limit=10, window_seconds=60.0)

    from .config import ConfigError, StatePathError
    try:
        settings = config.effective(host=host, port=port or None).server
    except StatePathError as exc:
        kind = "token storage" if exc.field == "server.tokens_db" else "state storage"
        raise OSError(f"Invalid {kind}. {exc}") from exc
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    clients_path = settings.clients_file
    client_store = ClientStore(clients_path)
    token_store = TokenStore(
        db_path=settings.tokens_db,
        require_persistence=True,
        named_token_ttl=settings.named_token_ttl,
        refresh_token_ttl=settings.refresh_token_ttl,
    )
    # a readable empty registry can mean the last client was revoked offline
    known_clients = client_store.known_client_ids()
    if known_clients is not None:
        token_store.prune_unknown_clients(known_clients)
    # ...and of clients deleted while it is up: ``beaconmcp auth revoke``
    # rewrites clients.json from another process, the store notices at the
    # next lookup and hands us the survivors.
    client_store.on_clients_removed = token_store.prune_unknown_clients
    code_store = CodeStore()
    logo_resolver = LogoResolver(clients_path.parent / "logo-cache")

    # Shared dashboard SQLite handle. Three features live in it -- sessions,
    # DCR bootstrap slugs and passkeys -- and /oauth/authorize wants the
    # passkey table even on deployments that keep the dashboard off, so the
    # handle is opened here rather than inside the dashboard builder.
    from . import dashboard as _dashboard_mod
    from .dashboard import passkeys as passkeys_mod
    from .dashboard.db import Database as _Database

    shared_database = None
    _database_required = (
        _dashboard_mod.is_enabled(config.features.dashboard.enabled) or config.server.allow_dynamic_registration
    )
    try:
        shared_database = _Database()
    except Exception as exc:  # noqa: BLE001
        if _database_required:
            raise
        # Dashboard off and no writable database: passkeys are simply not
        # offered. Never a reason to refuse to boot the MCP server.
        logging.getLogger("beaconmcp").warning(
            "passkey storage unavailable (%s); passkeys disabled", exc,
        )

    passkey_service = passkeys_mod.PasskeyService(
        passkeys_mod.PasskeyStore(shared_database)
        if shared_database is not None
        else None,
        trusted_proxies=tuple(config.server.trusted_proxies),
    )
    # Share the TokenStore with MCP tools so security_end_session can revoke
    # the caller's bearer without an import cycle.
    auth.register_token_store(token_store)

    # sso via an external OIDC IdP (server.oidc), None when off. discovery is
    # lazy so a down IdP never blocks boot, TOTP / passkeys keep working.
    oidc_provider = (
        oidc.OidcProvider(config.server.oidc) if config.server.oidc.enabled else None
    )
    # anyone may register a client, but only an sso identity can authorize it
    open_dcr_enabled = (
        config.server.allow_dynamic_registration and config.server.sso_identity
    )
    # filled by the dashboard: finishes a dashboard sso sign-in
    sso_hooks: dict[str, Any] = {}

    # In-memory TOTP brute-force guard, keyed on (client_id, source IP): 5
    # wrong codes from one IP lock that IP out for 5 minutes, and 10 from any
    # mix of IPs lock the client's TOTP (passkeys stay usable). Keyed on
    # client_id alone, anyone who knew a client_id could lock its owner out
    # of every 2FA path.
    totp_lockout = TotpLockout(per_source=5, per_client=10, lockout_seconds=300)

    # A derived (DCR) client checks codes against its owner's seed, so the
    # lockout is keyed on the seed owner: otherwise every derived client_id
    # would get its own guess budget against the same seed.
    def _seed_owner(client_id: str) -> str:
        client = client_store.get(client_id)
        if client is not None and client.owner_client_id:
            return client.owner_client_id
        return client_id

    def totp_locked(client_id: str, ip: str | None = None) -> bool:
        return totp_lockout.locked(_seed_owner(client_id), ip)

    def totp_record_failure(client_id: str, ip: str | None = None) -> None:
        totp_lockout.record_failure(_seed_owner(client_id), ip)

    def totp_record_success(client_id: str, ip: str | None = None) -> None:
        totp_lockout.record_success(_seed_owner(client_id), ip)

    def _ip(request: Request) -> str:
        return client_ip(request, tuple(config.server.trusted_proxies))

    def _issuer(request: Request) -> str:
        # host needs an explicit proxy, scheme also supports local TLS terminators
        trusted = tuple(config.server.trusted_proxies)
        scheme = forwarded_scheme(request, trusted)
        host_header = forwarded_host(request, trusted)
        return f"{scheme}://{host_header}"

    async def oauth_metadata(request: Request) -> Response:
        return JSONResponse(_oauth_server_metadata(
            _issuer(request), open_registration=open_dcr_enabled,
        ))

    async def protected_resource_metadata(request: Request) -> Response:
        # RFC 9728 - required by the MCP 2025-06-18 spec so that clients
        # (Assistant Web in particular) can discover which authorization server
        # protects the /mcp resource. We act as our own authorization server.
        issuer = _issuer(request)
        return JSONResponse({
            "resource": f"{issuer}/mcp",
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
        })

    def _oauth_fields(raw: Any) -> dict[str, str]:
        from collections.abc import Mapping

        if not isinstance(raw, Mapping):
            return {}
        if hasattr(raw, "multi_items") and len(raw.multi_items()) != len(raw):
            return {}
        if "resource" in raw and not isinstance(raw["resource"], str):
            return {}
        return {key: value for key, value in raw.items() if isinstance(value, str)}

    def _valid_target(request: Request, client: auth.Client, params: dict[str, str]) -> bool:
        # older clients omit resource and both advertised paths serve the same MCP server
        if "resource" not in params:
            return True
        canonical = f"{_issuer(request)}/mcp"
        if params["resource"] == canonical:
            return True
        source, _, slug = (client.registration_source or "").partition(":")
        return source == "chatgpt" and bool(slug) and params["resource"] == f"{canonical}/c/{slug}"

    def _validate_authorize_params(
        request: Request,
        params: dict[str, str],
    ) -> tuple[dict[str, str], Response | None]:
        """Validate the standard OAuth2 authorize parameters.

        Returns ``(normalized, error_response)``. If ``error_response`` is not
        None it must be returned directly without redirecting, because until
        client_id and redirect_uri are trusted we cannot send the user back
        to an attacker-controlled URL (OAuth 2.1 §4.1.2.1).
        """
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        state = params.get("state", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")

        if not params:
            return {}, JSONResponse({"error": "invalid_request"}, status_code=400)
        if response_type != "code":
            return {}, JSONResponse({"error": "unsupported_response_type"}, status_code=400)
        registered = client_store.get(client_id)
        if registered is None:
            return {}, JSONResponse({"error": "unauthorized_client"}, status_code=400)
        if not _valid_target(request, registered, params):
            return {}, JSONResponse({"error": "invalid_target"}, status_code=400)
        if (
            registered.redirect_uris is not None
            and not auth.redirect_uri_registered(redirect_uri, registered.redirect_uris)
        ):
            return {}, JSONResponse({"error": "invalid_request", "error_description": "redirect_uri not registered for client"}, status_code=400)
        if not auth.is_trusted_redirect_uri(redirect_uri, redirect_origins, allow_custom_scheme=False):
            return {}, JSONResponse(
                {"error": "invalid_request",
                 "error_description": (
                     "Use a registered HTTPS callback on a trusted origin "
                     "or a local loopback HTTP callback."
                 )},
                status_code=400,
            )
        if not auth.valid_pkce_challenge(code_challenge) or code_challenge_method != "S256":
            return {}, JSONResponse(
                {"error": "invalid_request", "error_description": "PKCE with S256 is required"},
                status_code=400,
            )

        return (
            {
                "response_type": response_type,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method,
                **({"resource": params["resource"]} if "resource" in params else {}),
            },
            None,
        )

    def _consent_for(owner_id: str) -> access.Consent:
        policy = config.server.access
        return access.Consent(owner_id, policy.role(owner_id) if policy else "admin")

    @dataclass(frozen=True)
    class _Review:
        params: dict[str, str]
        expires_at: float
        consent: access.Consent
        via_oidc: bool
        bind_owner: bool

    # single-use tickets die on restart and the 60 s code TTL starts only on approval
    pending_authorizations: dict[str, _Review] = {}
    PENDING_AUTHORIZATION_TTL = 600.0

    def _prune_pending() -> None:
        now = time.time()
        for key in [k for k, entry in pending_authorizations.items() if now >= entry.expires_at]:
            del pending_authorizations[key]

    def _passkey_owner(client_id: str) -> str:
        """Client whose passkeys guard ``client_id``.

        Mirrors the TOTP delegation in :meth:`ClientStore.check_totp`: a
        dynamically-registered client (ChatGPT and friends) has no second
        factor of its own, so the human owner's passkeys authorize it.
        """
        client = client_store.get(client_id)
        if client is not None and client.owner_client_id:
            return client.owner_client_id
        return client_id

    def _sso_owned(client_id: str) -> bool:
        """sso user, its connectors, or an open dcr client: sso is the only way in."""
        client = client_store.get(client_id)
        if client is None:
            return False
        if client.is_sso_user or client.is_open_dcr:
            return True
        owner = client_store.get(client.owner_client_id) if client.owner_client_id else None
        return owner is not None and owner.is_sso_user

    def _builtin_factors(client_id: str) -> bool:
        """TOTP / passkeys usable for this client on /oauth/authorize."""
        return config.server.builtin_login and not _sso_owned(client_id)

    def _oidc_label_for(client_id: str) -> str | None:
        """button label when sso can authorize this client, else None (no button)."""
        if oidc_provider is None:
            return None
        if _sso_owned(client_id):
            return config.server.oidc.label if config.server.sso_identity else None
        if oidc_provider.covers(client_id, _passkey_owner(client_id)):
            return config.server.oidc.label
        return None

    def _sso_display_name(claims: dict[str, Any]) -> str:
        # an unverified email is whatever the user typed at the IdP: not a label
        # an admin should trust in `auth list`
        keys = ("email", "name", "preferred_username")
        if config.server.oidc.require_email_verified and claims.get("email_verified") is not True:
            keys = ("name", "preferred_username")
        for key in keys:
            value = claims.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return str(claims.get("sub") or "")

    def _sso_user_for(claims: dict[str, Any]) -> str | None:
        """hidden client of this sso account, when an identity rule lets it in."""
        if (
            oidc_provider is None or not config.server.sso_identity
            or not oidc_provider.identity_allowed(claims)
        ):
            return None
        return client_store.ensure_sso_user(
            oidc_provider.subject_key(claims), _sso_display_name(claims),
        )

    def _sso_rule_for(
        client_id: str, claims: dict[str, Any],
    ) -> tuple[str | None, str | None]:
        """``(rule, bind_owner)``. rule: a client id, ``*``, or ``user`` (sso
        identity), None = refused. bind_owner: the sso user that takes this
        unowned open dcr client once the human clicks finish (not before: the
        IdP round trip alone must not change anything)."""
        assert oidc_provider is not None
        if not _sso_owned(client_id):
            rule = oidc_provider.matching_rule(
                claims, client_id, _passkey_owner(client_id),
            )
            return rule, None
        user = _sso_user_for(claims)
        client = client_store.get(client_id)
        if user is None or client is None:
            return None, None
        if client.is_sso_user:
            return ("user" if client.client_id == user else None), None
        if client.is_open_dcr and client.owner_client_id is None:
            return "user", user
        return ("user" if client.owner_client_id == user else None), None

    def _authorize_passkeys_enabled(request: Request, client_id: str) -> bool:
        if passkey_service is None or not passkey_service.available:
            return False
        return passkeys_mod.is_secure_context(
            request, tuple(config.server.trusted_proxies),
        )

    def _wants_json_authorize(request: Request) -> bool:
        return request.headers.get("x-beaconmcp-mode", "") == "json"

    def _review_role(ticket: str | None) -> str | None:
        if ticket:
            return pending_authorizations[ticket].consent.role
        return "admin" if config.server.access is None else None

    def _permission_context() -> dict:
        return {
            "kinds": oauth_ui.capability_kinds(
                proxmox=bool(config.pve_nodes), bmc=bool(config.bmc_devices), ssh=config.ssh_available,
            ),
            "strict": config.server.confirm_strict,
            "power_confirmed": {"bmc_power_off", "bmc_power_reset"} <= confirm.active_tools(),
            "self_updates": config.features.updates.enabled and config.features.updates.allow_self_update,
        }

    def _authorize_page(
        normalized: dict[str, str],
        *,
        request: Request,
        error: str | None = None,
        locked: bool = False,
        ticket: str | None = None,
        access_expires_at: float | None = None,
        ticket_expires_at: float | None = None,
        via_oidc: bool = False,
    ) -> HTMLResponse:
        client_id = normalized["client_id"]
        client_name = client_store.get_name(client_id) or client_id
        approved = ticket is not None
        builtin_on = _builtin_factors(client_id)
        passkeys_on = builtin_on and _authorize_passkeys_enabled(request, client_id)
        banner = error or ""
        if locked and builtin_on:
            banner = "Too many attempts. Reload in 5 minutes to use a code."

        def _fmt(ts: float | None) -> str:
            if not ts:
                return ""
            return _dt.datetime.fromtimestamp(ts, _dt.UTC).strftime("%d %b %Y at %H:%M UTC")

        redirect_uri = normalized.get("redirect_uri", "")
        client = client_store.get(client_id)
        identity = identify(redirect_uri=redirect_uri, registered_name=client_name)
        logo_url = logo_resolver.url_for(
            identity,
            logo_uri=(client.logo_uri or "") if client else "",
            website_url=(client.client_uri or "") if client else "",
        )
        page = oauth_ui.render_authorize_page(
            host=forwarded_host(request, tuple(config.server.trusted_proxies)),
            client_id=client_id,
            client_name=identity.name if identity.key else client_name,
            logo_url=logo_url,
            redirect_uri=redirect_uri,
            role=_review_role(ticket),
            **_permission_context(),
            params=normalized,
            banner=banner,
            via_oidc=via_oidc,
            locked=locked,
            approved=approved,
            passkeys_on=passkeys_on,
            builtin_on=builtin_on,
            oidc_label=None if approved else _oidc_label_for(client_id),
            ticket=ticket or "",
            access_expiry=_fmt(access_expires_at),
            ticket_expiry=_fmt(ticket_expires_at),
        )
        return HTMLResponse(page, headers=oauth_ui.SECURITY_HEADERS)

    def _sensitive_json(payload: dict[str, Any], *, status_code: int = 200) -> Response:
        return JSONResponse(
            payload, status_code=status_code,
            headers=oauth_ui.SENSITIVE_HEADERS,
        )

    async def _auth_unavailable(_request: Request, _exc: Exception) -> Response:
        logging.getLogger("beaconmcp.auth").error("authentication storage unavailable")
        return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)

    def _authorize_redirect(normalized: dict[str, str], consent: access.Consent) -> Response:
        """Mint the authorization code and bounce back to the OAuth client."""
        redirect_uri = normalized["redirect_uri"]
        code = code_store.issue(
            normalized["client_id"],
            redirect_uri,
            normalized["code_challenge"],
            normalized["code_challenge_method"],
            consent=consent,
        )
        return _authorization_callback(normalized, {"code": code})

    def _authorization_callback(normalized: dict[str, str], query: dict[str, str]) -> Response:
        redirect_uri = normalized["redirect_uri"]
        if normalized["state"]:
            query["state"] = normalized["state"]
        _, question, existing = redirect_uri.partition("?")
        sep = "?" if not question else "&" if existing else ""
        location = f"{redirect_uri}{sep}{urlencode(query)}"
        return Response(status_code=302, headers={
            "Location": location, **oauth_ui.SENSITIVE_HEADERS,
        })

    def _authorize_approved(
        request: Request, normalized: dict[str, str], *, verified_owner: str | None,
        as_json: bool = False,
        bind_owner: str | None = None, via_oidc: bool = False,
    ) -> Response:
        current = client_store.identity_for(normalized["client_id"], require_current=True)
        owner = bind_owner or verified_owner
        if not owner or (current != owner and not (current is None and bind_owner)):
            return _sensitive_json({"error": "access_denied"}, status_code=403)
        _prune_pending()
        ticket = secrets.token_urlsafe(32)
        ticket_expires_at = time.time() + PENDING_AUTHORIZATION_TTL
        pending_authorizations[ticket] = _Review(
            dict(normalized), ticket_expires_at, _consent_for(owner), via_oidc, bind_owner is not None,
        )
        access_expires_at = time.time() + TokenStore.TOKEN_TTL
        if as_json or _wants_json_authorize(request):
            role = _review_role(ticket)
            return _sensitive_json({
                "ok": True,
                "role": role.capitalize() if role else None,
                "permissions": oauth_ui.permissions(role, **_permission_context()),
                "ticket": ticket,
                "ticket_expires_at": ticket_expires_at,
                "access_expires_at": access_expires_at,
                "passkeys_enabled": not via_oidc and _authorize_passkeys_enabled(
                    request, normalized["client_id"],
                ),
            })
        return _authorize_page(
            normalized,
            request=request,
            ticket=ticket,
            via_oidc=via_oidc,
            ticket_expires_at=ticket_expires_at,
            access_expires_at=access_expires_at,
        )

    def _authorize_failed(
        request: Request,
        normalized: dict[str, str],
        message: str,
        *,
        status: int = 401,
        locked: bool = False,
    ) -> Response:
        if _wants_json_authorize(request):
            return _sensitive_json(
                {"ok": False, "error": message, "locked": locked},
                status_code=status,
            )
        return _authorize_page(
            normalized, request=request, error=message, locked=locked,
        )

    async def oauth_authorize_get(request: Request) -> Response:
        normalized, err = _validate_authorize_params(request, _oauth_fields(request.query_params))
        if err is not None:
            return err
        return _authorize_page(
            normalized,
            request=request,
            locked=totp_locked(normalized["client_id"], _ip(request)),
        )

    async def oauth_authorize_post(request: Request) -> Response:
        form = await request.form()
        body = _oauth_fields(form)
        normalized, err = _validate_authorize_params(request, body)
        if err is not None:
            return err

        # This endpoint takes a TOTP guess with nothing but a client_id, so
        # it gets the same per-IP limit as /app/login.
        ip = _ip(request)
        if not _login_limiter.check(ip):
            retry = _login_limiter.retry_after(ip)
            response = _authorize_failed(
                request, normalized,
                f"Too many attempts. Retry in {retry}s.",
                status=429,
            )
            response.headers["Retry-After"] = str(retry)
            return response

        client_id = normalized["client_id"]
        if not _builtin_factors(client_id):
            return _authorize_failed(
                request, normalized,
                "Sign in with SSO to authorize this client.", status=403,
            )
        if totp_locked(client_id, ip):
            return _authorize_failed(
                request, normalized,
                "Too many attempts. Try again in 5 minutes.",
                status=429, locked=True,
            )

        code_totp = body.get("totp", "")
        owner = client_store.identity_for(client_id, require_current=True)
        totp_result = await asyncio.to_thread(client_store.check_totp, client_id, code_totp)
        if totp_result is not TotpResult.OK:
            # A replayed code is the operator re-submitting one they already
            # spent, not an attack -- it must not count towards the lockout.
            if totp_result is TotpResult.INVALID:
                totp_record_failure(client_id, ip)
            audit.emit(
                "auth.authorize.fail", client_id=client_id,
                reason=totp_result.value, ip=ip,
            )
            return _authorize_failed(
                request, normalized,
                (
                    TOTP_REPLAY_MESSAGE
                    if totp_result is TotpResult.REPLAY
                    else "Incorrect code. Check that your device clock is in sync."
                ),
                locked=totp_locked(client_id, ip),
            )
        totp_record_success(client_id, ip)
        audit.emit("auth.authorize.2fa", client_id=client_id, ip=ip)
        return _authorize_approved(request, normalized, verified_owner=owner)

    async def oauth_authorize_finalize(request: Request) -> Response:
        native = "text/html" in request.headers.get("accept", "") and not _wants_json_authorize(request)

        def failed(error: str, message: str, status: int) -> Response:
            if native:
                return HTMLResponse(
                    oauth_ui.render_failure(message),
                    status_code=status, headers=oauth_ui.SECURITY_HEADERS,
                )
            if error == "temporarily_unavailable":
                message += " Start the authorization again later."
            elif error == "invalid_request":
                message += " Start the authorization again."
            return _sensitive_json(
                {"error": error, "error_description": message}, status_code=status,
            )

        form = await request.form()
        tickets = form.getlist("ticket")
        ticket_raw = tickets[0] if len(tickets) == 1 else ""
        ticket = ticket_raw.strip() if isinstance(ticket_raw, str) else ""
        _prune_pending()
        review = pending_authorizations.pop(ticket, None)
        if review is None:
            return failed("invalid_request", "This approval expired or was already used.", 400)
        normalized = review.params
        # older review pages sent just a ticket
        decisions = form.getlist("decision")
        if decisions not in ([], ["allow"], ["deny"]):
            return failed("invalid_request", "Choose whether to allow this client.", 400)

        # a revocation or callback change can land during review
        client_id = normalized["client_id"]
        try:
            await asyncio.to_thread(client_store.read_current)
            if time.time() >= review.expires_at:
                return failed("invalid_request", "This approval expired. Start again.", 400)
            _, invalid = _validate_authorize_params(request, normalized)
            if invalid is not None:
                if native:
                    return failed("invalid_request", "This client or destination is no longer valid.", 400)
                invalid.headers.update(oauth_ui.SENSITIVE_HEADERS)
                return invalid
            if decisions == ["deny"]:
                audit.emit("auth.authorize.denied", client_id=client_id, ip=_ip(request))
                return _authorization_callback(normalized, {"error": "access_denied"})

            owner = review.consent.owner_id
            if _consent_for(owner) != review.consent:
                return failed("access_denied", "Permissions changed. Start again.", 403)
            if review.bind_owner:
                bound = await asyncio.to_thread(
                    client_store.bind_owner, client_id, owner, expires_at=review.expires_at,
                )
                if not bound:
                    return failed("access_denied", "This connector is unavailable for this account.", 403)
            current = client_store.identity_for(client_id, require_current=True)
            if current != owner or _consent_for(owner) != review.consent:
                return failed("access_denied", "The owner or permissions changed. Start again.", 403)
            if time.time() >= review.expires_at:
                return failed("invalid_request", "This approval expired. Start again.", 400)
        except auth.ClientRegistryUnavailable:
            audit.emit(
                "auth.authorize.fail", client_id=client_id, ip=_ip(request),
                reason="oidc:registry_unavailable" if review.bind_owner else "registry_unavailable",
            )
            return failed(
                "temporarily_unavailable", "Authorization is temporarily unavailable.", 503,
            )
        audit.emit(
            "auth.authorize.ok", client_id=normalized["client_id"],
            ip=client_ip(request, tuple(config.server.trusted_proxies)),
        )
        return _authorize_redirect(normalized, review.consent)

    # --- sso (OIDC) on the authorize page --------------------------------

    OIDC_COOKIE = "beaconmcp_oidc"
    OIDC_COOKIE_PATH = "/oauth/oidc/"

    def _oidc_redirect_uri(request: Request) -> str:
        return (
            config.server.oidc.redirect_uri
            or f"{_issuer(request)}/oauth/oidc/callback"
        )

    def _oidc_rate_limited(request: Request) -> int | None:
        ip = _ip(request)
        if _login_limiter.check(ip):
            return None
        return _login_limiter.retry_after(ip)

    async def oauth_oidc_start(request: Request) -> Response:
        if oidc_provider is None:
            return JSONResponse({"error": "not_found"}, status_code=404)
        form = await request.form()
        normalized, err = _validate_authorize_params(request, _oauth_fields(form))
        if err is not None:
            return err
        retry = _oidc_rate_limited(request)
        if retry is not None:
            response = _authorize_failed(
                request, normalized, f"Too many attempts. Retry in {retry}s.",
                status=429,
            )
            response.headers["Retry-After"] = str(retry)
            return response
        if _oidc_label_for(normalized["client_id"]) is None:
            return _authorize_failed(
                request, normalized, "SSO is not enabled for this client.",
                status=403,
            )
        try:
            url, binding = await oidc_provider.start(
                redirect_uri=_oidc_redirect_uri(request), payload=normalized,
            )
        except oidc.OidcError as exc:
            logging.getLogger("beaconmcp").warning("oidc start failed: %s", exc)
            return _authorize_failed(
                request, normalized,
                "The SSO provider can't be reached right now. Use your 2FA code instead.",
                status=502,
            )
        response = Response(
            status_code=303, headers={"Location": url, **oauth_ui.SENSITIVE_HEADERS},
        )
        trusted = tuple(config.server.trusted_proxies)
        response.set_cookie(
            OIDC_COOKIE, binding,
            max_age=int(oidc.PENDING_TTL), path=OIDC_COOKIE_PATH,
            httponly=True, samesite="lax",
            secure=forwarded_scheme(request, trusted) == "https",
        )
        return response

    async def oauth_oidc_callback(request: Request) -> Response:
        if oidc_provider is None:
            return JSONResponse({"error": "not_found"}, status_code=404)
        if _oidc_rate_limited(request) is not None:
            return JSONResponse({"error": "too_many_requests"}, status_code=429)
        params = _oauth_fields(request.query_params)
        pending = oidc_provider.take(
            params.get("state", ""), request.cookies.get(OIDC_COOKIE, ""),
        )
        if pending is None:
            return _sensitive_json(
                {
                    "error": "invalid_request",
                    "error_description": (
                        "This SSO sign-in expired or was started in another "
                        "browser. Start the authorization again."
                    ),
                },
                status_code=400,
            )
        if (
            ("code" in params and "error" in params)
            or ((pending.require_issuer or "iss" in params) and params.get("iss") != oidc_provider.cfg.issuer)
        ):
            response = _sensitive_json({"error": "invalid_request"}, status_code=400)
            response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
            return response
        if pending.payload.get("flow") == "dashboard":
            return await _oidc_dashboard_callback(request, pending, params)
        normalized = pending.payload
        client_id = normalized["client_id"]
        ip = _ip(request)

        def _fail(reason: str, message: str, status: int = 401) -> Response:
            audit.emit(
                "auth.authorize.fail", client_id=client_id,
                reason=f"oidc:{reason}", ip=ip,
            )
            response = _authorize_failed(request, normalized, message, status=status)
            response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
            return response

        if params.get("error"):
            return _fail(
                oidc.provider_error(params.get("error")),
                "SSO sign-in was cancelled or refused.",
            )
        try:
            claims = await oidc_provider.finish(pending, params.get("code", ""))
        except oidc.OidcError as exc:
            logging.getLogger("beaconmcp").warning("oidc sign-in failed: %s", exc)
            return _fail("invalid", "SSO sign-in failed. Try signing in again.")

        try:
            owner = client_store.identity_for(client_id, require_current=True)
            rule, bind_owner = _sso_rule_for(client_id, claims)
        except auth.ClientRegistryUnavailable:
            response = _fail(
                "registry_unavailable",
                "SSO sign-in is temporarily unavailable. Start the authorization again later.",
                status=503,
            )
            # Browser authorize errors usually render a form with HTTP 200.
            # An unavailable registry must report the actual service error.
            response.status_code = 503
            response.headers.update(oauth_ui.SENSITIVE_HEADERS)
            return response
        if rule is None:
            return _fail(
                "not_allowed",
                "Your SSO account isn't allowed to authorize this client.",
                status=403,
            )
        # like a passkey: a clean human step, clears the TOTP lockout
        totp_record_success(client_id, ip)
        audit.emit(
            "auth.authorize.2fa", client_id=client_id, via="oidc",
            sub=str(claims.get("sub")), rule=rule, ip=ip,
        )
        response = _authorize_approved(
            request, normalized, verified_owner=owner, bind_owner=bind_owner, via_oidc=True,
        )
        response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
        return response

    async def _dashboard_sso_start(
        request: Request, *, next_url: str, reauth: bool, replaces: str,
    ) -> Response:
        """called by the dashboard's /app/sso. ``reauth`` sends max_age=0 so
        the IdP has to authenticate again (step-up); ``replaces`` is the
        browser's current session, swapped for the new one at the callback."""
        if oidc_provider is None or not config.server.sso_identity:
            return RedirectResponse("/app/login", status_code=303)
        if _oidc_rate_limited(request) is not None:
            return RedirectResponse("/app/login?sso_error=rate", status_code=303)
        try:
            url, binding = await oidc_provider.start(
                redirect_uri=_oidc_redirect_uri(request),
                payload={"flow": "dashboard", "next": next_url, "replaces": replaces},
                max_age=0 if reauth else None,
            )
        except oidc.OidcError as exc:
            logging.getLogger("beaconmcp").warning("oidc start failed: %s", exc)
            return RedirectResponse("/app/login?sso_error=unreachable", status_code=303)
        response = Response(
            status_code=303, headers={"Location": url, **oauth_ui.SENSITIVE_HEADERS},
        )
        response.set_cookie(
            OIDC_COOKIE, binding,
            max_age=int(oidc.PENDING_TTL), path=OIDC_COOKIE_PATH,
            httponly=True, samesite="lax",
            secure=forwarded_scheme(request, tuple(config.server.trusted_proxies)) == "https",
        )
        return response

    sso_hooks["start"] = _dashboard_sso_start

    async def _oidc_dashboard_callback(request: Request, pending, params) -> Response:
        assert oidc_provider is not None
        ip = _ip(request)

        def _fail(code: str, reason: str) -> Response:
            audit.emit("dashboard.login.fail", reason=f"oidc:{reason}", ip=ip)
            response = RedirectResponse(f"/app/login?sso_error={code}", status_code=303)
            response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
            return response

        if params.get("error"):
            return _fail("cancelled", oidc.provider_error(params.get("error")))
        try:
            claims = await oidc_provider.finish(pending, params.get("code", ""))
        except oidc.OidcError as exc:
            logging.getLogger("beaconmcp").warning("oidc sign-in failed: %s", exc)
            return _fail("failed", "invalid")
        try:
            user = _sso_user_for(claims)
        except auth.ClientRegistryUnavailable:
            audit.emit("dashboard.login.fail", reason="oidc:registry_unavailable", ip=ip)
            response = _sensitive_json(
                {
                    "error": "temporarily_unavailable",
                    "error_description": (
                        "SSO sign-in is temporarily unavailable. "
                        "Return to login and try again later."
                    ),
                },
                status_code=503,
            )
            response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
            return response
        hook = sso_hooks.get("dashboard")
        if user is None or hook is None:
            return _fail("not_allowed", "not_allowed")
        # signed by the IdP like the rest of the id_token; the only thing the
        # dashboard step-up trusts
        auth_time = claims.get("auth_time")
        response = hook(
            request, user, pending.payload.get("next", ""),
            float(auth_time) if isinstance(auth_time, (int, float))
            and not isinstance(auth_time, bool) else None,
            pending.payload.get("replaces", ""),
        )
        if response.status_code < 400:
            audit.emit(
                "dashboard.login.ok", client_id=user, via="oidc",
                sub=str(claims.get("sub")), ip=ip,
            )
        response.delete_cookie(OIDC_COOKIE, path=OIDC_COOKIE_PATH)
        return response

    # --- passkeys on the authorize page ----------------------------------

    def _authorize_passkey_guard(request: Request) -> Response | None:
        """Rate-limit + availability gate shared by the passkey endpoints."""
        if passkey_service is None or not passkey_service.available:
            return JSONResponse(
                {"ok": False, "error": "Passkeys are not available here."},
                status_code=503,
            )
        ip = client_ip(request, tuple(config.server.trusted_proxies))
        if not _login_limiter.check(ip):
            retry = _login_limiter.retry_after(ip)
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"Too many attempts. Retry in {retry}s.",
                },
                status_code=429,
            )
        return None

    async def _authorize_json_body(request: Request) -> dict:
        try:
            data = await request.json()
        except Exception:  # noqa: BLE001
            return {}
        return data if isinstance(data, dict) else {}

    async def oauth_passkey_options(request: Request) -> Response:
        blocked = _authorize_passkey_guard(request)
        if blocked is not None:
            return blocked
        body = await _authorize_json_body(request)
        client_id = str(body.get("client_id") or "").strip()
        if not client_id or not client_store.exists(client_id):
            return JSONResponse(
                {"ok": False, "error": "Unknown client."}, status_code=400,
            )
        if not _builtin_factors(client_id):
            return JSONResponse(
                {"ok": False, "error": "Sign in with SSO to authorize this client."},
                status_code=403,
            )
        # No TOTP-lockout check on the passkey path: a passkey cannot be
        # guessed, so it stays the owner's way in while someone burns the
        # client's TOTP budget. The per-IP guard above still applies.
        try:
            options, state = passkey_service.authentication_options(
                request, client_id=_passkey_owner(client_id), oauth_client_id=client_id,
            )
        except passkeys_mod.PasskeyError as exc:
            return JSONResponse(
                {"ok": False, "error": str(exc)}, status_code=400,
            )
        return JSONResponse({"ok": True, "options": options, "state": state})

    async def oauth_passkey_verify(request: Request) -> Response:
        blocked = _authorize_passkey_guard(request)
        if blocked is not None:
            return blocked
        body = await _authorize_json_body(request)
        raw_params = body.get("params")
        if not isinstance(raw_params, dict):
            return JSONResponse(
                {"ok": False, "error": "invalid_request"}, status_code=400,
            )
        normalized, err = _validate_authorize_params(request, _oauth_fields(raw_params))
        if err is not None:
            return JSONResponse(
                {"ok": False, "error": "Invalid authorization request."},
                status_code=400,
            )
        client_id = normalized["client_id"]
        if not _builtin_factors(client_id):
            return JSONResponse(
                {"ok": False, "error": "Sign in with SSO to authorize this client."},
                status_code=403,
            )
        credential = body.get("credential")
        state = str(body.get("state") or "")
        if not isinstance(credential, dict) or not state:
            return JSONResponse(
                {"ok": False, "error": "Malformed passkey response."},
                status_code=400,
            )
        try:
            record = passkey_service.verify_authentication(
                request, state=state, credential=credential, oauth_client_id=client_id,
            )
        except passkeys_mod.PasskeyError as exc:
            audit.emit(
                "auth.authorize.fail", client_id=client_id,
                reason=f"passkey:{exc}",
                ip=client_ip(request, tuple(config.server.trusted_proxies)),
            )
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=401)
        # The challenge was minted for the seed owner; make sure the
        # credential that answered it really guards *this* client.
        if record.client_id != _passkey_owner(client_id):
            return JSONResponse(
                {"ok": False, "error": "This passkey belongs to another client."},
                status_code=401,
            )
        totp_record_success(client_id, _ip(request))
        audit.emit(
            "auth.authorize.2fa", client_id=client_id, via="passkey",
            ip=client_ip(request, tuple(config.server.trusted_proxies)),
        )
        return _authorize_approved(request, normalized, verified_owner=record.client_id, as_json=True)

    async def _passkey_registration_owner(ticket: str) -> str | Response:
        if ticket in pending_authorizations:
            await asyncio.to_thread(client_store.read_current)
        # final consent can spend the ticket while the registry is being read
        _prune_pending()
        pending = pending_authorizations.get(ticket)
        if pending is None:
            return JSONResponse(
                {"ok": False, "error": "This approval expired. Start again."},
                status_code=400,
            )
        client_id = pending.params["client_id"]
        owner = client_store.identity_for(client_id, require_current=True)
        if (
            pending.via_oidc or owner is None or _consent_for(owner) != pending.consent
            or not _builtin_factors(client_id)
        ):
            return JSONResponse(
                {"ok": False, "error": "Passkey registration is unavailable for this account."},
                status_code=403,
            )
        return owner

    async def oauth_passkey_register_options(request: Request) -> Response:
        blocked = _authorize_passkey_guard(request)
        if blocked is not None:
            return blocked
        body = await _authorize_json_body(request)
        ticket = str(body.get("ticket") or "")
        owner = await _passkey_registration_owner(ticket)
        if isinstance(owner, Response):
            return owner
        try:
            options, state = passkey_service.registration_options(
                request,
                client_id=owner,
                client_name=client_store.get_name(owner) or owner,
                session_id=f"oauth:{ticket}",
            )
        except passkeys_mod.PasskeyError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, "options": options, "state": state})

    async def oauth_passkey_register_verify(request: Request) -> Response:
        blocked = _authorize_passkey_guard(request)
        if blocked is not None:
            return blocked
        body = await _authorize_json_body(request)
        ticket = str(body.get("ticket") or "")
        owner = await _passkey_registration_owner(ticket)
        if isinstance(owner, Response):
            return owner
        credential = body.get("credential")
        state = str(body.get("state") or "")
        if not isinstance(credential, dict) or not state:
            return JSONResponse(
                {"ok": False, "error": "Malformed passkey response."},
                status_code=400,
            )
        try:
            record = passkey_service.verify_registration(
                request, state=state, credential=credential,
                session_id=f"oauth:{ticket}", expected_client_id=owner,
            )
        except passkeys_mod.PasskeyError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        audit.emit(
            "auth.passkey.register.ok",
            client_id=record.client_id, label=record.label,
        )
        return JSONResponse(
            {"ok": True, "passkey": record.to_json()}, status_code=201,
        )

    async def oauth_token(request: Request) -> Response:
        ip = client_ip(request, tuple(config.server.trusted_proxies))
        if not _token_limiter.check(ip):
            retry = _token_limiter.retry_after(ip)
            return JSONResponse(
                {"error": "rate_limited", "error_description": "too many requests"},
                status_code=429,
                headers={"Retry-After": str(retry)},
            )
        try:
            if request.headers.get("content-type", "").startswith("application/json"):
                body = _oauth_fields(await request.json())
            else:
                body = _oauth_fields(await request.form())
        except Exception:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        if not body:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        grant_type = body.get("grant_type", "")
        client_id = body.get("client_id", "")
        client_secret = body.get("client_secret", "")

        await asyncio.to_thread(client_store.read_current)
        client = client_store.get(client_id)
        owner = client_store.identity_for(client_id, require_current=True)
        if (
            client is None or not client_store.verify(client_id, client_secret)
            or owner is None
        ):
            auth_events.inc(kind="token", outcome="invalid_client")
            audit.emit("auth.token.fail", client_id=client_id, reason="invalid_client")
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        if not _valid_target(request, client, body):
            return JSONResponse({"error": "invalid_target"}, status_code=400)

        if grant_type == "client_credentials":
            if client.is_connector or client.is_sso_user:
                return JSONResponse({"error": "unauthorized_client"}, status_code=400)
            # 2FA mandatory on every client_credentials exchange (design choice:
            # no non-interactive escape hatch, the operator must re-type a TOTP
            # code at every 24 h token refresh).
            if totp_locked(client_id, ip):
                return JSONResponse(
                    {
                        "error": "invalid_grant",
                        "error_description": "too many failed TOTP attempts, retry later",
                    },
                    status_code=400,
                )
            code_totp = body.get("totp", "")
            totp_result = await asyncio.to_thread(client_store.check_totp, client_id, code_totp)
            if totp_result is not TotpResult.OK:
                # Replays don't count towards the lockout -- see /authorize.
                if totp_result is TotpResult.INVALID:
                    totp_record_failure(client_id, ip)
                return JSONResponse(
                    {
                        "error": "invalid_grant",
                        "error_description": (
                            "totp code already used"
                            if totp_result is TotpResult.REPLAY
                            else "missing or invalid totp"
                        ),
                    },
                    status_code=400,
                )
            totp_record_success(client_id, ip)
            # No refresh token here: every client_credentials exchange must
            # carry a fresh TOTP code, a refresh token would bypass that.
            grant = token_store.issue_oauth(client_id)
            auth_events.inc(kind="token", outcome="ok")
            audit.emit("auth.token.issue", client_id=client_id, grant_type=grant_type)
            return _sensitive_json({
                "access_token": grant.access_token,
                "token_type": "bearer",
                "expires_in": grant.expires_in,
            })

        if grant_type == "authorization_code":
            code = body.get("code", "")
            redirect_uri = body.get("redirect_uri", "")
            code_verifier = body.get("code_verifier", "")
            consent = _consent_for(owner)
            if not code_store.consume(
                code, client_id, redirect_uri, code_verifier, consent=consent,
            ):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            grant = token_store.issue_oauth(client_id, refresh=True, consent=consent)
            auth_events.inc(kind="token", outcome="ok")
            audit.emit("auth.token.issue", client_id=client_id, grant_type=grant_type)
            return _sensitive_json({
                "access_token": grant.access_token,
                "token_type": "bearer",
                "expires_in": grant.expires_in,
                "refresh_token": grant.refresh_token,
            })

        if grant_type == "refresh_token":
            presented = body.get("refresh_token", "")
            family_id = token_store.family_of(presented) if presented else None
            try:
                if not presented:
                    raise RefreshTokenError("invalid")
                grant = token_store.refresh(presented, client_id, current=_consent_for(owner))
            except RefreshTokenError as exc:
                auth_events.inc(kind="token", outcome=f"refresh_{exc.reason}")
                if exc.reason == "reused":
                    audit.emit(
                        "auth.token.refresh.reuse",
                        client_id=client_id, family_id=exc.family_id,
                    )
                else:
                    audit.emit(
                        "auth.token.fail", client_id=client_id,
                        reason=f"refresh_{exc.reason}", grant_type=grant_type,
                    )
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            auth_events.inc(kind="token", outcome="ok")
            audit.emit(
                "auth.token.refresh", client_id=client_id, family_id=family_id,
            )
            return _sensitive_json({
                "access_token": grant.access_token,
                "token_type": "bearer",
                "expires_in": grant.expires_in,
                "refresh_token": grant.refresh_token,
            })

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def oauth_register(request: Request) -> Response:
        if open_dcr_enabled:
            return await _open_dcr_register(request)
        # Dynamic client registration is disabled by design. Respond explicitly
        # instead of letting the request fall through to a generic 404.
        return JSONResponse(
            {
                "error": "registration_not_supported",
                "error_description": "Dynamic client registration is disabled. Ask the administrator to provision a client via `beaconmcp auth create`.",
            },
            status_code=403,
        )

    async def _open_dcr_register(request: Request) -> Response:
        """RFC 7591 without a slug. the client is unowned and only sso can
        authorize it; the first sso user who does owns it."""
        ip = _ip(request)
        if not _login_limiter.check(ip):
            return JSONResponse({"error": "too_many_requests"}, status_code=429)
        meta = await _read_dcr_metadata(request, default_name="MCP connector")
        if isinstance(meta, Response):
            return meta
        try:
            new_id, new_secret = client_store.create_open_dcr(
                name=meta["client_name"],
                logo_uri=meta["logo_uri"],
                client_uri=meta["client_uri"],
                redirect_uris=tuple(meta["redirect_uris"]),
            )
        except OSError:
            return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)
        except auth.OpenDcrFull:
            return JSONResponse(
                {"error": "temporarily_unavailable",
                 "error_description": "too many pending registrations, retry later"},
                status_code=503,
            )
        audit.emit("auth.register", client_id=new_id, via="dcr", ip=ip)
        return _sensitive_json({
            "client_id": new_id,
            "client_secret": new_secret,
            "client_id_issued_at": int(time.time()),
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": meta["redirect_uris"],
        }, status_code=201)

    async def health(_request: Request) -> Response:
        return JSONResponse(MARKER)

    async def metrics(_request: Request) -> Response:
        # Prometheus text exposition format. Unauthenticated by design --
        # scrape access is usually controlled via network ACL / reverse
        # proxy rather than a bearer. No labels leak secrets; all values
        # are counters/histograms. If you need auth, front with nginx.
        return Response(
            REGISTRY.render(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    def _request_identity(bearer: str) -> tuple[str, str] | None:
        identity = token_store.authorization(bearer)
        if identity is None:
            return None
        client, consent = identity
        owner = client_store.identity_for(client, require_current=True)
        if not owner or (consent is not None and not consent.permits(_consent_for(owner))):
            return None
        return client, owner

    async def auth_middleware(request: Request, call_next):
        path = request.url.path
        if path in (
            "/",
            "/health",
            "/metrics",
            "/oauth/token",
            "/oauth/authorize",
            "/oauth/authorize/finalize",
            "/oauth/register",
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            return await call_next(request)

        # Slug-scoped DCR endpoints are public by design — the slug is the
        # capability. The downstream handler rejects unknown/expired slugs.
        if (
            path.startswith("/.well-known/oauth-protected-resource/mcp/c/")
            or path.startswith("/.well-known/oauth-authorization-server/as/")
            or path.startswith("/oauth/register/c/")
        ):
            return await call_next(request)

        # One-shot upload and download links: the token in the path is the
        # credential, minted by an authenticated proxmox_upload_link or
        # proxmox_download_link call. The handler rejects unknown, expired and
        # already used tokens.
        # Only a well-formed token path: anything else under /transfers/ (a
        # sub path, a future route) keeps needing the bearer.
        if transfers.is_link_path(path):
            return await call_next(request)

        # sso round trip for /oauth/authorize: no bearer yet. guarded by the
        # login limiter, single-use state + cookie binding, and the id_token
        # checks; the approval ticket still needs the human's click.
        if path in ("/oauth/oidc/start", "/oauth/oidc/callback"):
            return await call_next(request)

        # Passkey ceremonies for /oauth/authorize. They are part of signing
        # in, so they cannot require a bearer -- there isn't one yet. Their
        # own guards are the WebAuthn signature, the TOTP lockout and the
        # per-IP login limiter; enrolment additionally demands an approval
        # ticket, which is only handed out after a second factor passed.
        if path.startswith("/oauth/passkey/"):
            return await call_next(request)

        # logos on the authorize page, public images
        if path.startswith("/oauth/logo/"):
            return await call_next(request)

        # Dashboard routes have their own session-based auth.
        if path.startswith("/app/"):
            return await call_next(request)

        # MCP 2025-06-18 + RFC 9728: point unauth'd clients at the resource
        # metadata so they can discover the authorization server. For slug-
        # scoped URLs (/mcp/c/<slug>) we point at the matching slug-scoped
        # metadata so ChatGPT's DCR flow lands on /oauth/register/c/<slug>
        # instead of the disabled global /oauth/register.
        issuer = _issuer(request)
        if path.startswith("/mcp/c/") and dyn_reg_store is not None:
            resource_meta = (
                f"{issuer}/.well-known/oauth-protected-resource{path}"
            )
        else:
            resource_meta = f"{issuer}/.well-known/oauth-protected-resource"

        authorization = request.headers.get("authorization", "")
        if not authorization.startswith("Bearer "):
            return JSONResponse(
                _build_unauthorized_body(request.headers, error="unauthorized"),
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer realm="beaconmcp", resource_metadata="{resource_meta}"',
                },
            )

        bearer = authorization[7:]
        try:
            identity = _request_identity(bearer)
        except (auth.TokenStoreUnavailable, auth.ClientRegistryUnavailable) as exc:
            return await _auth_unavailable(request, exc)
        if identity is None:
            return JSONResponse(
                _build_unauthorized_body(request.headers, error="invalid_token"),
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer realm="beaconmcp", error="invalid_token", resource_metadata="{resource_meta}"',
                },
            )

        # token rotation keeps the SDK session only for the same client and owner
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
        from mcp.server.auth.provider import AccessToken as MCPAccessToken

        client_id, owner_id = identity
        request.scope["user"] = AuthenticatedUser(MCPAccessToken(
            token=bearer, client_id=client_id, subject=owner_id, scopes=[],
        ))

        # Expose the bearer to downstream MCP tools via ContextVar so
        # security_end_session can revoke it after responding.
        def still_active() -> bool:
            try:
                return current_bearer_token.get() == bearer and _request_identity(bearer) == identity
            except (auth.TokenStoreUnavailable, auth.ClientRegistryUnavailable):
                return False

        grant_var = access.current_grant.set(access.Grant(client_id, owner_id, still_active))
        token_var = current_bearer_token.set(bearer)
        # Lets proxmox_upload_link build an absolute URL when no public_url
        # is configured.
        base_var = transfers.current_public_base.set(issuer)
        try:
            return await call_next(request)
        finally:
            transfers.current_public_base.reset(base_var)
            current_bearer_token.reset(token_var)
            access.current_grant.reset(grant_var)

    # OAuth Dynamic Client Registration plumbing. Only engaged when both
    # the feature flag is set AND the dashboard is enabled (the slug store
    # lives in the dashboard's SQLite db, opened above).
    dyn_reg_store = None
    if config.server.allow_dynamic_registration:
        from .dashboard.dyn_reg import DynamicSlugStore as _DynamicSlugStore, SlugAlreadyConsumed
        assert shared_database is not None  # required path: creation raised otherwise
        dyn_reg_store = _DynamicSlugStore(shared_database)

    async def dcr_protected_resource_metadata(request: Request) -> Response:
        # RFC 9728 resource metadata served at the slug-scoped path so
        # ChatGPT (which uses the pasted URL as the resource) discovers
        # the right authorization server. The issuer URL is also slug-
        # scoped so the AS metadata can advertise a slug-specific
        # registration_endpoint.
        slug = request.path_params["slug"]
        issuer = _issuer(request)
        resource = f"{issuer}/mcp/c/{slug}"
        return JSONResponse({
            "resource": resource,
            "authorization_servers": [f"{issuer}/as/{slug}"],
            "bearer_methods_supported": ["header"],
        })

    async def dcr_oauth_metadata(request: Request) -> Response:
        slug = request.path_params["slug"]
        issuer = _issuer(request)
        return JSONResponse({
            "issuer": f"{issuer}/as/{slug}",
            "authorization_endpoint": f"{issuer}/oauth/authorize",
            "token_endpoint": f"{issuer}/oauth/token",
            "registration_endpoint": f"{issuer}/oauth/register/c/{slug}",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
        })

    async def _read_dcr_metadata(
        request: Request, *, default_name: str,
    ) -> dict[str, Any] | Response:
        """RFC 7591 body shared by the slug and the open registration:
        client_name, redirect_uris (checked), https logo_uri / client_uri."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        client_name = default_name
        candidate = body.get("client_name")
        if isinstance(candidate, str) and candidate.strip():
            client_name = candidate.strip()[:60]

        # Validate redirect_uris BEFORE provisioning a client. The MCP spec
        # lets the caller propose arbitrary redirect URIs during DCR; if we
        # accepted them blindly, a rogue script could register itself with
        # redirect_uri=https://evil.example/cb and later phish an
        # authorization code out of us. Reject anything not on the trusted
        # allowlist (server.allowed_origins + non-origin OAuth exceptions).
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri",
                 "error_description": "redirect_uris is required"},
                status_code=400,
            )
        bad = [u for u in redirect_uris
               if not auth.is_trusted_redirect_uri(u, redirect_origins, allow_custom_scheme=False)]
        if bad:
            return JSONResponse(
                {"error": "invalid_redirect_uri",
                 "error_description": (
                     "Use HTTPS callbacks on trusted origins or local loopback HTTP callbacks."
                 ),
                 "rejected_redirect_uris": bad},
                status_code=400,
            )

        def _https_meta(key: str) -> str | None:
            value = body.get(key)
            if isinstance(value, str) and value.startswith("https://") and len(value) <= 2048:
                return value
            return None

        return {
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "logo_uri": _https_meta("logo_uri"),
            "client_uri": _https_meta("client_uri"),
        }

    async def dcr_register(request: Request) -> Response:
        if dyn_reg_store is None:
            return JSONResponse({"error": "registration_not_supported"}, status_code=403)
        slug = request.path_params["slug"]
        try:
            row = dyn_reg_store.load(slug)
        except sqlite3.Error:
            return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)
        if row is None:
            return JSONResponse(
                {"error": "invalid_client_metadata",
                 "error_description": "unknown bootstrap slug"},
                status_code=404,
            )
        if row.used_at is not None or row.expires_at <= time.time():
            return _sensitive_json(
                {"error": "invalid_client_metadata", "error_description": "bootstrap slug expired or used"},
                status_code=409,
            )
        meta = await _read_dcr_metadata(request, default_name="ChatGPT connector")
        if isinstance(meta, Response):
            return meta

        try:
            new_client_id, new_client_secret = client_store.create_dynamic(
                owner_client_id=row.owner_client_id,
                name=f"{row.label} ({meta['client_name']})"[:120],
                registration_source=f"chatgpt:{slug}",
                logo_uri=meta["logo_uri"],
                client_uri=meta["client_uri"],
                redirect_uris=tuple(meta["redirect_uris"]),
            )
        except OSError:
            return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)
        except ValueError:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        try:
            claimed = dyn_reg_store.consume(slug, new_client_id)
        except Exception as exc:
            # Lost the race or slug expired between load + consume. Roll
            # back the just-created client to keep state consistent.
            try:
                client_store.revoke(new_client_id)
            except OSError:
                # Do not silently report successful rollback or publish the
                # just-created credentials while the registry is missing.
                logging.getLogger("beaconmcp").error(
                    "DCR rollback failed: client registry unavailable",
                )
                return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)
            if not isinstance(exc, SlugAlreadyConsumed):
                return _sensitive_json({"error": "temporarily_unavailable"}, status_code=503)
            return _sensitive_json(
                {"error": "invalid_client_metadata",
                 "error_description": "bootstrap slug expired or used"},
                status_code=409,
            )

        # RFC 7591 response. We advertise only the grant and methods we
        # actually honor; clients that expected client_credentials here
        # should not be using DCR.
        return _sensitive_json({
            "client_id": new_client_id,
            "client_secret": new_client_secret,
            "client_id_issued_at": int(claimed.used_at or time.time()),
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": meta["redirect_uris"],
        }, status_code=201)

    class _McpSlugRewriteApp:
        """ASGI shim that strips ``/mcp/c/<slug>`` down to ``/mcp`` before
        handing off to the real MCP app. The slug serves only as a URL
        alias for clients (ChatGPT) that pasted the bootstrap URL and
        have no reason to call a different path after DCR."""

        def __init__(self, inner):
            self._inner = inner

        async def __call__(self, scope, receive, send):
            if scope["type"] == "http":
                path = scope.get("path", "")
                if path.startswith("/mcp/c/"):
                    remainder = path[len("/mcp/c/"):]
                    # Drop the slug segment itself; keep whatever follows.
                    slash = remainder.find("/")
                    suffix = remainder[slash:] if slash >= 0 else ""
                    new_path = "/mcp" + suffix
                    scope = dict(scope)
                    scope["path"] = new_path
                    raw = scope.get("raw_path")
                    if isinstance(raw, bytes):
                        scope["raw_path"] = new_path.encode("ascii")
            await self._inner(scope, receive, send)

    mcp_app = _McpSlugRewriteApp(
        mcp.streamable_http_app(transport_security=transport_security)
    )

    # The MCP streamable-HTTP app starts its session manager in its own
    # lifespan. Mount does not run a child's lifespan, so the parent
    # Starlette's lifespan must start the StreamableHTTP session manager
    # itself; mcp 2.x prescribes ``session_manager.run()`` for that, otherwise
    # requests fail with "Task group is not initialized".
    @asynccontextmanager
    async def lifespan(_app):
        async with mcp.session_manager.run():
            yield

    dcr_routes: list = []
    if dyn_reg_store is not None:
        dcr_routes = [
            Route(
                "/.well-known/oauth-protected-resource/mcp/c/{slug}",
                dcr_protected_resource_metadata,
            ),
            Route(
                "/.well-known/oauth-authorization-server/as/{slug}",
                dcr_oauth_metadata,
            ),
            Route("/oauth/register/c/{slug}", dcr_register, methods=["POST"]),
        ]

    # Optional dashboard routes (login + chat panels at /app/*).
    dashboard_routes = _build_dashboard_routes(
        client_store, token_store, totp_locked,
        totp_record_failure, totp_record_success,
        dyn_reg=dyn_reg_store, shared_database=shared_database,
        login_limiter=_login_limiter,
        trusted_proxies=tuple(config.server.trusted_proxies),
        passkey_service=passkey_service,
        updates=config.features.updates,
        config_path=config.source_path,
        sso_hooks=sso_hooks,
        sso_label=config.server.oidc.label if config.server.sso_identity else None,
        builtin_login=config.server.builtin_login,
        dashboard_config=config.features.dashboard,
        server_config=config,
        session_key=config.server.session_key,
        mcp_local_url=_local_health_url(host, port).removesuffix("/health") + "/mcp",
    )

    app = Starlette(
        exception_handlers={
            auth.ClientRegistryUnavailable: _auth_unavailable,
            auth.TokenStoreUnavailable: _auth_unavailable,
        },
        routes=[
            Route("/health", health),
            Route("/metrics", metrics),
            Route("/.well-known/oauth-authorization-server", oauth_metadata),
            Route("/.well-known/oauth-protected-resource", protected_resource_metadata),
            Route("/.well-known/oauth-protected-resource/mcp", protected_resource_metadata),
            Route("/oauth/authorize", oauth_authorize_get, methods=["GET"]),
            Route("/oauth/authorize", oauth_authorize_post, methods=["POST"]),
            Route(
                "/oauth/authorize/finalize",
                oauth_authorize_finalize, methods=["POST"],
            ),
            Route("/oauth/oidc/start", oauth_oidc_start, methods=["POST"]),
            Route("/oauth/oidc/callback", oauth_oidc_callback, methods=["GET"]),
            Route("/oauth/passkey/options", oauth_passkey_options, methods=["POST"]),
            Route("/oauth/passkey/verify", oauth_passkey_verify, methods=["POST"]),
            Route(
                "/oauth/passkey/register/options",
                oauth_passkey_register_options, methods=["POST"],
            ),
            Route(
                "/oauth/passkey/register/verify",
                oauth_passkey_register_verify, methods=["POST"],
            ),
            Route("/oauth/token", oauth_token, methods=["POST"]),
            Route("/oauth/register", oauth_register, methods=["POST"]),
            Route(
                transfers.UPLOAD_PATH_PREFIX + "{token}",
                transfers.make_upload_endpoint(tuple(config.server.trusted_proxies)),
                methods=["PUT", "POST"],
            ),
            Route(
                transfers.DOWNLOAD_PATH_PREFIX + "{token}",
                transfers.make_download_endpoint(tuple(config.server.trusted_proxies)),
                methods=transfers.DOWNLOAD_METHODS,
            ),
            *logo_resolver.routes(),
            *dcr_routes,
            *dashboard_routes,
            Mount("/", app=mcp_app),
        ],
        middleware=[
            # Outermost on purpose: the SDK only checks Host on /mcp, but every
            # route below derives a hostname from the request (OAuth issuer,
            # passkey RP ID, authorize-page host, session cookies). Same
            # allowlist, same matching rules, before anything else runs.
            Middleware(
                HostGuardMiddleware,
                allowed_hosts=list(transport_security.allowed_hosts),
                trusted_proxies=tuple(config.server.trusted_proxies),
                enabled=transport_security.enable_dns_rebinding_protection,
            ),
            Middleware(MetricsMiddleware),
            Middleware(BaseHTTPMiddleware, dispatch=auth_middleware),
        ],
        lifespan=lifespan,
    )
    if not serve:
        return app

    n_clients = len(client_store.list_clients())
    print(f"BeaconMCP starting on {host}:{port}")
    print(f"Clients: {n_clients}")
    print(f"MCP:       http://{host}:{port}/mcp")
    print(f"Authorize: http://{host}:{port}/oauth/authorize")
    print(f"Token:     http://{host}:{port}/oauth/token")
    print(f"Health:    http://{host}:{port}/health")
    if dashboard_routes:
        chat_status = "enabled" if os.environ.get("GEMINI_API_KEY", config.features.dashboard.gemini_api_key) else "disabled, console available"
        print(f"Dashboard: http://{host}:{port}/app/login (chat: {chat_status})")
    else:
        print("Dashboard: disabled (BEACONMCP_DASHBOARD_ENABLED=false)")
    # The login pages hide their passkey buttons when this is off, with no
    # visible explanation -- so say it here, where the operator can see it.
    passkey_reason = passkey_service.unavailable_reason
    if passkey_reason is None:
        print("Passkeys:  enabled (also needs HTTPS, or a loopback host)")
    else:
        print(f"Passkeys:  disabled - {passkey_reason}")
    if n_clients == 0:
        print("\nNo clients registered. Create one with: beaconmcp auth create --name 'My Client'")
    # proxy_headers=False: the app owns its own forwarded-header trust model
    # end to end -- client_ip walks X-Forwarded-For against trusted_proxies,
    # forwarded_host does the same for X-Forwarded-Host, and forwarded_scheme
    # for X-Forwarded-Proto (trusted proxies plus non-global peers), all keyed
    # on the real TCP peer. uvicorn's default ProxyHeadersMiddleware
    # (proxy_headers=True, forwarded_allow_ips="127.0.0.1") rewrites
    # scope["client"] to the XFF client and scope["scheme"] from XFP before
    # the app runs, which would hide the real peer from all three helpers --
    # their trusted-proxy branch could never open -- so nothing is left for
    # uvicorn to interpret on our behalf.
    # The access log prints request paths, and a HEAD or a 405 on a transfer
    # link leaves its token valid: keep tokens out of the journal.
    transfers.install_access_log_redaction()
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info",
        proxy_headers=False,
        timeout_graceful_shutdown=_SHUTDOWN_GRACE_SECONDS,
    )


def _build_dashboard_routes(client_store, token_store, totp_locked,
                             totp_record_failure, totp_record_success,
                             *, dyn_reg=None, shared_database=None,
                             login_limiter=None, trusted_proxies=(),
                             passkey_service=None, updates=None,
                             config_path=None, sso_hooks=None, sso_label=None,
                             builtin_login=True, dashboard_config=None, session_key=None,
                             mcp_local_url=None, server_config=None):
    """Build dashboard routes if enabled. Returns [] when disabled."""
    from .config import DashboardConfig
    dashboard_config = (dashboard_config or DashboardConfig()).effective()
    if not dashboard_config.enabled:
        return []
    from .dashboard.app import DashboardDeps, build_dashboard_routes
    from .dashboard.chat import GeminiChatEngine
    from .dashboard.confirmations import ConfirmationStore
    from .dashboard.console import ConsoleConfig
    from .dashboard.conversations import ConversationStore
    from .dashboard.db import Database
    from .dashboard.session import SessionStore, load_session_key
    from .dashboard.usage import Budget, UsageStore

    database = shared_database if shared_database is not None else Database()
    session_store = SessionStore(database, key=load_session_key(session_key))
    conversations = ConversationStore(database)
    confirmations = ConfirmationStore()

    budget = Budget(
        limit_5h_usd=dashboard_config.limit_5h_usd,
        limit_week_usd=dashboard_config.limit_week_usd,
    )
    usage = UsageStore(database, budget)
    api_key = dashboard_config.gemini_api_key
    engine = GeminiChatEngine(api_key=api_key) if api_key else None
    mcp_public_url = dashboard_config.public_url
    mcp_mode = dashboard_config.mcp_mode
    if mcp_mode == "remote":
        print(
            "WARNING: BEACONMCP_DASHBOARD_MCP_MODE=remote is unsupported "
            "(caused 500 INTERNAL on Gemini 3). Chat turns will error out "
            "with a helpful message until you remove the variable.",
            file=sys.stderr,
        )

    deps = DashboardDeps(
        console=ConsoleConfig.from_config(server_config) if server_config else ConsoleConfig(),
        access=server_config.server.access if server_config else None,
        database=database,
        session_store=session_store,
        client_store=client_store,
        token_store=token_store,
        totp_locked=totp_locked,
        totp_record_failure=totp_record_failure,
        totp_record_success=totp_record_success,
        conversations=conversations,
        engine=engine,
        confirmations=confirmations,
        usage=usage,
        mcp_public_url=mcp_public_url,
        mcp_mode=mcp_mode,
        mcp_local_url=mcp_local_url,
        dyn_reg=dyn_reg,
        login_limiter=login_limiter,
        trusted_proxies=trusted_proxies,
        passkeys=passkey_service,
        updates_enabled=updates.enabled if updates is not None else True,
        allow_self_update=(
            updates.allow_self_update if updates is not None else True
        ),
        config_path=config_path,
        sso_hooks=sso_hooks,
        sso_label=sso_label,
        builtin_login=builtin_login,
    )
    return build_dashboard_routes(deps)


if __name__ == "__main__":
    main()
