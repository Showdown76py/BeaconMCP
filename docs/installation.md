# Install BeaconMCP

Start with one process listening on loopback. Provision a client, verify the local service, then add a public HTTPS origin if a remote MCP client needs one.

| Deployment | Choose this when | Writable state |
| --- | --- | --- |
| [Docker Compose](#docker-compose) | You run Docker Engine on Linux and want the supplied service definition. | `beaconmcp-state` at `/state` |
| [Docker CLI](#docker-cli) | You need to manage the container directly. | The same named volume |
| [systemd](#systemd) | You have a fresh Debian or Ubuntu host and want a dedicated account. | `/var/lib/beaconmcp` |
| [Python environment](#python-environment) | You want to use the wizard or run the server in the foreground. | A private directory you choose |

Already running BeaconMCP? Follow [Updates and recovery](updates.md) before changing files. The installer refuses an existing service.

## Prepare a checkout

Use a host with a route to the management endpoints you actually configure. A Proxmox node, an SSH host or a supported controller is sufficient. BeaconMCP does not need to run on a hypervisor. Keep the host, backups and administration terminals private.

For Docker or a Python environment, start in a directory you control. The systemd installer has its own checkout instructions below.

```sh
git clone https://github.com/Showdown76py/BeaconMCP.git
cd BeaconMCP
git rev-parse HEAD
```

Review the revision and its origin before building or running it. Record the full commit ID for recovery. A clone alone establishes no release signature.

## Write the configuration

These examples use a single Proxmox node and a read-only infrastructure role. Replace the node name, address and token ID with values for your installation. Use a dedicated API token whose permissions match the operations you intend to allow. You can instead use the [SSH](configuration.md#ssh) or [BMC](configuration.md#bmc) examples. Keep only the sections you use.

Save this as `beaconmcp.yaml`. For systemd, edit the files **after** installing. Preserve the installer’s state paths, session key and ownership.

```yaml
version: 1
server:
  host: 127.0.0.1
  port: 8420
  clients_file: /var/lib/beaconmcp/clients.json
  access:
    default_role: observer
  confirm_profile: extended
  confirm_strict: true

proxmox:
  verify_ssl: true
  nodes:
    - name: atlas
      host: pve.example.com
      token_id: "reader@pve!beaconmcp"
      token_secret: ${PVE1_TOKEN_SECRET}

features:
  dashboard:
    enabled: true
  updates:
    enabled: false
    allow_self_update: false
```

If the Proxmox API uses a private CA, install a verified copy of its CA bundle and set `verify_ssl` to its readable absolute path. [Configuration](configuration.md) explains how to supply keys and certificates inside the service.

For a **new manual installation** in a private directory, create `.env` beside the YAML. This command refuses an existing file. Fill the empty value in a private editor. Never paste the authenticator seed or a BeaconMCP client secret into this file.

```sh
(
  set -eC
  umask 077
  key=$(openssl rand -base64 32)
  printf 'PVE1_TOKEN_SECRET=\nBEACONMCP_SESSION_KEY=%s\n' "$key" > .env
)
```

Keep the same session key across restarts. The dashboard needs this 32-byte key even without a Gemini key. Omit `GEMINI_API_KEY` for console and credential management without chat. To skip the dashboard, set `features.dashboard.enabled: false` and leave dynamic registration disabled.

The larger [YAML](../beaconmcp.yaml.example) and [environment](../.env.example) templates include additional hosts and controls. They require editing before launch. The examples below assume the minimal configuration above.

## Docker Compose

Use Linux with the Compose plugin. The [Compose file](../docker-compose.yml) uses [host networking](https://docs.docker.com/engine/network/drivers/host/). The server binds directly to the configured host address. There is no port mapping. Keep `127.0.0.1` for a reverse proxy on the same host.

The [image](../Dockerfile) runs as UID and GID 10001 with a read-only root filesystem. On a standard rootful Docker install, give that group read access to the YAML. Keep `.env` readable by the operator who invokes Docker. Adapt ownership for user namespace remapping or rootless Docker.

```sh
chmod 600 .env
sudo chown root:10001 beaconmcp.yaml
sudo chmod 640 beaconmcp.yaml
docker compose build beaconmcp
docker compose run --rm --no-deps beaconmcp validate-config
docker compose run --rm --no-deps beaconmcp check-startup
docker compose run --rm --no-deps beaconmcp auth create --name "Lab reader"
```

[Save the one-time credentials](#provision-a-client) before continuing. Start and check the service.

```sh
docker compose up -d beaconmcp
docker compose ps
docker compose exec -T beaconmcp beaconmcp auth list
```

`run` uses the image entrypoint. `exec` invokes a command in the running container, so it needs the executable name after the service name. The volume survives container replacement. **Never use `docker compose down -v` to upgrade.** The fixed service and volume names require separate names if you run multiple installations.

The container receives the contents of `.env` as environment variables. Docker administrators can read them. Do not share rendered Compose output or container inspection dumps. Compose [interprets quoting and interpolation](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/). Recreate the service after changing either file, particularly after atomic saves.

```sh
docker compose up -d --force-recreate beaconmcp
```

## Docker CLI

Use this **instead of Compose**. Prepare the same files and permissions. This example targets Linux and uses a shell function to keep the state and configuration identical in every command. With `docker run --env-file` use simple `NAME=value` lines without surrounding shell quotes. The Docker CLI and Compose parse these files differently.

```sh
docker build -t beaconmcp:local .
docker volume create beaconmcp-state

run_beaconmcp_container() {
    docker run --init --network host --read-only --cap-drop ALL \
        --security-opt no-new-privileges:true --tmpfs /tmp:mode=1777,nosuid,nodev \
        --env-file .env \
        --mount "type=bind,src=$PWD/beaconmcp.yaml,dst=/config/beaconmcp.yaml,readonly" \
        --mount type=volume,src=beaconmcp-state,dst=/state "$@"
}

run_beaconmcp_container --rm beaconmcp:local validate-config
run_beaconmcp_container --rm beaconmcp:local check-startup
run_beaconmcp_container --rm beaconmcp:local auth create --name "Lab reader"
run_beaconmcp_container -d --restart unless-stopped --name beaconmcp beaconmcp:local
docker exec beaconmcp beaconmcp auth list
```

The image defaults to `/config/beaconmcp.yaml` and puts the registry, databases and audit log under `/state`. Leave any conflicting path overrides out of `.env`. Do not mount `clients.json` as a single file. Registry updates replace it atomically, and SQLite needs writable space for its sidecars. Keep the state directory private and separate from the read-only configuration. The optional wizard is absent from the runtime image.

## systemd

The [installer](../deploy/install.sh) targets a fresh Debian or Ubuntu system using `apt-get`, Bash and systemd. Install Git first. The system Python must be 3.11 or newer. The checkout must be a regular, root-owned clone at `/opt/beaconmcp` with readable source files and no symlinks, untracked or ignored files, or group/world-writable entries.

In a root shell, review the exact code that will run as root. Do this before creating any configuration files.

```sh
umask 022
git clone https://github.com/Showdown76py/BeaconMCP.git /opt/beaconmcp
cd /opt/beaconmcp
git rev-parse HEAD
git status --porcelain --ignored
```

After reviewing the clean tree, run the installer once.

```sh
bash deploy/install.sh
```

It installs the dependencies, an editable environment with the wizard, a `beaconmcp` service account, the [unit](../deploy/beaconmcp.service) and a [CLI wrapper](../deploy/beaconmcp). It leaves the service stopped and disabled. A pre-existing account, group, state directory, unit, wrapper or local installation blocks the script. If setup is interrupted, inspect the partial installation before proceeding.

Edit `/opt/beaconmcp/beaconmcp.yaml` and `/opt/beaconmcp/.env` as root. Use the [minimal settings](#write-the-configuration) or trim the generated sample. The installer generates a session key, sets paths in `/var/lib/beaconmcp` and disables both update settings. Add the desired role policy before admitting clients. Keep the two files `root:beaconmcp` mode `0640`. The private state directory belongs to `beaconmcp:beaconmcp` with mode `0700`.

```sh
/usr/local/bin/beaconmcp validate-config
/usr/local/bin/beaconmcp check-startup
/usr/local/bin/beaconmcp auth create --name "Lab reader"
/usr/local/bin/beaconmcp auth list
```

When invoked by root the wrapper runs ordinary commands as the service user, from `/opt/beaconmcp`. The `init` editor retains root privileges to edit the configuration. The service uses `HOME=/var/lib/beaconmcp`, cannot read ordinary home directories and cannot modify its checkout. Keep private SSH keys under the service home with restrictive modes.

After recording the credentials and resolving any warnings, enable the unit and verify that it starts.

```sh
systemctl enable --now beaconmcp
systemctl is-active beaconmcp
```

## Python environment

Use Python 3.11 or later with `venv` and pip. Install `ipmitool` separately if you use IPMI. Run these commands in the reviewed checkout as a dedicated, unprivileged user.

```sh
python3 -m venv .venv
. .venv/bin/activate
PIP_CONSTRAINT="$PWD/constraints.txt" PIP_BUILD_CONSTRAINT="$PWD/constraints.txt" \
    python -m pip install -c constraints.txt -e '.[wizard]'
python -m pip check
```

Choose the [manual files](#write-the-configuration) or the [wizard](#configuration-wizard). For this example, keep writable state outside the checkout. The following overrides apply in this shell. Supply these same absolute paths on every launch, including `auth` commands.

```sh
umask 077
state_dir="$HOME/.local/share/beaconmcp"
mkdir -p "$state_dir"
chmod 700 "$state_dir"
export BEACONMCP_CLIENTS_FILE="$state_dir/clients.json"
export BEACONMCP_TOKENS_DB="$state_dir/tokens.db"
export BEACONMCP_DASHBOARD_DB="$state_dir/dashboard.db"
export BEACONMCP_AUDIT_LOG="$state_dir/audit.log"
beaconmcp validate-config
beaconmcp check-startup
beaconmcp auth create --name "Lab reader"
beaconmcp auth list
beaconmcp serve
```

Keep the process running while you test from another terminal. Use Ctrl+C to stop the foreground service.

### Configuration wizard

Run `beaconmcp init` in the activated environment or use the systemd wrapper as root. Choose Proxmox, SSH or BMC, add at least one reachable target and review Server and Dashboard. Ctrl+S writes the draft. The review pane hides sensitive fields. Inspect access, updates, TLS and confirmation settings in the saved YAML before serving. A new draft is independent of the minimal example above.

- `init --config /path/to/beaconmcp.yaml` edits a specific file. Add `--env /path/to/.env` to choose where to write missing placeholders. Runtime commands load the adjacent `.env`, so export nonstandard values separately.
- `--blank` starts over in memory. Saving can replace the existing YAML. When an existing file changes the wizard first makes a private `.bak.` copy alongside it.
- Complete blank credentials in `.env`. The wizard can generate the session key for an enabled dashboard when **both files are new**. Keep an existing key. Reopen the wizard after a concurrent edit or use a text editor for unsupported structural changes to anchored YAML.

## Provision a client

Each installation path includes `auth create`. Run it once per independent built-in identity, in a private terminal without output capture. Save the client ID and secret, then scan the QR code into an authenticator. The manual seed and provisioning URI give the same second factor. Keep them separate from the client secret. You cannot retrieve the original secret with `auth list`.

The CLI manages registry entries. It has no role flag. The example grants observer access to infrastructure. For more access, map the exact **owner ID** from `auth list` in [server.access](configuration.md#roles) and restart. Without an access policy every authenticated owner has admin access. A connector inherits its owner’s policy. A dedicated read-only backend account remains useful even with role checks.

For SSO-only installations, use [identity rules](configuration.md#sso-openid-connect) instead of expecting a built-in password to sign you in. For connectors, follow [Connect an MCP client](clients.md).

## Verify the service

From the same host, use the actual listening port.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:8420/health
curl --noproxy '*' -fsS http://127.0.0.1:8420/.well-known/oauth-protected-resource/mcp
```

Expect HTTP 200 and `{"status":"ok","server":"beaconmcp"}` on `/health`. The second response should identify the local `/mcp` resource and its authorization server. The first request checks liveness only. Open `http://127.0.0.1:8420/app/login` on the same host if the dashboard is enabled.

`validate-config` prints a redacted summary and warnings. `check-startup` imports the app and runs its lifespan with temporary storage and an in-process health probe. Neither checks infrastructure access. Only after reviewing the targets, run `beaconmcp doctor` in the service environment if you want live checks. It contacts configured systems, runs an SSH echo and may save first-use host keys.

## Reverse proxy and TLS

Use one public HTTPS origin at the URL root. Keep the backend port private. Serve the dashboard, OAuth routes, discovery documents, transfers and `/mcp` on the same origin. Restrict `/metrics` at the proxy or network boundary. BeaconMCP accepts metrics requests without a bearer.

For a same-host proxy on IPv4 loopback, merge these fields into the existing sections. Do not copy a second `server` or `features` mapping into the file.

```yaml
server:
  allowed_hosts: [mcp.example.com, "127.0.0.1:*", "localhost:*", "[::1]:*"]
  trusted_proxies: ["127.0.0.1"]
features:
  dashboard:
    public_url: https://mcp.example.com
```

Keep only the client origins you need in [allowed_origins](configuration.md#server). Use the actual public authority, including its port when nonstandard. The public dashboard URL helps build links. OAuth discovery derives its issuer from the incoming host and scheme.

This nginx server block assumes nginx is the TLS endpoint, the browser connects to it directly and the public hostname uses port 443. Supply your own certificate chain and key. Replace any client-supplied forwarding headers at this boundary. For proxy chains or Cloudflare see the [edge guide](cloudflare.md).

```nginx
server {
    listen 443 ssl;
    server_name mcp.example.com;
    ssl_certificate /etc/beaconmcp/tls/fullchain.pem;
    ssl_certificate_key /etc/beaconmcp/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    if ($host != mcp.example.com) { return 421; }

    access_log off;
    client_max_body_size 500m;
    location = /metrics { return 404; }

    location / {
        proxy_pass http://127.0.0.1:8420;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host mcp.example.com;
        proxy_set_header X-Forwarded-Host mcp.example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Authorization $http_authorization;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 660s;
        proxy_send_timeout 660s;
    }
}
```

The [nginx proxy settings](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) keep uploads and streamed responses moving. Align the upload limit with `transfers_max_mb` and review any upstream limits. [TLS settings](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) depend on your nginx and OpenSSL build. This block disables access logs because URLs can contain one-use credentials. Restrict error logs and tracing as well.

Restart BeaconMCP after editing its files. Validate nginx with `nginx -t` and reload it through your service manager. Check the public discovery document from a trusted client.

```sh
curl -fsS https://mcp.example.com/.well-known/oauth-protected-resource/mcp
```

The resource should be `https://mcp.example.com/mcp` and the authorization server `https://mcp.example.com`. Complete a sign-in and a permitted read before exposing more capabilities. If a check fails, use [Troubleshooting](troubleshooting.md).
