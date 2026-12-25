#!/bin/bash
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
root=/opt/beaconmcp
state=/var/lib/beaconmcp
unit=/etc/systemd/system/beaconmcp.service
wrapper=/usr/local/bin/beaconmcp

fail() {
    echo "$*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || fail "Run the installer as root."
cd "$root" || fail "Place a reviewed checkout in $root first."
[ "$(pwd -P)" = "$root" ] && [ -d .git ] && [ ! -L .git ] ||
    fail "Expected a regular checkout at $root."
for path in .env beaconmcp.yaml clients.json tokens.db dashboard.db audit.log .venv "$state" "$unit" "$wrapper"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        fail "Found $path. This installer is for new hosts. Follow docs/updates.md for an existing installation."
    fi
done
if getent passwd beaconmcp >/dev/null || getent group beaconmcp >/dev/null; then
    fail "The beaconmcp account or group already exists. Review the existing installation first."
fi

# root will execute the build backend from this tree
unsafe=$(find . -xdev \( ! -user root -o -perm /022 -o -type l \) -print -quit)
[ -z "$unsafe" ] || fail "Use a root-owned checkout without links or group/world-writable entries."
private=$(find . -path ./.git -prune -o \( -type d ! -perm -005 -o -type f ! -perm -004 \) -print -quit)
[ -z "$private" ] || fail "The service needs a readable checkout. Use umask 022 when cloning."
changes=$(git status --porcelain --ignored)
[ -z "$changes" ] || fail "Use a clean checkout, including ignored files."
revision=$(git rev-parse --verify HEAD)
echo "Installing reviewed revision $revision"

apt-get update -qq
apt-get install -y --no-install-recommends python3 python3-venv ca-certificates ipmitool util-linux
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' ||
    fail "Python 3.11 or newer is required."

# only public code and dependencies need to be readable by the service account
(
    umask 022
    python3 -m venv .venv
    PIP_CONSTRAINT="$root/constraints.txt" PIP_BUILD_CONSTRAINT="$root/constraints.txt" \
        .venv/bin/python -m pip install -e '.[wizard]' -c constraints.txt
    .venv/bin/python -m pip check
)

useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin beaconmcp
install -d -o beaconmcp -g beaconmcp -m 0700 "$state"
install -g beaconmcp -m 0640 .env.example .env
session_key=$(python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')
{
    echo
    echo "BEACONMCP_SESSION_KEY=$session_key"
    echo "BEACONMCP_DASHBOARD_DB=$state/dashboard.db"
    echo "BEACONMCP_AUDIT_LOG=$state/audit.log"
} >> .env
unset session_key

# keep the template's comments while isolating code from writable state
install -g beaconmcp -m 0640 /dev/null beaconmcp.yaml
sed -e 's|^  host: .*|  host: 127.0.0.1|' \
    -e "s|^  clients_file: .*|  clients_file: $state/clients.json|" \
    -e '/^  updates:/,/^[^ ]/ s/^    enabled: true/    enabled: false/' \
    -e 's/^    allow_self_update: true/    allow_self_update: false/' \
    beaconmcp.yaml.example > beaconmcp.yaml
runuser -u beaconmcp -- .venv/bin/python -I -m beaconmcp --help >/dev/null
install -m 0755 deploy/beaconmcp "$wrapper"
install -m 0644 deploy/beaconmcp.service "$unit"
systemctl daemon-reload

cat <<'INSTRUCTIONS'
Installed without enabling or starting the service.
Edit /opt/beaconmcp/beaconmcp.yaml and /opt/beaconmcp/.env as root.
Use the beaconmcp account's home under /var/lib/beaconmcp for SSH keys.
Run beaconmcp validate-config and beaconmcp check-startup as root.
Create a client with beaconmcp auth create --name 'Assistant Web'.
After review, enable the unit with systemctl enable --now beaconmcp.
INSTRUCTIONS
