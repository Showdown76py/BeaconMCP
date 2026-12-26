# Update, back up and recover BeaconMCP

An update can change executable code, dependencies and persistent state. Set aside a maintenance window, finish active transfers and record submitted tasks before restarting. The packaged systemd service and Docker image are designed for **operator-managed updates**. The [installer](../deploy/install.sh) is only for a new host.

| Installation | Upgrade route |
| --- | --- |
| Compose or Docker | Build a new image from reviewed source. Keep the previous image and restore-tested state volume. |
| Packaged systemd | Stop the service and update the reviewed checkout and its environment as the installation owner. Restart as the existing service account. |
| Python distribution or externally managed checkout | Rebuild in your deployment pipeline and switch to the new environment after validation. |
| Dedicated writable Git deployment | Optional [self-update](#self-update) with explicit approval. It requires a working rollback plan outside the running application. |

## Back up before changing code

**Stop all writers before copying live state.** Allow time for long operations to finish. A restart can interrupt command monitoring, browser approvals and single-use links even when work at a remote system continues.

Keep an encrypted, access-controlled backup outside the checkout and host. Record the full Git SHA or image ID, Python version, dependency constraints, service definition, account, mount layout and configuration overrides. Save the original YAML, `.env` and any external secret references. Include the original session key, client registry, token and dashboard databases, audit logs, SSH trust files, private keys, CA bundles and any operator-managed transfer files you need.

Keep each SQLite database together with its sidecars. A copy of the main file alone may omit committed transactions. See [SQLite WAL persistence](https://sqlite.org/wal.html). Older copies can contain live credentials and revoked accounts. Protect them even after a successful upgrade.

### Packaged systemd backup

Run as root from `/opt/beaconmcp`. Set `BACKUP_ROOT` to an existing private backup location outside this checkout. Extend the file list for custom state, secrets, unit overrides, proxy settings and mounts.

```sh
set -eu
umask 077
backup=$(mktemp -d "${BACKUP_ROOT:?set BACKUP_ROOT}/beaconmcp.XXXXXXXX")
git rev-parse --verify HEAD > "$backup/revision"
.venv/bin/python -V > "$backup/python-version"
systemctl stop beaconmcp
tar --acls --xattrs -C / -cpf "$backup/service.tar" \
    opt/beaconmcp/beaconmcp.yaml opt/beaconmcp/.env \
    opt/beaconmcp/constraints.txt var/lib/beaconmcp \
    etc/systemd/system/beaconmcp.service usr/local/bin/beaconmcp
tar -tf "$backup/service.tar" > "$backup/manifest"
```

This example assumes the [current layout](installation.md#systemd) and GNU tar. Older units may still run as root and keep their files inside `/opt/beaconmcp`. Locate the real state first. Never assume that the new service home contains the previous credentials.

### Docker volume backup

From the checkout, set `BACKUP_ROOT` as above. These commands assume the supplied image name and volume. Substitute your actual values. Use `docker stop beaconmcp` in place of `docker compose stop beaconmcp` if you run the container directly.

```sh
set -eu
umask 077
backup=$(mktemp -d "${BACKUP_ROOT:?set BACKUP_ROOT}/beaconmcp.XXXXXXXX")
git rev-parse --verify HEAD > "$backup/revision"
docker inspect --format '{{.Image}}' beaconmcp > "$backup/image-id"
docker volume inspect beaconmcp-state > "$backup/volume.json"
docker compose stop beaconmcp
tar -cpf "$backup/config.tar" beaconmcp.yaml .env docker-compose.yml constraints.txt
docker run --rm --network none --read-only --entrypoint tar \
    --mount type=volume,src=beaconmcp-state,dst=/state,readonly \
    beaconmcp:local -C /state -cpf - . > "$backup/state.tar"
tar -tf "$backup/state.tar" > "$backup/manifest"
```

Retain the original image by immutable ID or a separate protected tag before rebuilding. Store a copy in your approved artifact store if the host itself is at risk. Preserve any files outside the volume separately. The current image uses `/state` as its home. Files from an older container’s writable layer can disappear during replacement.

### Test a restore

In an isolated environment, restore the archive into **new** storage. For Docker, these commands use the same shell variables as the backup example and create a fresh volume.

```sh
restore_volume=$(docker volume create)
docker run --rm -i --network none --read-only --entrypoint tar \
    --mount "type=volume,src=$restore_volume,dst=/state" \
    beaconmcp:local -C /state -xpf - < "$backup/state.tar"
printf 'Restored volume %s\n' "$restore_volume"
```

For the packaged service, inspect the archive and extract it under an empty private recovery directory using `tar --acls --xattrs -C "$recovery" -xpf "$backup/service.tar"`. Restore only trusted archives. Check ownership, permissions and contents against your manifest. Run SQLite integrity checks on the restored copies and confirm that the previous binary can list the expected identities in isolation. Keep this recovery environment disconnected from live infrastructure.

Review the [state migrations](configuration-upgrade.md#preserve-identities-and-persistent-state) before the next step. A startup check uses temporary databases. Only opening a **copy** of your old state in a separate rehearsal can validate the actual migration without changing production.

## Review a candidate

Compare the exact candidate with the deployed revision. Inspect installation hooks, dependencies, configuration, migration code and local modifications. Confirm you have a backup of any local files, including ignored ones. The following first step is read-only with respect to the working tree. It contacts the configured remote and updates local Git references.

```sh
git status --short --branch
git fetch --no-tags origin
git rev-parse --verify HEAD
git log --oneline -20 origin/main
```

Use the intended remote branch instead of `origin/main` if it differs. Fetch the exact tag separately for a release. Verify the source and signer according to your policy **before** running new code. Review [Channels and signatures](#channels-and-signatures) below. Run the preflight against the actual candidate in isolation. Compare your existing files with the new examples and [migrate the configuration](configuration-upgrade.md) without replacing it with sample credentials.

For an in-place Git upgrade, stop the old process and export `REVIEWED_SHA` as the entire approved lowercase commit ID. Run the following in a clean checkout after the backup. A failure is a reason to inspect the checkout.

```sh
(
    set -eu
    export GIT_NO_REPLACE_OBJECTS=1
    target=$(git rev-parse --verify "${REVIEWED_SHA:?set REVIEWED_SHA}^{commit}")
    test "$target" = "$REVIEWED_SHA"
    changes=$(git status --porcelain --untracked-files=no)
    test -z "$changes"
    git merge-base --is-ancestor HEAD "$target"
    git merge --ff-only --no-overwrite-ignore "$target"
    test "$(git rev-parse --verify HEAD)" = "$target"
)
```

Continue only after success. This [fast-forward](https://git-scm.com/docs/git-merge) refuses a divergent branch or a collision with an ignored file. It does not verify a signature by itself. If local patches are required, build and test a reviewed revision containing those changes through your normal release process.

## Manual upgrades

### Docker Compose

After reviewing the new Dockerfile, Compose definition and any environment overrides, build the local image and test the configuration before replacing the service.

```sh
docker compose build --pull beaconmcp
docker compose run --rm --no-deps beaconmcp validate-config
docker compose run --rm --no-deps beaconmcp check-startup
docker compose up -d --force-recreate beaconmcp
docker compose ps
docker compose exec -T beaconmcp beaconmcp auth list
```

This project builds `beaconmcp:local` from source. Check the new image ID against the running container. Reuse the intended state volume and read-only YAML mount. Never pass `-v` to `docker compose down` during an upgrade.

For a plain Docker installation, build a reviewed image and repeat the [Docker CLI checks](installation.md#docker-cli) **without creating another client**. Preserve the stopped old container separately under a different name. Start the new one against the intended volume. Keep exactly one active writer.

### Python and systemd

The server uses the MCP 2.x SDK (`mcp>=2.3,<3`) and requires Python 3.11 or newer. Install the candidate's dependencies and build constraints. For the packaged systemd checkout run this from `/opt/beaconmcp` as root. Keep the service stopped until every check succeeds.

```sh
PIP_CONSTRAINT="$PWD/constraints.txt" PIP_BUILD_CONSTRAINT="$PWD/constraints.txt" \
    .venv/bin/python -m pip install -e '.[wizard]' -c constraints.txt
.venv/bin/python -m pip check
/usr/local/bin/beaconmcp validate-config
/usr/local/bin/beaconmcp check-startup
```

Review differences between `deploy/` and the installed unit and wrapper. Updating the checkout does not install changed service definitions. Preserve local settings and apply reviewed unit changes explicitly. If a unit changed, run `systemctl daemon-reload`. Then start the service.

```sh
systemctl start beaconmcp
systemctl is-active beaconmcp
systemctl show beaconmcp --property=MainPID,NRestarts,WorkingDirectory
```

For a standalone installation use the same pip constraints with the actual interpreter. Omit `[wizard]` if you do not use the editor. Prefer [recreating a virtual environment](https://docs.python.org/3/library/venv.html) at its final path over moving an existing one. For a wheel deployment install the reviewed wheel and its matching constraints through the same deployment system. Run `beaconmcp validate-config` and `beaconmcp check-startup` in the service environment before switching.

## Verify the running service

Check the actual listener, service account, interpreter, working directory and process start time. Verify the image ID for a container or compare the full checkout and recorded startup revisions when available. Run [the local and public probes](installation.md#verify-the-service), sign in again, confirm the expected roles and complete one permitted read. Keep upgrade traffic restricted until these checks pass.

`/health` proves that a BeaconMCP process returned the expected marker. It does not identify a build or prove backend connectivity. A package version can span several commits. If the startup revision is missing or differs from the intended checkout, inspect the running unit and deployment artifacts before making another change.

## Update policy

Configure the following under `features`. The example disables remote Git checks and application through the dashboard and MCP. It matches a newly installed packaged systemd service.

```yaml
features:
  updates:
    enabled: false
    allow_self_update: false
    channel: branch
    require_signed: false
```

| Policy | Effect |
| --- | --- |
| `enabled: false` | No update fetches by this subsystem, no maintenance tools and no dashboard check. Other configured features can still contact their own providers. |
| `enabled: true` with `allow_self_update: false` | Admins can check a Git installation. Applying the change stays outside BeaconMCP. Checks can contact the Git remote and write Git objects and private refs. |
| Both switches true | The runtime defaults. Administrators may be offered self-update when the installation and candidate pass the checks. |
| `require_signed: true` | Enforce the configured trust policy on the selected object. Defaults to `false`. Provision trust before enabling it. |

Restart after changing policy. The bundled Compose image contains a Python package, without a Git checkout. It cannot discover or apply a revision through Git. The packaged service runs with read-only code under an unprivileged user. Keep this separation in place for manual upgrades. Enabling switches alone cannot grant filesystem or service-manager permissions.

### Channels and signatures

- `branch`, the default, resolves the current default branch advertised by `origin` and fetches its tip. With signing required, the tip **commit** must pass [Git commit verification](https://git-scm.com/docs/git-verify-commit).
- `release` mirrors upstream version tags into `refs/beaconmcp/tags/`. The highest numeric `v` tag wins, such as `v2.1.0`. Prerelease suffixes are excluded. With signing required, [Git tag verification](https://git-scm.com/docs/git-verify-tag) must succeed on the annotated tag object and its embedded tag name must match the selected release. A lightweight tag is insufficient.
- If the remote has no matching tag, the release check reports an error. If the chosen target lacks a trusted signature, application is blocked. There is no automatic fallback to an unsigned target, a previous tag or another channel. A package version or repository tag does not establish that a signed release exists.

Verification runs as the service user with `gpg.minTrustLevel=fully`. Provision and audit the relevant keyring or [SSH allowed signers file](https://git-scm.com/docs/git-config) under that identity. Verify signer fingerprints through an independent channel. The server does not import signing keys. Trusting a shared hosting-platform signing key can accept many authors. A verified target alone cannot establish review of every dependency or the running process.

## Self-update

Use only in a dedicated Git installation whose service identity is intentionally allowed to fetch from the trusted remote, modify that checkout, install dependencies and perform the chosen restart. This effectively grants deployment privileges to the update path. Avoid granting broad root access to enable it. Keep an independent recovery channel.

### Dashboard

An admin opens **Settings → Updates** and chooses **Check for updates**. Review the channel, full target, signatures, changes, blockers and suggested configuration additions. **Review and apply** opens the approval dialog when available.

The status request uses `GET /app/api/update`. A forced refresh and `POST /app/api/update/apply` require CSRF verification. Applying an update requires a current built-in TOTP or recent authentication at the SSO provider. A queued dashboard approval expires after five minutes. SSO authentication must still be recent when work starts. A changed target requires another review.

### MCP tools

1. Call `beaconmcp_check_update` with `force: true` for a fresh comparison. A normal successful check can be cached for six hours and a failed check for 15 minutes. A forced check cannot bypass an active update.
2. Review `checkout_sha`, `startup_sha`, `latest_sha`, `channel`, `signature_ok`, `commits`, `config` and `blockers`. The preview shows up to 20 non-merge commits. The configuration comparison looks at the candidate examples and your files and environment. It suggests names to review. It does not validate required values or edit your files.
3. Only after review, call `beaconmcp_self_update` with the **full** `latest_sha` as `expected_sha`. The server accepts exactly 40 or 64 lowercase hexadecimal characters. Short refs and branch or tag names are insufficient. `restart` defaults to `true`.
4. A supported form asks for confirmation. Decline, cancellation or failure stops the call. A caller without a form may use an explicit boolean `confirm: true` where policy allows it. That flag is a caller assertion, so require a supported form with [strict confirmation](configuration.md#confirmations) when human verification is essential. Keep the tool in the active profile.

Check `error` even when `available` is false. A check can fail because the installation cannot query Git or because the remote is unavailable. A missing signature result means verification did not establish trust.

### Applying a revision

The updater serializes work and uses a checkout lock on POSIX. It checks tracked changes, verifies the starting revision and resolves the candidate again. A changed target, divergent history, unsafe checkout or unfinished restart can block application. It fast-forwards to the reviewed revision, reinstalls dependencies using the candidate constraints when present and runs `check-startup` in a separate process with the selected configuration.

An install or startup failure triggers an attempt to restore the previous checkout and reinstall its dependencies. The updater stops on unexpected checkout changes. The rollback protects local work, including collisions with ignored files. A staged change blocks automatic rollback. The restart monitor can preserve unrelated unstaged edits when they do not conflict. Examine the actual result even when a rollback was attempted.

A restart is only scheduled for a recognized systemd service running under systemd when requested. A watched restart runs separately from the service. It normally waits five seconds before restarting, allows 90 seconds to observe a healthy local endpoint and checks for stability over 30 seconds with the same service PID and restart count. A failed monitored start can trigger rollback, dependency restoration and a second start. An unwatched restart has no automatic health rollback. A manually started process requires an operator restart.

## Read the outcome

Check the whole result, including `steps`, `code`, `rolled_back`, `restart_mode` and `restart_scheduled`. The immediate `ok` or MCP `applied` value can also describe an already-current checkout or a completed file update with no confirmed restart.

| Result or code | Operator action |
| --- | --- |
| `confirmation_required`, `expected_sha_required` or `target_changed` | Retrieve and review the current candidate before giving new approval. |
| `policy_blocked`, `busy` or `lock_unavailable` | Check the active policy, other operations and the filesystem. Do not remove locks to force an update. |
| `restart_required` or `checkout_changed` | Compare the running process, checkout and dependencies. Reconcile local changes before restarting. |
| `restart_unconfirmed` with `state: unknown` | The scheduling request was interrupted. The files may already have changed and a restart may still run. Inspect the service and monitor **before** another restart or update. |
| `restart_status_unavailable` | The server could not persist restart status. Verify the unit, code and environment manually. |

A monitored installation records `.beaconmcp-update.json` in the checkout. The next update check exposes it as `last_update`. Inspect the timestamp and source and target revisions. A missing or stale file cannot certify the current process.

| Monitor outcome | Meaning |
| --- | --- |
| `pending` | No final outcome yet. Inspect the service and monitor before intervening. |
| `healthy` | A stable process answered. Verify the intended build independently. |
| `unwatched`, `restart_not_scheduled` | Check the actual service and complete any required manual restart. |
| `superseded`, `rollback_dirty` | The checkout changed or contains work the rollback cannot replace. Preserve edits and investigate. |
| `rolled_back` | The prior checkout passed the monitored recovery checks. Verify database compatibility, dependencies and the actual running revision. |
| `rollback_failed`, `rollback_dependencies_failed`, `rollback_restart_failed`, `rollback_unhealthy` or `invalid_status` | Treat recovery as incomplete. Inspect the files and logs, then use the independent recovery procedure. |

The audit trail records dashboard and MCP update attempts. The final health-monitor result is separate. A stable PID, successful HTTP response and matching checkout do not independently attest the code loaded by the process.

## Roll back

1. Take the service out of traffic. Check for an active update or monitor and let it settle or coordinate a controlled stop. Stop the service and preserve a separate copy of the failed state and relevant logs.
2. Identify the last known-good full revision or retained image ID. Recover the old source in a **separate clean checkout** or use that immutable image. Restore the matching constraints and rebuild the previous Python environment at its intended path. Preserve local changes for review.
3. If the new version opened real state, restore the compatible protected backup into clean storage. Include YAML, environment, session key, client registry, databases, sidecars and trust files. Automatic checkout rollback does **not** reverse database migrations. Never give the new token database to an older binary.
4. For Docker, mount the tested recovery volume at `/state` and the matching YAML read-only at `/config/beaconmcp.yaml`. Check the image ID and volume mapping before starting. For systemd, restore the correct service user, paths, permissions and unit. Reload systemd if the installed unit changed.
5. Reconcile changes since the backup, especially client and token revocations, passkeys, TOTP replay state and role restrictions. Restoring a backup can revive access that was removed later. Keep traffic blocked until those changes are reapplied or affected credentials are retired.
6. Run validation, startup checks and [service verification](#verify-the-running-service). Confirm the intended identity can perform a permitted read and a restricted identity remains restricted. Restore traffic only after these checks pass.
