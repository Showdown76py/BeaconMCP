# Development and testing

Use a clean Git checkout on Linux or macOS with a disposable home directory.
Keep production configuration, shell profiles, SSH agents and credentials out
of it. Some tests start local processes, bind loopback sockets or build a
temporary Git repository. The default suite needs no homelab.

## Local checks

Use Python 3.11 or later, Git, GnuPG and a current Node.js with the built-in
test runner. Linux provides the full set of filesystem checks. On a minimal
distribution install the ACL tools too. Use one checkout per parallel run.

```sh
python3 -m venv .venv
. .venv/bin/activate
export PIP_CONSTRAINT="$PWD/constraints.txt"
export PIP_BUILD_CONSTRAINT="$PWD/constraints.txt"
python -m pip install -c constraints.txt -e '.[wizard,dev]'
python -m pip check
ruff check src tests scripts
python -m pytest -q -rs
node --test tests/frontend/*.test.cjs
python scripts/tool_reference.py --check
```

Run from the root of the checkout. The editable install includes the Textual
wizard. The two absolute paths keep the constraints available in temporary
build directories. Check the [CI workflow](../.github/workflows/ci.yml) for
the interpreter matrix and the exact installation steps.

Read the short skip report. A missing GPG executable, an unsupported rename
primitive or a filesystem without the expected ACL support changes what the
run proves. If a sandbox blocks GPG or local sockets, repeat on an isolated
host that allows them. Keep assertions enabled.

For branch coverage, install the optional development tool in that environment.

```sh
python -m pip install coverage
python -m coverage run --branch --source=beaconmcp -m pytest -q
python -m coverage report -m
```

Inspect uncovered decisions as well as line counts. A child process may
exercise code outside the parent coverage file. A covered branch still
needs an assertion about its effect, especially when it authorizes a write.

## SDK workflows

```sh
python tests/test_integration.py
python tests/test_integration.py --section proxmox --test-vmid 109
python tests/test_integration.py --section ssh
python tests/test_integration.py --section bmc
python scripts/tool_reference.py --shape full --json
```

The first command runs all sections with the Python SDK, first in legacy
mode and then with the 2026-07-28 protocol. Fixtures replace the managed
services. The offline runner blocks outgoing connections, DNS and process
launches. `--test-vmid` selects a **synthetic** guest. The
[tool reference](tools.md) covers capability profiles and role limits. Use
`python scripts/tool_reference.py --write` to refresh the generated table
after a registry change, then review the diff.

For HTTP negotiation, authorization and session handling, also run the
[transport tests](../tests/test_mcp_http_stack.py). For a sensitive action,
exercise denial, expired approvals, changed identity or role, incomplete
inventory, queueing and failure after acceptance. Assert that the target
received no call on refusal.

### Opting into a lab read

Only use `--live-read` with explicit permission for a disposable lab. It
requires `--section proxmox` or `--section bmc` and `--config` pointing to a
separate YAML file. There is no SSH or lifecycle mode for live reads.
The runner clears the environment and disables dotenv. The file must be
self-contained and private. Use a short-lived, read-only credential.

Choose one Proxmox node with TLS verification or one direct TLS-verified
iLO or Redfish controller. Omit SSH, jump hosts, `server.access` and all
other targets. The runner requests node status or controller power status
through the in-process SDK. It reports a pass or a generic failure. It
cannot establish that another tool or a third-party application works.

## Browser workflows

Install the test driver separately. The following Linux command can install
system libraries, so use it in a disposable development environment. A
minimal ARM64 Linux image may also need `libatomic1` before Playwright starts.
On macOS use `python -m playwright install chromium`.

```sh
python -m pip install -c constraints.txt -r tests/browser/requirements.txt
python -m playwright install --with-deps chromium
artifacts=$(mktemp -d)
for flow in overview native chat update
do
  python tests/browser/smoke.py --flow "$flow" --output "$artifacts/$flow" || exit 1
done
```

The runner creates a fresh browser context, a temporary account and a
loopback HTTP server. The real routes handle cookies, form submissions,
CSRF and streaming. The lab supplies inventory, task and hardware responses,
scripted assistant turns and simulated update outcomes. It never needs a
model key or an update remote. Give each run a **new** output directory.

| Flow | What to look for |
| --- | --- |
| `overview` | Sign-in, navigation, guest filtering, incomplete or stale results, tasks and settings |
| `native` | JavaScript disabled, form login and access to server-rendered pages |
| `chat` | Approval, rejection, interruption, history, task links and embedded panels |
| `update` | Preview, refusal, an unsuccessful attempt and a pending restart |

The default pair is a 1440 × 940 light desktop and a 390 × 844 dark phone.
Try `--screens compact landscape` for 320 × 640 and 720 × 470 outside the
update flow. Use `--shape pve`, `--shape ssh` or `--shape bmc` on the overview
flow to isolate a capability. The default is `mixed`. Select an installed
browser with `--browser chromium`, `chrome`, `firefox` or `webkit`.

Pass `--axe` with a trusted local copy of `axe.min.js` for automated checks
on scripted pages. Review the PNG files too. Tab through each form, submit
invalid input and follow the error back to the field. Check the default
focus on a destructive prompt, Escape, focus restoration, 200% zoom,
reduced motion and both themes. Use a screen reader to verify live regions
and labels before claiming assistive technology support. Browser emulation
does not establish the behavior of a physical phone, authenticator or host
application. See the [gallery](dashboard-demo/README.md) and
[design system](design-system.md).

## Packaging and service checks

Use a fresh checkout with an empty `dist` directory. The archive comparison
reads the Git index for the file list and the working tree for file bytes.
Include newly added files in the index before testing.

```sh
python -m pip install -c constraints.txt build
python -m build
python scripts/check_dist.py
```

The wheel must carry the runtime templates, scripts, styles, icons, panels
and license. Install it outside the checkout, run `python -m pip check`,
then repeat the HTTP and browser checks using the installed package. Follow
[installation](installation.md) in a disposable machine to exercise Docker,
Compose or systemd. Verify file owners, startup from a different directory
and persistence across a restart. Use a copy of synthetic state to practice
[upgrade and recovery](updates.md).

When reporting a problem, include the revision, Python and browser versions,
the smallest synthetic configuration, commands, observed result and expected
result. Remove credentials, cookies, QR codes, transfer URLs and private host
identifiers from every attachment.
