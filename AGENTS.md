# Repository Guidelines

## Project structure

BeaconMCP serves MCP clients and a web console from one Python process.
Start in `src/beaconmcp/`. The CLI and HTTP setup live in `__main__.py`,
tool registration in `server.py`, and permission and approval checks in
`access.py` and `confirm.py`. Backend code lives in `proxmox/`, `ssh/` and `bmc/`.

Edit console templates and static files in `dashboard/`, embedded MCP panels
in `proxmox/apps/` and shared images in `assets/`. Follow the
[design system](docs/design-system.md) for UI changes.

## Setup and local development

From a clean checkout on Linux or macOS, use Python 3.11+, Git, GnuPG and
a current Node.js release. Install the editable package, wizard and test tools.

```sh
python3 -m venv .venv
. .venv/bin/activate
export PIP_CONSTRAINT="$PWD/constraints.txt"
export PIP_BUILD_CONSTRAINT="$PIP_CONSTRAINT"
python -m pip install -c constraints.txt -e '.[wizard,dev]' build
```

Run `python tests/test_integration.py` to exercise both MCP protocol paths
offline. To serve a configured lab on loopback, follow the
[manual setup](docs/installation.md#python-environment), then run `beaconmcp serve`.
Keep real credentials, databases and `.env` files out of tests.

## Coding conventions

Indent Python with four spaces. Use `snake_case` for modules and functions,
`PascalCase` for classes and `UPPER_CASE` for constants. Run
`ruff check src tests scripts` for linting. Ruff checks E and F rules except
E501. Write short English comments in mostly lowercase with minimal punctuation.
Explain only non-obvious decisions.

## Testing and packaging

- Add regression tests in `tests/test_*.py` using pytest and pytest-asyncio.
  Run `python -m pytest -q -rs` and review skips. Coverage has no fixed threshold.
- Run `node --test tests/frontend/*.test.cjs` for browser controllers.
  See the [test guide](docs/tests.md#browser-workflows) for Playwright flows in `tests/browser/`.
- For tool changes, verify discovery, permissions and both confirmation profiles.
  Assert that rejected requests never reach the backend. Refresh
  [the tool reference](docs/tools.md) with `python scripts/tool_reference.py --write`.
- Include new files in the relevant `pyproject.toml` build targets and stage them.
  Run `python -m build && python scripts/check_dist.py` to verify the wheel and
  source archive against tracked files.

## Commits and pull requests

Use concise Conventional Commits, such as `fix(auth): bind dashboard bearers to direct accounts`.
Avoid em dashes in commits. Omit AI attribution from commits, PRs, issues and reviews.

Describe the behavior change, link relevant issues and report checks run.
Update affected guides. For console changes, include redacted screenshots
at narrow widths and describe keyboard navigation results.
