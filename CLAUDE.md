# Working on BeaconMCP

Start with the [local test setup](docs/tests.md). Use a new checkout and
synthetic configuration. Never load a real `.env`, client registry, keyring
or server database into tests. The default [SDK scenarios](tests/test_integration.py)
exercise the server in memory. Running `doctor` or opting into a lab read
contacts configured systems.

## Where a request goes

| Responsibility | Start here |
| --- | --- |
| CLI, HTTP assembly, state paths and startup validation | [entry point](src/beaconmcp/__main__.py), [configuration](src/beaconmcp/config.py) |
| Sign-in, grants, revocation and roles | [auth](src/beaconmcp/auth.py), [OIDC](src/beaconmcp/oidc.py), [access](src/beaconmcp/access.py) |
| Tool registration, dispatch and confirmations | [server](src/beaconmcp/server.py), [confirmation](src/beaconmcp/confirm.py), [outcomes](src/beaconmcp/outcomes.py) |
| Target selection and execution | [Proxmox](src/beaconmcp/proxmox), [SSH](src/beaconmcp/ssh), [controllers](src/beaconmcp/bmc), [transfers](src/beaconmcp/transfers.py) |
| Pages, streaming, MCP panels and state | [dashboard](src/beaconmcp/dashboard), [embedded resources](src/beaconmcp/proxmox/apps) |
| Source updates and service lifecycle | [updates](src/beaconmcp/updates.py), [deployment files](deploy) |

## Change a contract

1. Reproduce the behavior on a fixture. Include a denied request and a
   partial response where relevant. Check the effect at the service boundary.
2. Keep owner and client identity distinct through dispatch, approval and
   cleanup. A recognizable name or logo gives a client no additional rights.
3. For an MCP change, check discovery, schema, annotations, permissions,
   approval text, structured results and the effect on both protocol paths.
   Keep [the tool reference](docs/tools.md) in sync with the real registry.
4. For a persistence change, test upgrades on populated files, a second
   startup and recovery from an interrupted write. Document when older code
   needs a pre-upgrade backup.
5. For a console change, follow the [design system](docs/design-system.md).
   Exercise narrow screens, keyboard navigation, failure feedback and
   server-rendered sign-in. Test panels separately from their host.
6. Run targeted checks, then the suite and package comparison in the
   [test guide](docs/tests.md). Keep reports free of private data.

Use concise Conventional Commits. Write short English comments only when a
decision is hard to infer from the code. Keep credentials, generated builds
and local test artifacts out of commits.
