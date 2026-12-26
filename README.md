<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="src/beaconmcp/assets/wordmark-dark.svg">
    <img alt="BeaconMCP" src="src/beaconmcp/assets/wordmark-light.svg" width="336" height="56">
  </picture>
</h1>

BeaconMCP connects a web console and MCP clients to **Proxmox VE, SSH hosts and physical management controllers**. Check a guest, follow a backup to its final state or inspect power when the operating system is down. Configure only the systems you use. The console works without an AI provider.

[Install](docs/installation.md) · [Connect a client](docs/clients.md) · [Use the console](docs/dashboard.md) · [Tool reference](docs/tools.md) · [Security](docs/security.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-demo/overview-dark.png">
  <img src="docs/dashboard-demo/overview.png" alt="Overview in a three-node test lab with CPU, memory, uptime and the guest filter">
</picture>

*The running console connected to a synthetic lab. [See the mobile view and task workflow](docs/dashboard-demo/README.md).*

## Try it without infrastructure

Use Python 3.11 or later on a Unix-like system. Start in a clean checkout of the revision you want to test. These commands create a virtual environment, install the constrained dependencies and exercise the SDK against disposable machines simulated in memory.

```sh
python3 -m venv .venv
. .venv/bin/activate
export PIP_CONSTRAINT="$PWD/constraints.txt"
export PIP_BUILD_CONSTRAINT="$PIP_CONSTRAINT"
python -m pip install -c constraints.txt '.[wizard]'
python tests/test_integration.py --section proxmox
python scripts/tool_reference.py --shape pve-ssh
```

The test prints the outcomes of guest and task checks. The final command lists the tools a sample Proxmox and SSH installation can advertise with updates off. Neither command needs a service account, a running cluster or an API key.

## Connect your lab

1. Choose [Compose, systemd or a manual install](docs/installation.md). Set up a private state directory and a stable dashboard session key. For an interactive configuration, run `beaconmcp init` in the environment with the wizard installed.
2. Add one target with limited upstream privileges. Set `server.access.default_role` to `observer`, select the `extended` confirmation profile and enable `server.confirm_strict` before connecting an assistant. Keep the listener on loopback during setup.
3. Run `beaconmcp validate-config` and `beaconmcp check-startup` in the service environment. Both run locally. For built-in authentication, create the first identity with `beaconmcp auth create --name "Lab operator"`. Store the secret privately and scan the displayed QR code with an authenticator.
4. Start the service following the installation guide. Open `/app/overview` on your origin. Use **API access** or **Connectors** to set up a client. The Streamable HTTP endpoint is `/mcp`. Use HTTPS for remote access.
5. Call `tools/list` as that identity. Begin with a read such as `cluster_overview` or `bmc_list_devices`. Grant additional access only after checking the returned targets and the client's approval behavior.

**Existing installations** should read the [upgrade and rollback guide](docs/configuration-upgrade.md) before first startup. Back up the credential registry, session key, configuration, databases and SSH pins together. Some schema changes require a fresh sign-in.

## What to check during an incident

| Question | In the console | From an MCP client |
| --- | --- | --- |
| Where is the guest running? | Search **Overview** by name or VMID. Check the node and missing inventory. | Use `vm_find`, then `proxmox_vm_status` with that node and ID. |
| Did the backup finish? | Open **Operations** and select the task or enter its full UPID. | Call `proxmox_get_tasks`, then `proxmox_task_status`. A submission can still fail. |
| Is the physical server powered on? | Select **Check power** next to the controller. | Use `bmc_power_status` with its exact device ID. Confirm TLS and the selected system. |
| Did a command outlive the client? | Check recent SSH sessions for the current client in **Operations**. | Poll the matching command tool with `exec_id`. Inspect the exit code before repeating anything. |

## How access works

One Python service hosts OAuth, the browser UI and the MCP endpoint. An HTTP bearer identifies a client and its owner. The server filters tools, checks the active role, requests confirmation where required and dispatches to the configured backend. The dashboard uses the local MCP endpoint for infrastructure calls. It keeps sessions, conversations, passkeys and usage in SQLite.

- **Permissions** apply to the whole configured inventory. Without `server.access`, authenticated owners retain administrator rights. Distinct machine boundaries need separate deployments and upstream credentials.
- **Approval** depends on both the tool and the arguments. In the default non-strict mode, calls can proceed when a client has no form support. A rejected or failed prompt blocks execution. Check the [confirmation matrix](docs/confirmation-profiles.md).
- **Trust** starts with a restricted listener, exact allowed hosts and origins, trusted proxy addresses, verified TLS and SSH host keys. Protect shell access, transfer links, backups and logs as privileged data.
- **Optional AI** uses Gemini for Assistant conversations. A request can send conversation content and tool results to the provider. Keep secrets out of prompts and review [usage estimates and limits](docs/dashboard.md).
- **Compatibility** varies by client. OAuth, bearer headers, form elicitation and MCP Apps are independent capabilities. Check the [client guide](docs/clients.md) before relying on any one of them.

## Guides by role

| Audience | Guides |
| --- | --- |
| Operators | [Dashboard](docs/dashboard.md) · [Tools and results](docs/tools.md) · [Troubleshooting](docs/troubleshooting.md) |
| Administrators | [Installation](docs/installation.md) · [Configuration](docs/configuration.md) · [Identity and storage](docs/security.md) · [Client registry](docs/client-registry-compatibility.md) |
| Administrators planning a change | [Upgrades](docs/configuration-upgrade.md) · [Updates](docs/updates.md) · [Cloudflare](docs/cloudflare.md) · [Automated TOTP](docs/totp-automation.md) |
| Contributors | [Development and testing](docs/tests.md) · [Design system](docs/design-system.md) · [Brand assets](docs/brand.md) |

## Contributing

Start with a small reproduction on synthetic data. Add a regression test, update the matching guide and run the [local checks](docs/tests.md). For a tool change, verify discovery, permissions, both confirmation profiles and failure responses. For a UI change, include keyboard and narrow-screen evidence without credentials.

## License

[Apache License 2.0 with the Commons Clause](LICENSE). Read the complete terms before redistributing the software. [Bundled client marks](src/beaconmcp/assets/client_logos/SOURCE.md) have separate provenance.
