# Architecture decision · One server, independent capabilities

This record revisits the April 2026 design. For a working configuration,
use the [configuration guide](../../configuration.md) and
[example file](../../../beaconmcp.yaml.example).

## Decision

One HTTP service exposes an MCP endpoint and an optional web console.
The configured inventory determines which integrations can be registered.
Proxmox, SSH and management controllers can operate independently. Some
guest workflows also require an SSH path. Software maintenance has a
separate policy. A requester sees the intersection of registered tools
and the account's role.

The server resolves configured targets before handing a request to an
adapter. Preserve the client and the owner through authorization, tool
selection, approval and cleanup. A write that depends on a complete view
must stop when that view is unavailable. A read can return partial data
as long as it describes the missing information.

## Operational consequences

- An SSH-only installation should be usable without inventing a Proxmox node.
- An accepted Proxmox task can still fail. Retain the node and UPID and
  check the task result before reporting completion.
- A controller name, guest number or display label alone may be ambiguous.
  Ask for enough information to choose one target.
- Each additional integration brings credentials and failure modes.
  Register only what the installation needs. Keep real secrets outside
  the checkout.

The [registry tests](../../../tests/test_capability_matrix.py) exercise
discovery. The [tool reference](../../tools.md) gives the current shapes,
permissions and examples. The [security guide](../../security.md) describes
the trust boundaries and deployment assumptions.
