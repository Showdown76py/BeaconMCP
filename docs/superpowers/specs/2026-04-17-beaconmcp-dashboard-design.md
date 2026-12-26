# Architecture decision · A console with optional chat

This record updates the April 2026 dashboard proposal. The
[dashboard guide](../../dashboard.md) describes the implemented workflows.
The [design system](../../design-system.md) covers layout and interaction.

## Decision

The web console shares an origin with MCP. Server-rendered sign-in,
navigation and ordinary account workflows remain available without a model
key. Overview is the normal landing page. Its diagnostic requests are
limited to named operations and the current account's permissions. A
status check should never start a power action or issue a command.

Operations separates the result of submitting a task from its eventual
outcome. The operator chooses when to refresh. Missing data, stale snapshots
and controller trust warnings must remain visible.

Assistant is optional. It streams progress, keeps conversations under the
owner's account and presents explicit approvals. Interactive panels run
in sandboxed frames. The host checks the frame and the requested action.
A request from a panel cannot silently become consent for a write.

## State and recovery

The browser carries an opaque cookie. The service validates its session
and the underlying account. Keep the signing and storage secrets stable
across intended restarts. Session expiry and sign-out must leave a clear
route back into the console. An interrupted assistant turn cannot be shown
as a completed operation.

See the [session rules](../../security.md), [upgrade guide](../../configuration-upgrade.md)
and [browser workflows](../../tests.md#browser-workflows). Review the
[sample screens](../../dashboard-demo/README.md) with the synthetic fixture.
