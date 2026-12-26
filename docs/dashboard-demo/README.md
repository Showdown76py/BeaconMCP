# Console walkthrough

These are browser screenshots of the application using the [local lab](../../tests/browser/lab.py). All names, loads, timestamps relative to the test, controller responses and assistant messages come from the fixture. The browser signs in against an isolated BeaconMCP service.

[Desktop sign-in](login.png) · [Mobile sign-in](login-mobile.png)

## Inspect the inventory

[Light desktop](overview.png) · [Dark desktop](overview-dark.png) · [Mobile](overview-mobile.png)

![Three nodes and eight guests in the light desktop inventory](overview.png)

Search by guest name or ID, then select the matching guest. Check the node, state and the time of the last response. If a node stops responding, the notice explains which readings are unavailable. A failed refresh retains the previous snapshot and its timestamp.

![A partial inventory marks the unavailable node and scopes the guest count](partial.png)

## Follow a task

The Operations list shows independently reported results. Select a row to read that exact node and task ID, or paste a UPID after an interrupted request. **Check again** reads the status. It never submits a second operation.

![Operations showing a running backup, a failed job and completed starts](operations.png)

## Review a change on a phone

| Sign in | Inspect a guest | Decide whether to proceed |
| --- | --- | --- |
| ![Mobile credential step](login-mobile.png) | ![Guest status and resource details](guest-mobile.png) | ![Assistant asking for approval to restart a single VM](review-mobile.png) |

The restart is a scripted request in the chat fixture. The test presses Escape to reject it. The review identifies the target and consequence before a decision. For this test, no restart is sent.

## Repeat the checks

See [browser testing](../tests.md#browser-workflows) for setup, engines and limitations. The gallery uses Chrome at 1440 × 976 and 390 × 844 CSS pixels. Fresh runs show different timestamps. The overview run leaves Assistant off. The review image uses the separate chat flow.
