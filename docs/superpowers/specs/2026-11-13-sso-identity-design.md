# Architecture decision · Separate the person from the connector

This record revisits the November 2026 identity design. Follow the
[security guide](../../security.md#sso-openid-connect) and
[configuration guide](../../configuration.md) for deployment.

## Decision

A matching OpenID Connect rule without `client` gives a person a local
account keyed to the issuer and subject. A rule with a client selects a
different workflow, in which the identity can authorize an eligible
existing client. Account labels and email addresses can change. They
are unsuitable as durable grant keys.

Dynamic registration creates a connector. The consent flow records the
approving owner and the applicable role. The connector and the owner stay
distinct throughout token validation and protected operations. Show the
destination and requested access before consent. A matching logo or display
name is only a recognition aid.

## Consequences

- Keep MFA and recovery policy at the provider. Sensitive web actions
  require a sufficiently recent authentication time.
- `auth_mode: sso` changes built-in browser sign-in. Existing script
  credentials have their own lifecycle. Inventory and revoke them explicitly.
- Ending an upstream account's access also requires local revocation and
  an appropriate change to the matching rule or provider policy.
- Old grants without enough owner information may require consent again.
  Follow [the compatibility guide](../../client-registry-compatibility.md)
  before changing versions.

[Identity tests](../../../tests/test_sso_identity.py) cover account
creation and reuse. [Provider boundary tests](../../../tests/test_oidc_boundaries.py)
and [grant checks](../../../tests/test_identity_boundaries.py) cover failures.
