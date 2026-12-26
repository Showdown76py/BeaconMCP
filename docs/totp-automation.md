# Credentials for unattended jobs

A monitoring job usually needs inventory and health data. Give it a dedicated
`observer` owner. Keep its credentials separate from human and admin accounts.
If a process can read both a TOTP seed and the client secret, compromising that
process compromises both factors. See [OWASP's MFA guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).

## Choose a credential

| Workload | Use | Renewal |
| --- | --- | --- |
| Scheduled health report | A named token for a dedicated observer | Rotate before expiry in `/app/tokens`. |
| Short script started by a person | `client_credentials` with an operator-entered code | Repeat the exchange with a fresh code after 24 hours at most. |
| Interactive connector | Browser OAuth with PKCE | Refresh within the 24-hour sign-in, then authorize again. |

For the script grant, send `grant_type=client_credentials`, `client_id`,
`client_secret` and `totp` in the body of an HTTPS `POST /oauth/token`.
Use an HTTP library that keeps request bodies and token responses private.
SSO accounts and derived connectors cannot use this grant.

## Set up a scheduled report

1. Set [owner roles](security.md#assign-roles-before-connecting-a-client) before
   issuing credentials. An omitted access policy gives admin access. Check the
   role in the dashboard and the tool list from a test client.
2. At `/app/tokens`, create a token named for the job. A built-in owner needs
   a fresh code. An SSO owner needs recent provider authentication.
   Save the value directly to the job's [secret store](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).
   The dashboard shows it once.
3. Configure the [HTTP client](clients.md) to read the token at runtime.
   Keep the bearer out of command lines, repositories, traces, job output
   and shared environment files. Test `tools/list` on an isolated instance.
   An observer should see `security_end_session` and no `ssh_run`.
4. Schedule rotation before `server.named_token_ttl` expires. The default is
   30 days. Leave a slot free under the three-token limit. Install and test the
   replacement, then revoke the old token. Calling `security_end_session` with
   a reusable token revokes it too.

Changing the configured lifetime affects newly issued tokens. Revoke older
ones separately. A job that intentionally holds both factors still needs its
own account, restricted execution environment, audited secret access and a
rotation plan. Never copy a human's seed into the job.

## Handle failures

- A code can be spent once per owner, including through a connector. Wait
  for the next [TOTP step](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)
  and check clock synchronization before another manual attempt.
- Stop unattended retries on `invalid_grant` or persistent `401`. Check the
  identity, expiry and rotation history. Respect `Retry-After` on `429`.
  Do not repeat a write whose result is unknown.
- For a leaked bearer, revoke it and review the [audit trail](security.md#audit-trail).
  For an exposed seed or client secret, revoke the [owner](client-registry-compatibility.md)
  and provision a replacement. Review any copied files and issued links.
