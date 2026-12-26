"""OAuth review rendered without the dashboard."""

from __future__ import annotations

import base64
import hashlib
import re

from beaconmcp import oauth_ui
from test_dashboard_integration import _markup_controls


def _render(**kw) -> str:
    args = dict(
        host="beacon.homelab.fr",
        client_id="beaconmcp_7f3a",
        client_name="Claude Code",
        logo_url="/oauth/logo/si/claude",
        redirect_uri="http://localhost:53172/callback",
        kinds=oauth_ui.capability_kinds(proxmox=True, bmc=True, ssh=False),
        params={"client_id": "beaconmcp_7f3a"},
        banner="",
        locked=False,
        approved=False,
        passkeys_on=True,
        ticket="",
        access_expiry="&mdash;",
        ticket_expiry="&mdash;",
    )
    args.update(kw)
    return oauth_ui.render_authorize_page(**args)


def test_redirect_host_bold() -> None:
    page = _render()
    assert "http://<strong>localhost</strong>:53172/callback" in page
    assert "Redirects to" in page


def test_redirect_host_bold_with_userinfo_like_path() -> None:
    page = _render(redirect_uri="https://claude.ai/api/mcp/auth_callback?x=<y>")
    assert (
        "https://<strong>claude.ai</strong>/api/mcp/auth_callback?x=&lt;y&gt;" in page
    )


def test_no_session_line() -> None:
    assert "<span>Session</span>" not in _render()


def test_capability_kinds_only_no_counts() -> None:
    page = _render()
    assert "Proxmox · BMC" in page
    assert "nodes" not in page and "iLO" not in page


def test_power_copy_soft() -> None:
    page = _render()
    assert "Confirmed in your client when it supports it" in page
    assert "asks you to confirm first" not in page


def test_no_bmc_no_power_row() -> None:
    page = _render(kinds=oauth_ui.capability_kinds(proxmox=False, bmc=False, ssh=True))
    assert "Power off" not in page and "Run shell commands" in page


def test_known_client_logo_and_name() -> None:
    page = _render()
    assert 'src="/oauth/logo/si/claude"' in page and "Connect Claude Code" in page


def test_passkey_result_precedes_the_consent_choices() -> None:
    page = _render(approved=True, ticket="ticket")
    controls = _markup_controls(page)
    assert page.index('id="passkey-ok"') < page.index('id="finish-btn"')
    assert controls["passkey-ok"][1]["tabindex"] == "-1"
    assert "passkey-error" in controls["add-passkey-btn"][1]["aria-describedby"].split()
    assert 'id="passkey-ok"' not in _render(passkeys_on=False)


def test_passkey_first_when_enabled() -> None:
    page = _render()
    assert page.index('id="passkey-btn"') < page.index('id="totp-inputs"')
    assert 'data-passkeys="true"' in page


def test_escapes_client_name() -> None:
    page = _render(client_name="<img src=x onerror=alert(1)>")
    assert "<img src=x onerror" not in page


def test_locked_disables_only_the_code_path() -> None:
    ids = _markup_controls(_render(locked=True, oidc_label="Organization"))
    assert ids["auth-error"][1]["tabindex"] == "-1"
    for name in ("totp", "verify-btn"):
        assert "disabled" in ids[name][1]
    for name in ("oidc-btn", "passkey-btn"):
        assert "disabled" not in ids[name][1]


def test_approved_shows_done_step() -> None:
    page = _render(approved=True, ticket="t1")
    assert 'id="step-verify" hidden' in page and 'value="t1"' in page


def test_review_starts_before_the_granted_scope_in_both_flows() -> None:
    challenge = _markup_controls(_render())
    assert "hidden" in challenge["review-title"][1]
    page = _render(approved=True, ticket="t1", role="operator")
    controls = _markup_controls(page)
    assert "hidden" not in controls["review-title"][1]
    assert page.index('id="review-title"') < page.index("Requested access · Operator")
    for control in ("review-title", "finish-btn"):
        references = controls[control][1]["aria-describedby"].split()
        assert {"scope-title", "scope-items", "redirect-host"} <= set(references)
        assert all(ref in controls for ref in references)
    assert "decision-help" in controls["deny-btn"][1]["aria-describedby"].split()


def test_approval_screen_shows_redirect_host() -> None:
    page = _render(
        approved=True,
        ticket="t",
        redirect_uri="https://evil.example.net/cb?x=1",
    )
    done = page.split('id="step-done"', 1)[1]
    assert '<div class="rc-host" id="redirect-host">evil.example.net</div>' in done
    assert "https://<strong>evil.example.net</strong>/cb?x=1" in done
    assert "<code>beaconmcp_7f3a</code>" in done
    assert done.index('id="redirect-check"') < done.index('id="finish-btn"')


def test_native_verification_posts_a_named_code_without_scripts():
    page = _render()
    ids = _markup_controls(page)
    form = ids["authorize-form"][1]
    assert form["method"].upper() == "POST"
    assert form["action"] == "/oauth/authorize"
    tag, code = ids["totp"]
    assert tag == "input" and code["type"] == "text" and code["name"] == "totp"
    assert "required" in code and 'for="totp"' in page
    assert code["autocomplete"] == "one-time-code"
    assert code["pattern"] == "[0-9]{6}" and code["inputmode"] == "numeric"
    assert code["maxlength"] == code["minlength"] == "6"
    assert "disabled" not in code and "disabled" not in ids["verify-btn"][1]


def test_both_decisions_have_native_post_forms_and_the_ticket():
    page = _render(approved=True, ticket="ticket-value")
    forms = re.findall(
        r'<form [^>]*action="/oauth/authorize/finalize".*?</form>', page, re.S
    )
    assert len(forms) == 2
    for decision, form in zip(("allow", "deny"), forms):
        assert 'method="post"' in form.lower()
        assert 'name="ticket"' in form and 'value="ticket-value"' in form
        assert f'name="decision" value="{decision}"' in form
        assert 'type="submit"' in form


def test_csp_covers_the_exact_inline_programs():
    page = _render(oidc_label="Company")
    assert "/app/static" not in page and "/app/brand" not in page
    assert "fonts.google" not in page and "https://fonts.gstatic.com" not in page
    assert not re.search(r"<script[^>]+src=| on(click|error|load)=| style=", page)
    csp = oauth_ui.SECURITY_HEADERS["Content-Security-Policy"]
    assert "unsafe-inline" not in csp
    for rule in ("default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"):
        assert rule in csp
    for tag in ("script", "style"):
        sources = re.findall(f"<{tag}>(.*?)</{tag}>", page, re.S)
        assert sources
        for source in sources:
            digest = base64.b64encode(hashlib.sha256(source.encode()).digest()).decode()
            assert f"'sha256-{digest}'" in csp.split(f"{tag}-src ", 1)[1].split(";")[0]


def test_mixed_permissions_show_shell_and_platform_access():
    page = _render(kinds=oauth_ui.capability_kinds(proxmox=True, bmc=True, ssh=True))
    assert "Run shell commands" in page and "VMs" in page and "files" in page
    assert "Power off" in page and "Logged in the audit trail" not in page


def test_power_copy_tracks_confirmation_policy():
    unguarded = _render(power_confirmed=False)
    assert "Power off" in unguarded and "Confirmed in your client" not in unguarded
    strict = _render(strict=True)
    assert "Power off" in strict and "Requires confirmation" in strict


def test_disabled_native_auth_shows_no_credential_fields():
    page = _render(builtin_on=False, oidc_label="Enterprise <sign-in>")
    ids = _markup_controls(page)
    assert "oidc-btn" in ids and "totp" not in ids and "passkey-btn" not in ids
    assert "Enterprise &lt;sign-in&gt;" in page


def test_no_provider_has_a_recovery_path():
    page = _render(builtin_on=False, oidc_label=None)
    ids = _markup_controls(page)
    assert "oidc-btn" not in ids and "totp" not in ids and "passkey-btn" not in ids
    assert "administrator" in page and "unavailable" in page


def test_display_isolates_direction_controls_without_changing_oauth_inputs():
    target = "https://demo.example/path?item=\u202evalue"
    page = _render(
        params={"redirect_uri": target, "state": '"><img src=x>'},
        client_name="client\u202e",
        redirect_uri=target,
    )
    assert f'name="redirect_uri" value="{target}"' in page
    assert page.count("\u202e") == 1
    assert "<img src=x>" not in page
    assert "https://<strong>demo.example</strong>/path?item=�value" in page
