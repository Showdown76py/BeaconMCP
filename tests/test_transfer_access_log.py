import logging

import pytest
from uvicorn.logging import AccessFormatter

from beaconmcp import transfers


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/oauth/oidc/callback?code=private&state=state-id", "/oauth/oidc/callback"),
        (
            "/oauth/authorize?resource=https%3A%2F%2Fsite.invalid%2Fmcp%2Fc%2Fprivate&state=state-id",
            "/oauth/authorize",
        ),
        ("/prefix/mcp/c/private", "/prefix/mcp/c/<redacted>"),
        ("/as/private", "/as/<redacted>"),
        (
            "/.well-known/oauth-authorization-server/as/private",
            "/.well-known/oauth-authorization-server/as/<redacted>",
        ),
        (
            "/.well-known/oauth-protected-resource/mcp/c/private",
            "/.well-known/oauth-protected-resource/mcp/c/<redacted>",
        ),
        ("/oauth/register/c/private?state=state-id", "/oauth/register/c/<redacted>"),
        ("/transfers/upload/private?other=state-id", "/transfers/upload/<redacted>"),
        ("/health", "/health"),
    ],
)
def test_credentials_stay_out_of_uvicorn_records(path, expected):
    log = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "",
        0,
        '%s - "%s %s HTTP/%s" %d',
        ("192.0.2.1:123", "GET", path, "1.1", 200),
        None,
    )
    assert transfers.RedactLinkTokens().filter(log)
    rendered = AccessFormatter(
        "%(request_line)s %(status_code)s", use_colors=False
    ).format(log)
    assert rendered.startswith(f"GET {expected}") and rendered.endswith(
        "HTTP/1.1 200 OK"
    )
    for text in (rendered, log.getMessage(), repr(log.args)):
        assert "private" not in text and "state-id" not in text


@pytest.mark.parametrize(
    "message, args",
    [
        ("GET /oauth/authorize?state=private HTTP/1.1", ()),
        ("GET %(path)s HTTP/1.1", ({"path": "/oauth/register/c/private"},)),
    ],
)
def test_preformatted_and_mapping_access_messages(message, args):
    log = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, message, args, None)
    assert transfers.RedactLinkTokens().filter(log)
    assert "private" not in log.getMessage()
    assert log.getMessage().endswith(" HTTP/1.1")


def test_upload_link_repr_omits_the_capability(tmp_path):
    link = transfers.UploadLinkStore().issue(
        node="p1",
        vmid=100,
        dest="/file",
        max_bytes=1024,
        staging_dir=tmp_path,
    )
    assert link.token not in repr(link)
