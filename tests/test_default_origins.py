"""The shipped ``allowed_origins`` defaults must let the Claude web connector in.

``allowed_origins`` is both the CORS allowlist and the HTTPS ``redirect_uri``
allowlist for ``/oauth/authorize``, so a missing ``https://claude.ai`` makes
the Claude web/mobile connector fail with ``invalid_redirect_uri`` on a
default install. Every place that ships a default is checked here.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from beaconmcp.auth import is_trusted_redirect_uri  # noqa: E402
from beaconmcp.config import ServerConfig  # noqa: E402
from beaconmcp.wizard import ServerDraft  # noqa: E402

CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"


@pytest.fixture(scope="module")
def server_origins(tmp_path_factory) -> list[str]:
    path = tmp_path_factory.mktemp("origins") / "beaconmcp.yaml"
    path.write_text(yaml.safe_dump({
        "version": 1,
        "features": {"updates": {"enabled": False}, "dashboard": {"enabled": False}},
        "ssh": {"hosts": [{"name": "edge", "host": "192.0.2.1", "user": "test", "password": "fixture"}]},
    }))
    script = (
        "import json; from beaconmcp.server import transport_security; "
        "print(json.dumps(transport_security.allowed_origins))"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=path.parent, env={
            "HOME": str(path.parent), "PYTHONPATH": str(ROOT / "src"),
            "BEACONMCP_CONFIG": str(path), "PYTHON_DOTENV_DISABLED": "1",
        },
        check=True, capture_output=True, text=True, timeout=30,
    )
    return json.loads(result.stdout)


def test_sdk_uses_runtime_defaults(server_origins, monkeypatch):
    monkeypatch.delenv("BEACONMCP_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("BEACONMCP_ALLOWED_HOSTS", raising=False)
    assert server_origins == ServerConfig().transport_allowlists()[1]


def _example_yaml_origins() -> list[str]:
    data = yaml.safe_load((ROOT / "beaconmcp.yaml.example").read_text())
    return data["server"]["allowed_origins"]


def test_defaults_include_claude_and_not_assistant_ai(server_origins) -> None:
    for source, origins in (
        ("server.py fallback", server_origins),
        ("beaconmcp.yaml.example", _example_yaml_origins()),
        ("wizard ServerDraft", ServerDraft().allowed_origins),
    ):
        assert "https://claude.ai" in origins, source
        assert "https://assistant.ai" not in origins, source


def test_claude_callback_trusted_with_each_default(server_origins) -> None:
    for origins in (
        server_origins,
        _example_yaml_origins(),
        ServerDraft().allowed_origins,
    ):
        assert is_trusted_redirect_uri(CLAUDE_CALLBACK, origins)
