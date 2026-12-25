"""Client setup values prepared for display and copying."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


def public_endpoint(origin: str) -> str | None:
    # these values also end up inside toml and json snippets
    if not isinstance(origin, str) or not re.fullmatch(
        r"https?://(?:[a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]{1,5})?/?",
        origin,
    ):
        return None
    try:
        if urlsplit(origin).port == 0:
            return None
    except ValueError:
        return None
    return origin.rstrip("/") + "/mcp"


def lifetime(seconds: int) -> str:
    if seconds == 0:
        return "until revoked"
    count, name = seconds, "second"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds % size == 0:
            count, name = seconds // size, unit
            break
    return f"{count} {name}{'s' if count != 1 else ''}"


@dataclass(frozen=True)
class Guide:
    name: str
    documentation: str
    config: str = ""


GUIDES = {
    "codex": Guide(
        "Codex",
        "https://developers.openai.com/codex/mcp/",
        "~/.codex/config.toml",
    ),
    "chatgpt": Guide(
        "ChatGPT",
        "https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt",
    ),
    "claude": Guide(
        "Claude",
        "https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp",
    ),
    "claude-code": Guide(
        "Claude Code",
        "https://code.claude.com/docs/en/mcp",
        ".mcp.json",
    ),
    "gemini": Guide("Gemini", "https://support.google.com/gemini/answer/17209137"),
    "gemini-cli": Guide(
        "Gemini CLI",
        "https://geminicli.com/docs/tools/mcp-server/",
        "~/.gemini/settings.json",
    ),
    "vscode": Guide(
        "VS Code",
        "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
        "mcp.json",
    ),
    "cursor": Guide("Cursor", "https://cursor.com/docs/context/mcp", "mcp.json"),
    "opencode": Guide(
        "OpenCode v2",
        "https://opencode.ai/docs/mcp-servers/",
        "opencode.jsonc",
    ),
    "antigravity": Guide("Antigravity", "https://antigravity.google/docs/mcp/"),
    "vibe": Guide(
        "Vibe Code",
        "https://docs.mistral.ai/vibe/code/cli/configuration-reference",
        "~/.vibe/config.toml",
    ),
    "mistral": Guide(
        "Mistral Vibe Work",
        "https://docs.mistral.ai/vibe/work/web/connectors/mcp-connectors",
    ),
}


def config_example(client: str, endpoint: str) -> str:
    quoted = json.dumps(endpoint)
    if client == "codex":
        return (
            f"[mcp_servers.beacon]\nurl = {quoted}\n"
            'bearer_token_env_var = "BEACONMCP_TOKEN"'
        )
    if client == "vibe":
        return (
            '[[mcp_servers]]\nname = "beacon"\ntransport = "streamable-http"\n'
            f"url = {quoted}\n\n[mcp_servers.auth]\n"
            'type = "static"\napi_key_env = "BEACONMCP_TOKEN"'
        )
    token = {
        "claude-code": "${BEACONMCP_TOKEN}",
        "gemini-cli": "${BEACONMCP_TOKEN}",
        "cursor": "${env:BEACONMCP_TOKEN}",
        "vscode": "${input:beaconToken}",
        "opencode": "{env:BEACONMCP_TOKEN}",
    }[client]
    headers = {"Authorization": f"Bearer {token}"}
    server = {"type": "http", "url": endpoint, "headers": headers}
    if client == "gemini-cli":
        server = {"httpUrl": endpoint, "headers": headers}
    if client == "cursor":
        server = {"url": endpoint, "headers": headers}
    if client == "opencode":
        remote = {**server, "type": "remote", "oauth": False}
        return json.dumps({"mcp": {"servers": {"beacon": remote}}}, indent=2)
    if client == "vscode":
        prompt = {
            "id": "beaconToken",
            "type": "promptString",
            "description": "BeaconMCP token",
            "password": True,
        }
        return json.dumps({"servers": {"beacon": server}, "inputs": [prompt]}, indent=2)
    return json.dumps({"mcpServers": {"beacon": server}}, indent=2)
