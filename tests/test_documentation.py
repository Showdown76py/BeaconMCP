"""Check public examples against the same settings and policies the server uses."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

import pytest
import yaml

from beaconmcp import confirm
from beaconmcp.config import Config, parse_config_yaml
from beaconmcp.dashboard import setup_guides

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = [
    ROOT / "README.md",
    ROOT / "CLAUDE.md",
    ROOT / "AGENTS.md",
    ROOT / "src/beaconmcp/assets/client_logos/SOURCE.md",
    *sorted(DOCS.rglob("*.md")),
]
FENCE = re.compile(r"^```([\w+-]*)\n(.*?)^```[ \t]*$", re.S | re.M)


def examples(page: Path, language: str) -> list[str]:
    return [body for lang, body in FENCE.findall(page.read_text(encoding="utf-8")) if lang == language]


@pytest.mark.parametrize("page", PAGES, ids=lambda path: str(path.relative_to(ROOT)))
def test_guide_references_and_commands(page):
    source = page.read_text(encoding="utf-8")
    assert source.count("```") == 2 * len(FENCE.findall(source))
    prose = re.sub(r"`[^`\n]+`", "", FENCE.sub("", source))
    links = re.findall(r"\[[^\]]*\]\(([^)]+)\)", prose)
    links.extend(re.findall(r'\b(?:href|src|srcset)="([^"]+)"', prose))
    for link in links:
        parts = urlsplit(link)
        if parts.scheme or parts.netloc:
            assert parts.scheme == "https" and parts.hostname, link
            continue
        target = (page.parent / unquote(parts.path)).resolve() if parts.path else page
        assert target.is_relative_to(ROOT) and target.exists(), link
        if parts.fragment:
            headers = re.findall(r"^#+ (.+)$", FENCE.sub("", target.read_text(encoding="utf-8")), re.M)
            anchors = {re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-") for text in headers}
            assert unquote(parts.fragment) in anchors, link
    for shell in ("sh", "bash"):
        for command in examples(page, shell):
            subprocess.run([f"/bin/{shell}", "-n"], input=command, text=True, check=True, env={})


@pytest.mark.parametrize(
    ("page", "body"),
    [(path.name, body) for path in PAGES for body in examples(path, "yaml")],
    ids=lambda value: value if value.endswith(".md") else "yaml",
)
def test_yaml_fragments_load_as_documented(tmp_path, monkeypatch, page, body):
    monkeypatch.chdir(tmp_path)
    raw = parse_config_yaml(body)
    if not raw.get("proxmox") and not raw.get("bmc"):
        # the inherited ssh example needs a named node
        raw["proxmox"] = {"nodes": [{
            "name": "atlas", "host": "192.0.2.1",
            "token_id": "reader@pve!api", "token_secret": "fixture",
        }]}
    path = tmp_path / "example.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    secrets = {name: "fixture" for name in re.findall(r"\$\{(\w+)\}", body)}
    with patch.dict(os.environ, {"HOME": str(tmp_path), **secrets}, clear=True):
        config = Config.load(path)
    assert config.pve_nodes or config.bmc_devices or config.ssh_available, page


def test_client_snippets_match_dashboard():
    page = DOCS / "clients.md"
    endpoint = "https://lab.example/mcp"
    for language, key, read in (("toml", "codex", tomllib.loads), ("json", "opencode", json.loads)):
        snippet, = examples(page, language)
        assert read(snippet) == read(setup_guides.config_example(key, endpoint))
    source = page.read_text(encoding="utf-8")
    for guide in setup_guides.GUIDES.values():
        assert guide.documentation in source


def test_documented_confirmation_groups():
    source = (DOCS / "confirmation-profiles.md").read_text(encoding="utf-8")
    default, extra = re.findall(r"\| Tools \|[^\n]+\n\|[- |]+\n((?:\|[^\n]+\n)+)", source)

    def names(group):
        return {name for row in group.splitlines() for name in re.findall(r"`([^`]+)`", row.split("|")[1])}

    first, second = names(default), names(extra)
    assert first == set(confirm.DEFAULT_CONFIRM_TOOLS)
    assert not first & second
    assert first | second == set(confirm.EXTENDED_CONFIRM_TOOLS)
