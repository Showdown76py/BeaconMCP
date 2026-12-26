"""Inspect the real SDK registry in a disposable local configuration."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "tools.md"
START = "<!-- registry:start -->"
END = "<!-- registry:end -->"
SHAPES = ("pve", "ssh", "bmc", "pve-ssh", "pve-bmc", "ssh-bmc", "mixed", "disabled", "checks", "full")


def sample(shape: str) -> dict[str, Any]:
    modules = set(shape.split("-")) if shape in SHAPES[:6] else {"pve", "ssh", "bmc"}
    config = {
        "version": 1,
        "features": {
            "ssh": {"enabled": shape != "disabled"},
            "dashboard": {"enabled": shape != "disabled"},
            "updates": {"enabled": shape in ("checks", "full"), "allow_self_update": shape == "full"},
        },
    }
    if "pve" in modules:
        config["proxmox"] = {"verify_ssl": True, "nodes": [
            {"name": name, "host": f"192.0.2.{i}", "token_id": "operator@pve!api", "token_secret": "fixture"}
            for i, name in enumerate(("atlas", "orion"), 1)
        ]}
    if "ssh" in modules:
        config["ssh"] = {"hosts": [{"name": "edge", "host": "192.0.2.3", "user": "ops", "password": "fixture"}]}
    if "bmc" in modules:
        config["bmc"] = {"devices": [{
            "id": "rack", "type": "redfish", "host": "192.0.2.4", "user": "ops", "password": "fixture",
            "verify_tls": True,
        }]}
    return config


async def inspect_registry() -> dict[str, Any]:
    from beaconmcp import access, confirm, server

    tools = await server.mcp.list_tools()
    roles = {}
    for role in access.ROLES:
        server.config.server.access = access.AccessPolicy(role, {})
        token = access.current_grant.set(access.Grant("sample", "sample", lambda: True))
        try:
            roles[role] = [tool.name for tool in await server.mcp.list_tools()]
        finally:
            access.current_grant.reset(token)
    server.config.server.access = None
    return {
        "tools": [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools],
        "resources": [str(item.uri) for item in await server.mcp.list_resources()],
        "prompts": [item.name for item in await server.mcp.list_prompts()],
        "context": server.beaconmcp_context(),
        "roles": roles,
        "default": confirm.DEFAULT_CONFIRM_TOOLS,
        "extended": confirm.EXTENDED_CONFIRM_TOOLS,
    }


def schema_type(schema: dict[str, Any]) -> str:
    if "anyOf" in schema:
        return " or ".join(schema_type(part) for part in schema["anyOf"])
    if schema["type"] == "array":
        return schema_type(schema["items"]) + "[]"
    return schema["type"]


def parameters(schema: dict[str, Any]) -> str:
    required = schema.get("required", [])
    items = []
    for name, spec in schema.get("properties", {}).items():
        value = f"{name} {schema_type(spec)}"
        if name not in required:
            value += " = " + json.dumps(spec["default"], ensure_ascii=False) if "default" in spec else " (optional)"
        items.append(f"`{value}`")
    return "<br>".join(items) or "None"


def category(name: str) -> str:
    if name.startswith(("cluster_", "vm_")):
        return "Cluster views and batch operations"
    if name.endswith("_panel"):
        return "Guest and log panels"
    if name.startswith("proxmox_"):
        if name.startswith(("proxmox_snapshot_", "proxmox_backup_")):
            return "Snapshots and backups"
        if name.startswith("proxmox_vm_") and name != "proxmox_vm_status":
            return "Guest lifecycle and configuration"
        if name.endswith(("_file", "_link", "_transfer", "_transfers", "_url", "_run")):
            return "Guest commands and files"
        return "Proxmox inventory and monitoring"
    if name.startswith("bmc_"):
        return "Physical controllers"
    if name.startswith("ssh_"):
        return "SSH"
    return "Session and server maintenance"


def tables(data: dict[str, Any]) -> str:
    groups: dict[str, list[str]] = {}
    for tool in data["tools"]:
        name = tool["name"]
        role = next(role for role, names in data["roles"].items() if name in names)
        confirmation = "Both" if name in data["default"] else "Extended" if name in data["extended"] else "Neither"
        purpose = tool["description"].splitlines()[0].split(". ")[0].rstrip(".")
        purpose = purpose.replace("``", "`").replace("|", "&#124;")
        row = (
            f"| `{name}`<br>{purpose} | {role} | {confirmation} | "
            f"{parameters(tool['inputSchema'])} |"
        )
        groups.setdefault(category(name), []).append(row)
    counts = ", ".join(f"{role} {len(names)}" for role, names in data["roles"].items())
    result = [f"Tool counts with every module enabled ({counts}).", ""]
    for section, rows in groups.items():
        result.extend([
            f"### {section}", "",
            "| Tool | Minimum role | Confirmation profiles | Arguments and defaults |",
            "| --- | --- | --- | --- |", *rows, "",
        ])
    return "\n".join(result).rstrip()


def validate_examples(source: str, data: dict[str, Any]) -> None:
    from jsonschema import Draft202012Validator

    registry = {tool["name"]: tool["inputSchema"] for tool in data["tools"]}
    examples = re.findall(r"^```json\n(.*?)\n```$", source, re.DOTALL | re.MULTILINE)
    for example in examples:
        call = json.loads(example)
        if set(call) != {"name", "arguments"} or call["name"] not in registry:
            raise ValueError(f"Unknown tool or malformed example in {GUIDE.name}")
        Draft202012Validator(registry[call["name"]]).validate(call["arguments"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shape", choices=SHAPES, default="full")
    parser.add_argument("--profile", choices=("default", "extended"), default="default")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="print full SDK schemas, resources and role listings")
    mode.add_argument("--write", action="store_true", help="refresh the tables in docs/tools.md")
    mode.add_argument("--check", action="store_true", help="fail if the tables in docs/tools.md are stale")
    args = parser.parse_args()
    if args.shape != "full" and (args.check or args.write):
        parser.error("documentation requires the full registry")

    # server import reads configuration once per process
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "fixture.yaml"
        example = sample(args.shape)
        example["server"] = {"confirm_profile": args.profile}
        path.write_text(yaml.safe_dump(example), encoding="utf-8")
        os.environ.clear()
        os.environ.update(HOME=temp, BEACONMCP_CONFIG=str(path), PYTHON_DOTENV_DISABLED="1")
        data = asyncio.run(inspect_registry())
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    table = tables(data)
    if not (args.check or args.write):
        print(table)
        return
    source = GUIDE.read_text(encoding="utf-8")
    validate_examples(source, data)
    if source.count(START) != 1 or source.count(END) != 1 or source.index(END) < source.index(START):
        parser.error("expected one pair of registry markers in docs/tools.md")
    updated = source.split(START)[0] + START + "\n\n" + table + "\n\n" + END + source.split(END)[1]
    if args.check and source != updated:
        parser.error("run python scripts/tool_reference.py --write and review the diff")
    if args.write:
        GUIDE.write_text(updated, encoding="utf-8")


if __name__ == "__main__":
    main()
