"""Offline SDK integration checks.

Run with pytest or `python tests/test_integration.py [--section proxmox|ssh|bmc]`.
The optional live path accepts one read in a separate, explicitly named lab
configuration. It cannot run any of the command or lifecycle scenarios.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PROTOCOLS = ("legacy", "2026-07-28")
HERE = Path(__file__).resolve().parent


def _arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--section", choices=("all", "proxmox", "ssh", "bmc"), default="all")
    parser.add_argument("--test-vmid", type=int, help="VMID in the disposable Proxmox fixture only")
    parser.add_argument("--live-read", action="store_true", help="one status read on an authorized isolated lab")
    parser.add_argument("--config", type=Path, help="dedicated YAML for that single lab target")
    options = parser.parse_args(argv)
    if options.live_read:
        if options.section not in ("proxmox", "bmc") or options.test_vmid is not None or not options.config:
            parser.error("--live-read needs --config and --section proxmox or bmc, without --test-vmid")
        options.config = options.config.resolve()
    elif options.config:
        parser.error("--config is only accepted with --live-read")
    elif options.test_vmid is not None and not 100 <= options.test_vmid <= 999_997_999:
        parser.error("Choose a synthetic VMID between 100 and 999997999")
    return options


def _lab_read(config, section):
    if config.server.access is not None or config.ssh:
        raise ValueError
    if section == "proxmox" and config.verify_ssl and not config.bmc_devices and len(config.pve_nodes) == 1:
        return "proxmox_node_status", {"node": config.pve_nodes[0].name}
    if section == "bmc" and not config.pve_nodes and len(config.bmc_devices) == 1:
        device = config.bmc_devices[0]
        if device.type in ("hp_ilo", "redfish") and device.verify_tls and not device.jump_host:
            return "bmc_power_status", {"device_id": device.id}
    raise ValueError


async def _read_status(section):
    from beaconmcp import server
    from mcp import Client

    name, arguments = _lab_read(server.config, section)
    async with Client(server.mcp) as client:
        result = await client.call_tool(name, arguments)
    body = result.structured_content
    if result.is_error or not isinstance(body, dict) or body.get("error") or body.get("partial"):
        raise ValueError
    if section == "proxmox":
        cpu = body.get("cpu_pct")
        if body.get("node") != arguments["node"] or type(cpu) not in (int, float) or not 0 <= cpu <= 100:
            raise ValueError
    elif body.get("device_id") != arguments["device_id"] or not body.get("power_status") or body.get("status") != "ok":
        raise ValueError
    print(f"PASS lab {name}")


def _offline(options, config_path):
    attempted = []

    def deny_external(event, args):
        if event in ("socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
            attempted.append(event)
            raise AssertionError(f"offline suite attempted {event}")

    sys.addaudithook(deny_external)
    import yaml
    from integration_fixtures import configuration
    from integration_scenarios import exercise

    config_path.write_text(yaml.safe_dump(configuration()), encoding="utf-8")
    vmid = options.test_vmid or 101
    print(f"Offline SDK checks ({options.section}, synthetic VMID {vmid})")
    for mode in PROTOCOLS:
        asyncio.run(exercise(options.section, vmid, mode))
    assert not attempted, attempted


def main():
    options = _arguments(sys.argv[1:])
    if not __debug__:
        raise SystemExit("Run without Python optimization so that assertions are enabled.")
    # the server initializes config and process-wide registries on import
    sys.path[:0] = [str(HERE.parent / "src"), str(HERE)]
    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        path = options.config or root / "fixture.yaml"
        os.environ.clear()
        os.environ.update(HOME=str(root), NO_PROXY="*", PYTHON_DOTENV_DISABLED="1", BEACONMCP_CONFIG=str(path),
                          BEACONMCP_AUDIT_LOG="-")
        if options.live_read:
            try:
                if not path.is_file() or path.name != path.name.strip():
                    raise ValueError
                asyncio.run(_read_status(options.section))
            except (Exception, SystemExit):
                raise SystemExit("Lab read failed. Use one direct TLS-verified target without SSH or roles.") from None
        else:
            _offline(options, path)


def _check_cli(tmp_path, section, expected):
    reply = subprocess.run(
        [sys.executable, "-I", str(HERE / "test_integration.py"), "--section", section, "--test-vmid", "9999"],
        cwd=tmp_path, env={"HOME": str(tmp_path), "TMPDIR": str(tmp_path)},
        capture_output=True, text=True, timeout=60,
    )
    assert reply.returncode == 0, reply.stdout + reply.stderr
    heading, *records = reply.stdout.splitlines()
    assert heading == f"Offline SDK checks ({section}, synthetic VMID 9999)"
    assert sorted(records) == sorted(f"PASS {mode} {check}" for mode in PROTOCOLS for check in expected)


_PROXMOX = {"monitoring", "system", "aggregates", "guest_commands", "container_commands", "lifecycle", "errors"}


def test_registered_sdk_workflows(tmp_path):
    _check_cli(tmp_path, "all", _PROXMOX | {"ssh_commands", "bmc", "resources", "session_ownership", "end_session"})


def test_proxmox_section(tmp_path):
    _check_cli(tmp_path, "proxmox", _PROXMOX | {"session_ownership"})


def test_ssh_section(tmp_path):
    _check_cli(tmp_path, "ssh", {"ssh_commands", "session_ownership"})


def test_bmc_section(tmp_path):
    _check_cli(tmp_path, "bmc", {"bmc"})


def test_cli_requires_explicit_read_only_lab(tmp_path):
    import pytest
    from beaconmcp.config import Config
    from integration_fixtures import configuration
    import yaml

    for args in (
        ["--live-read"], ["--config", "file"], ["--live-read", "--config", "file", "--section", "ssh"],
        ["--live-read", "--config", "file", "--section", "proxmox", "--test-vmid", "101"],
        ["--live", "--config", "file", "--section", "proxmox"], ["--test-vmid", "99"],
        ["--test-vmid", "999998000"],
    ):
        with pytest.raises(SystemExit) as exc:
            _arguments(args)
        assert exc.value.code == 2

    def plan(data, section):
        path = tmp_path / "lab.yaml"
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return _lab_read(Config.load(path), section)

    sample = configuration()
    pve = {"version": 1, "proxmox": sample["proxmox"]}
    bmc = {"version": 1, "bmc": sample["bmc"]}
    assert plan(pve, "proxmox") == ("proxmox_node_status", {"node": "pve1"})
    assert plan(bmc, "bmc") == ("bmc_power_status", {"device_id": "rack"})
    assert _arguments([]).live_read is False
    direct = _arguments(["--live-read", "--section", "proxmox", "--config", str(tmp_path / "lab.yaml")])
    assert direct.live_read and direct.config == (tmp_path / "lab.yaml").resolve()
    for invalid in (
        sample, {**pve, "ssh": sample["ssh"]}, {**pve, "bmc": sample["bmc"]},
        {**pve, "server": {"access": {"default_role": "observer"}}},
    ):
        with pytest.raises(ValueError):
            plan(invalid, "proxmox")
    with pytest.raises(ValueError):
        plan({**bmc, "ssh": sample["ssh"], "proxmox": sample["proxmox"]}, "bmc")
    pve["proxmox"]["verify_ssl"] = False
    bmc["bmc"]["devices"][0]["verify_tls"] = False
    for section, data in (("proxmox", pve), ("bmc", bmc)):
        with pytest.raises(ValueError):
            plan(data, section)


if __name__ == "__main__":
    main()
