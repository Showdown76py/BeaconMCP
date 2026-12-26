"""Loopback-only ASGI fixture with synthetic infrastructure and chat."""

import base64
import contextlib
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import uvicorn
import yaml

GIB = 1024**3
NODES = ["atlas", "orion", "lyra"]
VM_ROWS = [
    [
        (101, "gateway", "qemu", 0.17, 2.2),
        (102, "nameserver", "lxc", 0.0, 0.4),
        (104, "registry", "lxc", 0.12, 1.1),
    ],
    [
        (201, "media-archive", "qemu", 0.32, 6),
        (202, "build-runner", "qemu", 0.0, 0),
        (205, "observability", "lxc", 0.07, 1.6),
    ],
    [(303, "backups", "lxc", 0.08, 1.2), (304, "développement", "qemu", 0.02, 4)],
]


def task(node, action, vmid, state, elapsed):
    now = int(time.time()) - elapsed
    row = dict(
        node=node,
        type=action,
        id=str(vmid),
        starttime=now,
        user="ops@pve",
        upid=f"UPID:{node}:00002341:00008000:{now:08X}:{action}:{vmid}:ops@pve:",
    )
    if state:
        row.update(endtime=now + 41, status=state)
    else:
        row.update(status="running")
    return row


class Fixtures:
    controller_error = False
    partial = False
    offline = False

    def __init__(self):
        self.tasks = [
            task("atlas", "vzdump", 101, None, 47),
            task("orion", "qmstart", 201, "OK", 155),
            task("lyra", "vzdump", 304, "storage unavailable", 1155),
            task("orion", "qmshutdown", 202, "OK", 2365),
            task("atlas", "vzstart", 102, "OK", 2828),
            task("lyra", "vzstart", 303, "OK", 6007),
        ]

    def get(self, node, path, **params):
        path = path.strip("/")
        i = NODES.index(node)
        if self.offline or (self.partial and i == 2):
            return {"error": "Node did not respond"}
        if path == "nodes":
            return [
                dict(
                    node=node,
                    status="online",
                    cpu=[0.214, 0.652, 0.083][i],
                    mem=[11, 39, 7][i] * GIB,
                    maxmem=[32, 64, 32][i] * GIB,
                    uptime=[412001, 820038, 620011][i],
                )
            ]
        part = path.removeprefix(f"nodes/{node}/")
        if part in ("lxc", "qemu"):
            return [
                dict(
                    name=name,
                    vmid=vmid,
                    type=typ,
                    status="stopped" if vmid == 202 else "running",
                    cpu=cpu,
                    mem=round(mem * GIB),
                    maxmem=8 * GIB,
                )
                for vmid, name, typ, cpu, mem in VM_ROWS[i]
                if part == typ
            ]
        if part.startswith(("qemu/", "lxc/")):
            typ, vmid, *rest = part.split("/")
            rows = self.get(node, f"nodes/{node}/{typ}")
            match = next((x for x in rows if x["vmid"] == int(vmid)), None)
            if not match:
                return {"error": "guest does not exist"}
            if rest == ["config"]:
                return {"cores": 4, "memory": 8192}
            return dict(match, cpus=4, uptime=384001, disk=27 * GIB, maxdisk=96 * GIB)
        if part == "storage" or part.startswith("storage/"):
            row = dict(
                storage=["local-zfs", "nvme", "archive"][i],
                type=["zfspool", "lvmthin", "nfs"][i],
                active=1,
                used=[269, 352, 1613][i] * GIB,
                total=[512, 1024, 4096][i] * GIB,
            )
            return [row] if part == "storage" else row
        if part == "tasks":
            return [row.copy() for row in self.tasks if row["node"] == node]
        if part.startswith("tasks/"):
            selected = next((r for r in self.tasks if r["upid"] in part), None)
            if selected:
                return (
                    dict(selected, status="stopped", exitstatus=selected["status"])
                    if selected.get("endtime")
                    else dict(selected, status="running")
                )
        if part == "syslog":
            return [
                {"t": msg}
                for msg in (
                    "Backup started for guest 101",
                    "Storage connected",
                    "Completed task",
                    "Warning: network latency above target",
                )
            ]
        return {"error": "No fixture for this read"}


@contextlib.contextmanager
def serve(shape, chat, maintenance):
    with tempfile.TemporaryDirectory() as temp, socket.socket() as sock:
        state = Path(temp)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        config = {
            "version": 1,
            "server": {
                "host": "127.0.0.1",
                "port": port,
                "clients_file": str(state / "clients.json"),
                "allowed_hosts": ["127.0.0.1:*", "localhost:*"],
                "allowed_origins": [url, "https://client.example"],
                "allow_dynamic_registration": True,
                "confirm_profile": "extended",
                "confirm_strict": True,
                "audit_log": "-",
            },
            "features": {
                "updates": {
                    "enabled": maintenance,
                    "allow_self_update": maintenance,
                    "require_signed": True,
                },
                "dashboard": {
                    "enabled": True,
                    "public_url": "https://lab.example",
                    "gemini_api_key": "fixture" if chat else "",
                },
            },
        }
        if shape in ("mixed", "pve"):
            config["proxmox"] = {
                "verify_ssl": True,
                "nodes": [
                    dict(name=name, host=f"192.0.2.{i + 1}", token_id="ops@pve!api", token_secret="fixture")
                    for i, name in enumerate(NODES)
                ],
            }
        if shape in ("mixed", "ssh"):
            config["ssh"] = {
                "hosts": [
                    dict(name="edge-01", host="192.0.2.21", user="operator", password="fixture"),
                    dict(name="worker-01", host="192.0.2.22", user="operator", password="fixture"),
                ]
            }
        if shape in ("mixed", "bmc"):
            config["bmc"] = {
                "devices": [
                    dict(
                        id="atlas-bmc",
                        type="redfish",
                        host="192.0.2.41",
                        user="operator",
                        password="fixture",
                        verify_tls=True,
                    )
                ]
            }
        path = state / "fixture.yaml"
        path.write_text(yaml.safe_dump(config))
        os.environ.update(
            BEACONMCP_SESSION_KEY=base64.b64encode(os.urandom(32)).decode(),
            BEACONMCP_CONFIG=str(path),
            BEACONMCP_DASHBOARD_DB=str(state / "dashboard.db"),
            BEACONMCP_TOKENS_DB=str(state / "tokens.db"),
            BEACONMCP_CLIENTS_FILE=str(state / "clients.json"),
            BEACONMCP_AUDIT_LOG="-",
            PYTHON_DOTENV_DISABLED="1",
        )
        from beaconmcp import __main__ as cli
        from beaconmcp import auth, server
        from beaconmcp.dashboard import chat as chatlib

        clients = auth.ClientStore(state / "clients.json")
        fixtures = Fixtures()

        async def replay(self, turn):
            if turn.user_text == "Task":
                ref = fixtures.tasks[1]
                yield chatlib.ToolCallStart(
                    "start-demo", "proxmox_vm_start", {"node": ref["node"], "vmid": 201}
                )
                yield chatlib.ToolCallEnd(
                    "start-demo",
                    "pending",
                    "Submitted.",
                    11,
                    task={"node": ref["node"], "upid": ref["upid"]},
                )
                yield chatlib.TextDelta("Follow this sample submission in Operations.")
                return
            if turn.user_text == "Panel":
                from beaconmcp.dashboard import mcp_bridge

                async with mcp_bridge.open_session(turn.mcp_url, turn.bearer) as bridge:
                    snap = await bridge.call_tool("cluster_overview_interactive", {})
                yield chatlib.ToolCallStart("panel", "cluster_overview_interactive", {})
                yield chatlib.ToolCallEnd(
                    "panel",
                    "ok",
                    "Cluster overview",
                    31,
                    ui={
                        "resourceUri": "ui://beaconmcp/cluster-panel.html",
                        "result": mcp_bridge.call_result_to_wire(snap),
                    },
                )
                yield chatlib.TextDelta("This is an isolated cluster fixture.")
                return
            if turn.user_text == "Interrupted":
                yield chatlib.TextDelta("Reviewing the inventory…")
                yield chatlib.ErrorEvent(
                    "upstream_timeout",
                    "The model did not respond in time. Check Operations before retrying.",
                )
                return
            if turn.user_text == "Format":
                yield chatlib.TextDelta(
                    "### Inventory\n| Guest | CPU |\n| --- | ---: |\n| Café | **unknown** |\n\n- item\n\n<script>invalid</script>\n\n[Secure](https://example.test/) [blocked](file:///invalid)"
                )
                return
            if turn.user_text == "Wait":
                import asyncio

                yield chatlib.TextDelta("Waiting for data.")
                await asyncio.sleep(10)
                yield chatlib.TextDelta("Read complete.")
                return
            args = dict(node="orion", vmid=201)
            yield chatlib.ToolCallStart("demo", "proxmox_vm_restart", args)
            confirm = chatlib.ToolConfirmRequired("demo", "proxmox_vm_restart", args)
            yield confirm
            approved = await turn.confirm_tool(confirm)
            yield chatlib.ToolCallEnd(
                "demo", "error" if approved else "rejected", "No operation executed.", 32
            )
            yield chatlib.TextDelta("This is an isolated fixture. No action was sent.")

        def forbidden(*args, **kwargs):
            raise AssertionError("Fixture forbids external infrastructure")

        async def power():
            if fixtures.controller_error:
                return {"error": "fixture failure", "code": "tls"}
            return {"power_state": "on", "power_status": "on"}

        with contextlib.ExitStack() as stack:
            for device in server.bmc_registry.values():
                stack.enter_context(patch.object(device, "power_status", power))
            for obj, name, override in [
                (server.proxmox_client, "get", fixtures.get),
                (server.proxmox_client, "api_call", forbidden),
                (chatlib.GeminiChatEngine, "run", replay),
            ]:
                if obj is not None:
                    stack.enter_context(patch.object(obj, name, override))
            if maintenance:
                from beaconmcp import updates

                fixtures.checks = []
                fixtures.applied = []
                fixtures.outcome = "ready"

                def preview(**kw):
                    fixtures.checks.append(kw["force"])
                    mode = fixtures.outcome
                    return updates.UpdateInfo(
                        checked_at=time.time(),
                        available=True,
                        version="2.0.0",
                        install_kind="git",
                        require_signed=True,
                        signature_ok=mode != "blocked",
                        can_self_update=mode != "blocked",
                        channel="branch",
                        branch="main",
                        latest_ref="bbbbbbb",
                        latest_sha="b" * 40,
                        current_ref="aaaaaaa",
                        checkout_sha="a" * 40,
                        startup_sha="a" * 40,
                        blockers=["Inspect the signing key."] if mode == "blocked" else [],
                        commits=[{"sha": "bbbbbbb", "subject": "Improve task tracking for guests"}],
                        instructions=["git status --short"],
                        last_update={
                            "outcome": "healthy",
                            "revision_verified": False,
                            "service_healthy": True,
                        },
                        drift=updates.ConfigDrift(new_config_keys=["server.access"]),
                    )

                def apply(**kw):
                    fixtures.applied.append(kw.get("expected_sha"))
                    if fixtures.outcome == "unknown":
                        return updates.UpdateResult(
                            ok=True,
                            code="restart_unconfirmed",
                            restart_mode="unknown",
                            to_ref="b" * 12,
                            from_ref="a" * 12,
                            steps=[updates.UpdateStep("restart", False, "No response from the service manager.")],
                        )
                    if fixtures.outcome == "rollback":
                        return updates.UpdateResult(
                            ok=False,
                            rolled_back=True,
                            steps=[updates.UpdateStep("startup", False, "Check the configuration.")],
                        )
                    return updates.UpdateResult(
                        ok=True,
                        restart_scheduled=True,
                        restart_mode="watched",
                        restart_in_seconds=5,
                        to_ref="b" * 12,
                        from_ref="a" * 12,
                        steps=[
                            updates.UpdateStep("git-update", True, "Moved to the reviewed revision."),
                            updates.UpdateStep("restart", True, "Scheduled."),
                        ],
                    )

                stack.enter_context(patch.object(updates, "check_for_update", preview))
                stack.enter_context(patch.object(updates, "apply_update", apply))
                stack.enter_context(patch.object(updates, "_git", forbidden))
            app = cli._run_http(server.mcp, "127.0.0.1", port, serve=False)
            instance = uvicorn.Server(
                uvicorn.Config(
                    app,
                    access_log=False,
                    log_level="error",
                    proxy_headers=False,
                    timeout_graceful_shutdown=2,
                )
            )
            thread = threading.Thread(target=instance.run, kwargs={"sockets": [sock]}, daemon=True)
            thread.start()
            for _ in range(250):
                if instance.started:
                    break
                if not thread.is_alive():
                    raise RuntimeError("local fixture exited")
                time.sleep(0.02)
            if not instance.started:
                raise RuntimeError("local fixture not ready")
            try:
                yield url, clients, fixtures
            finally:
                instance.should_exit = True
                thread.join(6)
                assert not thread.is_alive()
