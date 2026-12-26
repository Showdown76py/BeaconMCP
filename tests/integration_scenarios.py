"""Exercise the registered BeaconMCP tools through the public SDK."""

from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from unittest.mock import patch

import yaml
from mcp import Client, types

from beaconmcp.outcomes import tool_outcome
from integration_fixtures import HOST, NODE, NOTES, SSH, IloTransport, Proxmox, SSHTransport


@contextmanager
def identity(name):
    from beaconmcp.access import Grant, current_grant
    from beaconmcp.auth import TokenStore, current_bearer_token, register_token_store

    store = TokenStore()
    register_token_store(store)
    bearer, _ = store.issue(name)
    sibling, _ = store.issue(name)
    session = current_bearer_token.set(bearer)
    grant = Grant(name, name, lambda: store.validate(bearer, allow_grace=False) == name)
    token = current_grant.set(grant)
    try:
        yield grant
        assert store.validate(sibling, allow_grace=False) == name
    finally:
        current_grant.reset(token)
        current_bearer_token.reset(session)


class Scenario:
    def __init__(self, vmid):
        self.pve = Proxmox(vmid)
        self.ssh = SSHTransport(self.pve.ct)
        self.ilo = IloTransport()
        self.questions = []
        self.decline = False
        self.sessions = {}

    async def answer(self, context, params):
        self.questions.append(params.message)
        if self.decline:
            return types.ElicitResult(action="decline")
        return types.ElicitResult(action="accept", content={"confirm": True})

    async def call(self, tool, *, confirm=False, error=False, **args):
        assert tool in self.names
        previous = len(self.questions)
        result = await self.client.call_tool(tool, args)
        assert len(self.questions) - previous == int(confirm), (tool, self.questions[previous:])
        assert not result.is_error, (tool, result.content)
        data = result.structured_content
        assert isinstance(data, dict), (tool, result.content)
        assert set(data) != {"result"}, f"{tool} returned a wrapped SDK result"
        assert json.loads(result.content[0].text) == data, f"{tool} returned inconsistent content"
        assert bool(data.get("error")) is error, (tool, data)
        return data

    async def resources(self):
        from beaconmcp import server

        assert len(server.config.pve_nodes) == 1
        assert server.config.pve_nodes[0].host == HOST
        assert server.config.infrastructure == NOTES
        uri = "beaconmcp://infrastructure"
        assert uri in {str(item.uri) for item in (await self.client.list_resources()).resources}
        resource = await self.client.read_resource(uri)
        assert yaml.safe_load(resource.contents[0].text) == NOTES
        assert "beaconmcp_context" in {item.name for item in (await self.client.list_prompts()).prompts}
        prompt = await self.client.get_prompt("beaconmcp_context")
        text = prompt.messages[0].content.text
        assert all(part in text for part in (NODE, SSH, "rack", NOTES["notes"], "proxmox_task_status"))

    async def monitoring(self):
        node, = (await self.call("proxmox_list_nodes"))["nodes"]
        assert node["name"] == NODE and node["status"] == "online"
        info = await self.call("proxmox_node_status", node=NODE)
        assert info["cpu_cores"] == 8 and info["cpu_pct"] == 25
        assert info["mem_total_gb"] == 8 and info["rootfs_total_gb"] == 64
        assert info["uptime_h"] == 2 and info["pve_version"] == "fixture/1"

        guests = await self.call("proxmox_list_vms", node=NODE)
        assert guests["total"] == 2
        by_kind = {g["type"]: g for g in guests["vms"][NODE]}
        for kind, vmid, name in (("lxc", self.pve.ct, "web"), ("qemu", self.pve.vm, "api")):
            guest = by_kind[kind]
            assert guest["vmid"] == vmid and guest["name"] == name and guest["status"] == "running"
            data = await self.call("proxmox_vm_status", node=NODE, vmid=vmid)
            assert data["type"] == kind and data["status"] == "running"
            assert data["mem_used_mb"] == 1024 and data["cpu_pct"] == 12.5
            assert data["config_summary"]["cores"] == 2 and "config_error" not in data
        logs = await self.call("proxmox_get_logs", node=NODE, source="syslog", limit=10)
        assert logs["lines"] == ["system ready"]
        history = await self.call("proxmox_get_logs", node=NODE, source="tasks", limit=5)
        tasks = await self.call("proxmox_get_tasks", node=NODE, limit=5)
        assert tasks["total"] == 2 and history["entries"] == tasks["tasks"][NODE]
        assert [row["state"] for row in history["entries"]] == ["succeeded", "failed"]

    async def system(self):
        pool, = (await self.call("proxmox_storage_status", node=NODE))["storage"][NODE]
        assert pool["name"] == "local" and pool["type"] == "dir"
        assert pool["used_gb"] == 3 and pool["total_gb"] == 12
        interface, = (await self.call("proxmox_network_config", node=NODE))["interfaces"]
        assert interface["name"] == "vmbr0" and interface["type"] == "bridge"

    async def aggregates(self):
        inventory = await self.call("cluster_overview")
        assert inventory["total_vms"] == len(inventory["vms"]) == 2
        assert inventory["nodes"][0]["name"] == NODE and inventory["storage"][0]["name"] == "local"
        short = await self.call("cluster_overview", include_storage=False)
        assert short == {k: v for k, v in inventory.items() if k != "storage"}
        health = await self.call("cluster_health", node=NODE)
        assert health["cpu_pct"] == 25 and health["recent_errors"][0]["exitstatus"] == "disk full"
        found = await self.call("vm_find", pattern="*")
        assert found["vms"] == inventory["vms"] and found["total"] == 2
        compact = await self.call("proxmox_list_nodes", fields=["name", "status"])
        assert compact == {"nodes": [{"name": NODE, "status": "online"}]}

        self.pve.fail_reads.update(f"nodes/{NODE}/{path}" for path in ("lxc", "tasks"))
        partial = await self.call("cluster_overview")
        assert partial["partial"] and partial["total_vms"] == 1
        assert tool_outcome(partial) == "partial"
        assert partial["errors"][0]["type"] == "lxc" and partial["vms"][0]["type"] == "qemu"
        missing = await self.call("cluster_health", node=NODE)
        assert missing["partial"] and missing["recent_errors"] is None
        assert missing["errors"][0]["source"] == "tasks"
        self.pve.fail_reads.clear()

    async def guest_commands(self):
        target = {"node": NODE, "vmid": self.pve.vm}
        for command, output in (("echo BeaconMCP-test", "BeaconMCP-test"), ("cat /etc/hostname", "api")):
            reply = await self.call("proxmox_run", **target, command=command, timeout=30, confirm=True)
            assert reply["status"] == "ok" and reply["stdout"].strip() == output and reply["exit_code"] == 0

        job = await self.call("proxmox_run", **target, command="sleep 3 && echo async-done", wait=False, confirm=True)
        assert job["status"] == "running" and job["exec_id"]
        self.sessions["proxmox_run"] = job["exec_id"]
        assert (await self.call("proxmox_run", exec_id=job["exec_id"]))["status"] == "running"
        self.pve.done = True
        done = await self.call("proxmox_run", exec_id=job["exec_id"])
        assert done["status"] == "ok" and done["stdout"].strip() == "async-done"
        assert (await self.call("proxmox_run", exec_id=job["exec_id"]))["stdout"] == done["stdout"]
        assert len(self.pve.jobs) == len(self.pve.reaped) == 3

        failed = await self.call("proxmox_run", node=NODE, vmid=self.pve.missing, command="echo test",
                                 timeout=10, confirm=True, error=True)
        assert failed["status"] == "error" and "not found" in failed["error"]

    async def container_commands(self):
        from beaconmcp import server

        target = {"node": NODE, "vmid": self.pve.ct, "command": "echo LXC-test", "timeout": 30}
        hosts = server.config.ssh.hosts
        with patch.object(server.config.ssh, "hosts", [item for item in hosts if item.name != NODE]):
            refused = await self.call("proxmox_run", **target, confirm=True, error=True)
            assert refused["status"] == "error" and "ssh.hosts" in refused["error"]
            assert not self.ssh.commands
        success = await self.call("proxmox_run", **target, confirm=True)
        assert success["status"] == "ok" and success["stdout"] == "LXC-test"
        assert self.ssh.commands == [(HOST, f"pct exec {self.pve.ct} -- sh -c 'echo LXC-test'")]

    async def lifecycle(self):
        target = {"node": NODE, "vmid": self.pve.vm}
        settings = await self.call("proxmox_vm_config", **target)
        assert settings["type"] == "qemu" and settings["config"]["cores"] == 2

        async def state():
            return (await self.call("proxmox_vm_status", **target))["status"]

        async def follow(job, worker, outcome="OK"):
            assert job["state"] == "pending" and job["node"] == NODE
            assert tool_outcome(job) == "pending"
            assert job["upid"].split(":")[5:7] == [worker, str(self.pve.vm)]
            key = {"node": NODE, "upid": job["upid"]}
            assert (await self.call("proxmox_task_status", **key))["state"] == "running"
            self.pve.finish(job["upid"], outcome)
            final = await self.call("proxmox_task_status", **key)
            assert final["exitstatus"] == outcome and final["upid"] == key["upid"]
            assert final["state"] == ("succeeded" if outcome == "OK" else "failed")
            assert tool_outcome(final) == ("ok" if outcome == "OK" else "error")

        assert await state() == "running"
        self.decline = True
        refused = await self.client.call_tool("proxmox_vm_stop", target)
        self.decline = False
        assert refused.is_error and "Cancelled" in refused.content[0].text and not self.pve.pending
        stop = await self.call("proxmox_vm_stop", **target, confirm=True)
        assert stop["action"] == "shutdown" and not stop["force"] and await state() == "running"
        await follow(stop, "qmshutdown")
        assert await state() == "stopped"
        start = await self.call("proxmox_vm_start", **target)
        assert await state() == "stopped"
        await follow(start, "qmstart")
        assert await state() == "running"
        await follow(await self.call("proxmox_vm_restart", **target, confirm=True), "qmreboot")
        assert await state() == "running"

        updates = {"description": "SDK lab guest"}
        applied = await self.call("proxmox_vm_config", **target, updates=updates)
        assert applied["applied"] == updates
        read = await self.call("proxmox_vm_config", **target, fields=["description"])
        assert read["config"] == updates
        clone = await self.call("proxmox_vm_clone", **target, newid=self.pve.clone, name="sdk-clone", confirm=True)
        assert clone["new_vmid"] == self.pve.clone and self.pve.clone not in self.pve.states
        await follow(clone, "qmclone")
        created = await self.call("proxmox_vm_status", node=NODE, vmid=self.pve.clone)
        assert created["name"] == "sdk-clone" and created["status"] == "stopped"

        batch = await self.call("vm_bulk_action", action="restart", vmids=[self.pve.vm, self.pve.missing], confirm=True)
        assert batch["total"] == 2 and batch["ok"] == 1 and batch["results"][1]["error"]
        assert tool_outcome(batch) == "partial"
        await follow(batch["results"][0], "qmreboot", "worker failed")
        assert not self.pve.pending
        assert sum(method == "POST" and "/agent/" not in path for method, path, _ in self.pve.requests) == 5

    async def errors(self):
        failure = await self.client.call_tool("proxmox_node_status", {"node": "unconfigured"})
        assert failure.is_error and "Verify" in failure.content[0].text
        absent = await self.call("proxmox_vm_status", node=NODE, vmid=self.pve.missing, error=True)
        assert "not found" in absent["error"]
        missing = await self.call("proxmox_run", exec_id="nonexistent", error=True)
        assert missing["status"] == "error"
        invalid = await self.call("proxmox_task_status", node=NODE, upid="invalid", error=True)
        assert invalid["state"] == "unknown"

    async def ssh_commands(self):
        from beaconmcp import server
        from beaconmcp.ssh.client import SSHHostResolutionError

        assert server.ssh_client.resolve_host(SSH) == "console.invalid"
        try:
            server.ssh_client.resolve_host("undeclared")
        except SSHHostResolutionError:
            pass
        else:
            raise AssertionError("Undeclared SSH host accepted")
        unknown = await self.call("ssh_run", host="undeclared", command="hostname", error=True, confirm=True)
        assert unknown["status"] == "error" and "not declared" in unknown["error"]
        for command, expected in (("uptime", "load average"), ("hostname", "console"), ("df -h /", "Filesystem")):
            ok = await self.call("ssh_run", host=SSH, command=command, timeout=15, confirm=True)
            assert ok["status"] == "ok" and expected in ok["stdout"] and ok["exit_code"] == 0
        bad = await self.call("ssh_run", host=SSH, command="cat /nonexistent/file/12345", confirm=True, error=True)
        assert bad["status"] == "failed" and bad["exit_code"] == 1 and "No such file" in bad["stderr"]

        job = await self.call("ssh_run", host=SSH, command="sleep 2 && echo ssh-async-done", wait=False, confirm=True)
        assert job["status"] == "running" and job["exec_id"]
        self.sessions["ssh_run"] = job["exec_id"]
        assert (await self.call("ssh_run", exec_id=job["exec_id"]))["status"] == "running"
        self.ssh.release.set()
        async with asyncio.timeout(3):
            while (reply := await self.call("ssh_run", exec_id=job["exec_id"]))["status"] == "running":
                await asyncio.sleep(0)
        assert reply["status"] == "ok" and reply["stdout"] == "ssh-async-done"
        recent = await self.call("ssh_list_sessions")
        assert recent["total"] == len(recent["sessions"])
        finished = next(item for item in recent["sessions"] if item["exec_id"] == job["exec_id"])
        assert finished["host"] == SSH and finished["status"] == "completed"
        assert (await self.call("ssh_run", exec_id="nonexistent", error=True))["status"] == "error"

    async def session_ownership(self):
        assert (await self.call("ssh_list_sessions")) == {"total": 0, "sessions": []}
        for tool, identifier in self.sessions.items():
            result = await self.call(tool, exec_id=identifier, error=True)
            assert result["status"] == "error" and "stdout" not in result

    async def bmc(self):
        assert (await self.call("bmc_list_devices"))["devices"] == [{"id": "rack", "type": "hp_ilo"}]
        identity = await self.call("bmc_server_info")
        assert identity["product_name"] == "Test rack" and identity["firmware"]["version"] == "1.0"
        assert (await self.call("bmc_health_status"))["fans"] == [{"status": "OK"}]
        power = await self.call("bmc_power_status")
        assert power["power_status"] == "ON" and power["verify_tls"] is True
        events = await self.call("bmc_get_event_log", limit=10)
        assert events["total"] == len(events["events"]) == 10 and events["events"][-1] == {"event": 9}
        for tool in ("bmc_power_off", "bmc_power_on", "bmc_power_reset"):
            result = await self.call(tool, device_id="rack", confirm=True)
            assert result["state"] == "requested"
            assert tool_outcome(result) == "pending"
        self.ilo.controller.press_pwr_btn.assert_called_once_with()
        self.ilo.controller.set_host_power.assert_called_once_with(host_power=True)
        self.ilo.controller.reset_server.assert_called_once_with()


async def exercise(section, vmid, mode):
    from beaconmcp import server

    lab = Scenario(vmid)
    checks = []
    if section in ("proxmox", "all"):
        checks.extend((lab.monitoring, lab.system, lab.aggregates, lab.guest_commands,
                       lab.container_commands, lab.lifecycle, lab.errors))
    if section in ("ssh", "all"):
        checks.append(lab.ssh_commands)
    if section in ("bmc", "all"):
        checks.append(lab.bmc)
    if section == "all":
        checks.append(lab.resources)
    with (
        patch("requests.adapters.HTTPAdapter.send", lab.pve.send),
        patch("asyncssh.connect", lab.ssh.connect),
        patch("hpilo.Ilo", lab.ilo.connect),
    ):
        with identity(f"owner-{mode}") as owner:
            async with Client(server.mcp, mode=mode, elicitation_callback=lab.answer) as client:
                lab.client = client
                tools = (await client.list_tools()).tools
                lab.names = {tool.name for tool in tools}
                assert lab.names and len(lab.names) == len(tools)
                for check in checks:
                    await check()
                    assert not lab.pve.unexpected, lab.pve.unexpected
                    print(f"PASS {mode} {check.__name__}")
                if section == "all":
                    assert owner.active()
                    assert (await lab.call("security_end_session"))["revoked"] is True
                    assert not owner.active()
                    denied = await client.call_tool("ssh_list_sessions", {})
                    assert denied.is_error and "no longer active" in denied.content[0].text
                    print(f"PASS {mode} end_session")
        if not lab.sessions:
            return
        with identity(f"other-{mode}"):
            async with Client(server.mcp, mode=mode, elicitation_callback=lab.answer) as client:
                lab.client = client
                await lab.session_ownership()
                print(f"PASS {mode} session_ownership")
