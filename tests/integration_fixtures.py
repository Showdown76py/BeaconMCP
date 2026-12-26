"""Disposable endpoints below the SDK, Proxmox, SSH and iLO clients."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, unquote, urlsplit

import hpilo
import requests

GIB = 1024**3
NODE = "pve1"
HOST = "pve1.invalid"
SSH = "console"
CONTROLLER = "ilo.invalid"
NOTES = {"conventions": ["One target per change"], "notes": "Check the task ID."}


def configuration():
    return {
        "version": 1,
        "server": {"confirm_profile": "extended", "confirm_strict": True},
        "features": {"updates": {"enabled": False}, "dashboard": {"enabled": False}},
        "proxmox": {
            "verify_ssl": True,
            "nodes": [{"name": NODE, "host": HOST, "token_id": "lab@pve!sdk", "token_secret": "fixture"}],
        },
        "ssh": {
            "hosts": [{"name": SSH, "host": "console.invalid", "user": "ops", "password": "fixture"}],
            "inherit_proxmox_nodes": True,
            "defaults": {"user": "ops", "password": "fixture"},
            "strict_host_key_checking": True,
        },
        "bmc": {"devices": [{
            "id": "rack", "type": "hp_ilo", "host": CONTROLLER, "user": "ops",
            "password": "fixture", "verify_tls": True,
        }]},
        "infrastructure": NOTES,
    }


def upid(pid, worker, vmid):
    return f"UPID:{NODE}:{pid:08X}:0000002F:676C0000:{worker}:{vmid}:lab@pve!sdk:"


class Proxmox:
    def __init__(self, vmid):
        self.vm = vmid
        self.ct = vmid + 1
        self.clone = vmid + 1000
        self.missing = vmid + 2000
        self.settings = {"cores": 2, "memory": 2048, "description": "Test guest"}
        self.states = {vmid: "running", self.ct: "running"}
        self.fail_reads = set()
        self.requests = []
        self.unexpected = []
        self.pending = {}
        self.jobs = {}
        self.reaped = set()
        self.done = False
        self.tasks = {}
        for pid, outcome in enumerate(("OK", "disk full"), 1):
            task = self.enqueue("qmstart", pid)
            self.finish(task, outcome)

    def send(self, request, **kwargs):
        url = urlsplit(request.url)
        assert url.scheme == "https" and url.hostname == HOST and kwargs["verify"] is True
        assert url.path.startswith("/api2/json/")
        path = unquote(url.path.removeprefix("/api2/json/"))
        method = request.method
        params = parse_qs(url.query or request.body or "")
        self.requests.append((method, path, params))
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = 200
        if method == "GET" and path in self.fail_reads:
            response.status_code = 403
            data = None
        else:
            try:
                data = self.dispatch(method, path, params)
            except FileNotFoundError:
                response.status_code = 404
                response.reason = "Guest does not exist"
                data = None
            except Exception:
                # a client may convert fixture mistakes to ordinary tool errors
                self.unexpected.append((method, path))
                raise
        response._content = json.dumps({"data": data}).encode()
        return response

    def guest(self, vmid):
        return {
            "vmid": vmid, "type": "lxc" if vmid == self.ct else "qemu",
            "name": {self.vm: "api", self.ct: "web", self.clone: "sdk-clone"}[vmid],
            "status": self.states[vmid], "uptime": 3600, "maxmem": 2 * GIB, "mem": GIB,
            "cpu": .125, "cpus": 2, "disk": 0,
        }

    def dispatch(self, method, path, params):
        if (method, path) == ("GET", "nodes"):
            return [{"node": NODE, "status": "online", "cpu": .25, "maxmem": 8 * GIB, "mem": 3 * GIB, "uptime": 7200}]
        assert path.startswith(f"nodes/{NODE}/")
        tail = path.removeprefix(f"nodes/{NODE}/")
        match method, tail.split("/"):
            case "GET", ["status"]:
                return {
                    "cpuinfo": {"cores": 8}, "cpu": .25, "uptime": 7200, "pveversion": "fixture/1",
                    "memory": {"total": 8 * GIB, "used": 3 * GIB}, "rootfs": {"total": 64 * GIB},
                }
            case "GET", ["qemu" | "lxc"]:
                return [self.guest(vm) for vm in self.states if self.guest(vm)["type"] == tail]
            case "GET", ["syslog"]:
                assert params == {"limit": ["10"]}
                return [{"t": "system ready"}]
            case "GET", ["tasks"]:
                assert params["source"] == ["all"]
                return list(self.tasks.values())[:int(params["limit"][0])]
            case "GET", ["tasks", task, "status"]:
                return self.tasks[task]
            case "GET", ["storage"]:
                return [{"storage": "local", "type": "dir", "used": 3 * GIB, "total": 12 * GIB}]
            case "GET", ["network"]:
                return [{"iface": "vmbr0", "type": "bridge", "active": True}]
            case "GET", [kind, number, "status", "current"]:
                if int(number) not in self.states or self.guest(int(number))["type"] != kind:
                    raise FileNotFoundError
                return self.guest(int(number))
            case "GET", [kind, number, "config"]:
                guest = self.guest(int(number))
                assert guest["type"] == kind
                return {**self.settings, "name": guest["name"]}
            case _, ["qemu", number, *suffix] if int(number) == self.vm:
                return self.guest_request(method, suffix, params)
        raise AssertionError((method, tail))

    def guest_request(self, method, suffix, params):
        match method, suffix:
            case "PUT", ["config"]:
                assert set(params) == {"description"}
                self.settings["description"], = params["description"]
            case "GET", ["agent", "get-osinfo"]:
                return {"result": {"id": "linux"}}
            case "POST", ["agent", "exec"]:
                shell, flag, command = params["command"]
                assert [shell, flag] == ["/bin/sh", "-c"]
                pid = 100 + len(self.jobs)
                self.jobs[pid] = command
                return {"pid": pid}
            case "GET", ["agent", "exec-status"]:
                pid = int(params["pid"][0])
                assert pid not in self.reaped
                command = self.jobs[pid]
                if command.startswith("sleep ") and not self.done:
                    return {"exited": 0}
                self.reaped.add(pid)
                output = {
                    "echo BeaconMCP-test": "BeaconMCP-test",
                    "cat /etc/hostname": "api",
                    "sleep 3 && echo async-done": "async-done",
                }[command]
                return {"exited": 1, "exitcode": 0, "out-data": output + "\n"}
            case "POST", ["status", action]:
                worker = {"start": "qmstart", "shutdown": "qmshutdown", "reboot": "qmreboot"}[action]
                return self.enqueue(worker, len(self.tasks) + 1)
            case "POST", ["clone"]:
                assert params == {"newid": [str(self.clone)], "name": ["sdk-clone"]}
                return self.enqueue("qmclone", len(self.tasks) + 1)
            case _:
                raise AssertionError((method, suffix))

    def enqueue(self, worker, pid):
        task = upid(pid, worker, self.vm)
        self.tasks[task] = {
            "node": NODE, "upid": task, "type": worker, "id": str(self.vm),
            "user": "lab@pve!sdk", "status": "running", "starttime": 0x676C0000,
        }
        self.pending[task] = worker
        return task

    def finish(self, task, outcome):
        worker = self.pending.pop(task)
        self.tasks[task].update(status="stopped", exitstatus=outcome, endtime=0x676C0005)
        if outcome != "OK":
            return
        if worker == "qmclone":
            self.states[self.clone] = "stopped"
        else:
            self.states[self.vm] = "stopped" if worker == "qmshutdown" else "running"


class SSHTransport:
    def __init__(self, ct):
        self.ct = ct
        self.release = asyncio.Event()
        self.commands = []

    async def connect(self, *, host, **kwargs):
        assert host in {"console.invalid", HOST}
        assert kwargs["username"] == "ops" and kwargs["port"] == 22
        assert kwargs["config"] is None and kwargs["agent_path"] is None
        assert kwargs.get("known_hosts", "system") is not None

        async def create_process(command, *, encoding, stdin):
            self.commands.append((host, command))
            if host == HOST:
                assert command == f"pct exec {self.ct} -- sh -c 'echo LXC-test'"
                output, error = "LXC-test", ""
            else:
                output, error = {
                    "uptime": ("load average: 0.12", ""),
                    "hostname": ("console", ""),
                    "df -h /": ("Filesystem Size Used Avail Use% Mounted on", ""),
                    "cat /nonexistent/file/12345": ("", "No such file"),
                    "sleep 2 && echo ssh-async-done": ("ssh-async-done", ""),
                }[command]

            def stream(text):
                reader = asyncio.StreamReader()
                reader.feed_data(text.encode())
                reader.feed_eof()
                return reader

            async def wait_closed():
                if command.startswith("sleep "):
                    await self.release.wait()

            return SimpleNamespace(
                stdout=stream(output), stderr=stream(error), exit_status=int(bool(error)),
                wait_closed=wait_closed, close=lambda: None,
            )

        return SimpleNamespace(create_process=create_process, is_closed=lambda: False, close=lambda: None)


class IloTransport:
    def __init__(self):
        self.controller = Mock(spec=hpilo.Ilo)
        self.controller.call_delayed.return_value = ["Test rack", "fixture", {"version": "1.0"}]
        self.controller.get_embedded_health.return_value = {"fans": [{"status": "OK"}]}
        self.controller.get_host_power_status.return_value = "ON"
        self.controller.get_ilo_event_log.return_value = [{"event": i} for i in range(12)]

    def connect(self, host, **kwargs):
        assert host == CONTROLLER and kwargs["port"] == 443
        assert kwargs["protocol"] == hpilo.ILO_HTTP
        return self.controller
