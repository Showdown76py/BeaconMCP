"""Partial cluster snapshots, transport failures and missing measurements."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from beaconmcp.proxmox.aggregators import register_aggregator_tools
from beaconmcp.proxmox.monitoring import register_monitoring_tools
from beaconmcp.proxmox.system import register_system_tools


class Cluster:
    configured_nodes = ["node-a", "node-b"]

    def __init__(self):
        self.responses = {
            ("node-a", "nodes"): [
                {"node": "node-a", "status": "online", "mem": 0, "maxmem": None},
                {"node": "node-b", "status": "online"},
            ],
            ("node-b", "nodes"): {"error": "API unavailable"},
            ("node-a", "nodes/node-a/qemu"): [
                {
                    "vmid": "101",
                    "status": "running",
                    "name": "db",
                    "mem": None,
                    "disk": 0,
                },
                {"vmid": 103, "status": "running", "name": None, "cpu": 0},
            ],
            ("node-a", "nodes/node-a/lxc"): [
                {
                    "vmid": 102,
                    "status": "running",
                    "name": "cache",
                    "cpu": 0,
                    "disk": 0,
                },
            ],
            ("node-b", "nodes/node-b/qemu"): {"error": "permission denied"},
            ("node-b", "nodes/node-b/lxc"): [None, {"vmid": "bad"}],
            ("node-a", "nodes/node-a/storage"): [
                {"storage": "local", "type": "dir", "used": 0, "total": 1073741824},
                {"storage": "nfs", "type": "nfs"},
            ],
            ("node-a", "nodes/node-a/storage/nfs/status"): {"error": "offline"},
            ("node-b", "nodes/node-b/storage"): None,
        }
        self.calls = []
        self.post = MagicMock()

    def get(self, node, path, **params):
        self.calls.append((node, path))
        return self.responses.get((node, path), {"error": "unexpected request"})


def registered(client, config=None, devices=None):
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_monitoring_tools(mcp, client)
    register_system_tools(mcp, client)
    register_aggregator_tools(mcp, client, config, devices)
    return tools


@pytest.fixture(autouse=True)
def isolate_registration(monkeypatch):
    monkeypatch.setattr("beaconmcp.transfers.register_pusher", lambda callback: None)


@pytest.fixture
def cluster():
    return Cluster()


def test_direct_failure_takes_precedence_over_a_peer_view(cluster):
    nodes = registered(cluster)["proxmox_list_nodes"]()["nodes"]
    assert nodes[0]["mem_used_gb"] == 0
    assert nodes[0]["cpu"] is None and nodes[0]["mem_total_gb"] is None
    assert nodes[1]["status"] == "unreachable"
    assert nodes[1]["error"] == "API unavailable"


def test_invalid_node_rows_do_not_hide_other_nodes(cluster):
    cluster.responses["node-b", "nodes"] = [None]
    nodes = registered(cluster)["proxmox_list_nodes"](fields=["name"])["nodes"]
    assert nodes[0] == {"name": "node-a"}
    assert nodes[1]["name"] == "node-b" and nodes[1]["error"]


def test_vm_list_distinguishes_real_zero_from_missing_and_counts_only_valid_rows(
    cluster,
):
    result = registered(cluster)["proxmox_list_vms"]()
    assert result["total"] == 3
    vm, ct, _ = result["vms"]["node-a"]
    assert (
        vm["vmid"] == 101 and vm["mem_used_mb"] is None and vm["disk_used_gb"] is None
    )
    assert ct["vmid"] == 102 and ct["cpu_pct"] == 0 and ct["disk_used_gb"] == 0
    assert all(row["error"] for row in result["vms"]["node-b"])


def test_partial_inventory_is_explicit_in_filtered_overview_and_search(cluster):
    tools = registered(cluster)
    result = tools["cluster_overview"](include_storage=False, fields=["vmid"])
    assert result["partial"] is True and "storage" not in result
    assert all("storage" not in path for _, path in cluster.calls)
    assert result["total_vms"] == 3
    assert result["vms"] == [{"vmid": 101}, {"vmid": 102}, {"vmid": 103}]
    assert {row["type"] for row in result["errors"]} >= {"qemu", "lxc"}
    found = tools["vm_find"]("d*")
    assert found["total"] == 1 and found["vms"][0]["vmid"] == 101
    assert found["partial"] and found["errors"]


def test_complete_storage_results_skip_status_round_trip_and_preserve_missing_values(
    cluster,
):
    result = registered(cluster)["cluster_overview"]()
    local, remote, invalid = result["storage"]
    assert local["usage_pct"] == 0 and local["total_gb"] == 1
    assert ("node-a", "nodes/node-a/storage/local/status") not in cluster.calls
    assert cluster.calls.count(("node-a", "nodes/node-a/storage/nfs/status")) == 1
    assert remote["error"] == "offline"
    assert remote["used_gb"] is remote["total_gb"] is remote["usage_pct"] is None
    assert invalid["node"] == "node-b" and invalid["error"]


@pytest.mark.parametrize(
    "value", [None, -1, "", True, {}, float("inf"), float("nan"), 10**500]
)
def test_bad_sensor_readings_are_unavailable_not_zero(cluster, value):
    cluster.responses["node-a", "nodes/node-a/status"] = {
        "memory": {"used": 0, "total": value},
        "cpuinfo": None,
        "cpu": value,
        "swap": "invalid",
        "rootfs": [],
        "uptime": value,
    }
    node = registered(cluster)["proxmox_node_status"]("node-a")
    assert node["mem_used_gb"] == 0 and node["mem_total_gb"] is None
    assert node["cpu_pct"] is node["uptime_h"] is node["swap_total_gb"] is None


@pytest.mark.parametrize(
    "bad_response",
    [{"error": "timeout"}, None, [], {}, {"status": "running", "vmid": 102}],
)
def test_guest_lookup_stops_on_unverified_qemu_response(cluster, bad_response):
    cluster.responses["node-a", "nodes/node-a/qemu/101/status/current"] = bad_response
    cluster.responses["node-a", "nodes/node-a/lxc/101/status/current"] = {
        "status": "running"
    }
    result = registered(cluster)["proxmox_vm_status"]("node-a", 101)
    assert result["error"]
    assert len(cluster.calls) == 1


def test_vm_status_survives_independent_configuration_failure(cluster):
    cluster.responses["node-a", "nodes/node-a/qemu/101/status/current"] = {
        "error": "does not exist"
    }
    cluster.responses["node-a", "nodes/node-a/lxc/101/status/current"] = {
        "status": "running",
        "vmid": 101,
        "mem": 0,
        "cpus": 2,
    }
    cluster.responses["node-a", "nodes/node-a/lxc/101/config"] = {
        "error": "not permitted"
    }
    result = registered(cluster)["proxmox_vm_status"]("node-a", 101)
    assert result["type"] == "lxc" and result["mem_used_mb"] == 0
    assert result["cpu_pct"] is None
    assert result["config_error"] == "not permitted"


def test_syslog_rejects_bad_source_and_invalid_data(cluster):
    logs = registered(cluster)["proxmox_get_logs"]
    assert logs("node-a", source="other")["error"]
    assert not cluster.calls
    cluster.responses["node-a", "nodes/node-a/syslog"] = [None]
    assert logs("node-a")["error"]


@pytest.mark.parametrize("vmid", [0, -1, 1000000000, True, 101.0, "１２０", "12", None])
def test_invalid_inventory_always_blocks_bulk_actions(cluster, vmid):
    cluster.responses["node-b", "nodes/node-b/qemu"] = [{"vmid": vmid}]
    cluster.responses["node-b", "nodes/node-b/lxc"] = []
    result = registered(cluster)["vm_bulk_action"]([101], "stop")
    assert result["ok"] == 0 and "inventory" in result["results"][0]["error"]
    cluster.post.assert_not_called()


async def test_node_outage_does_not_discard_bmc_or_task_diagnostics(cluster):
    config = SimpleNamespace(
        bmc_devices=[SimpleNamespace(id="device", type="redfish", jump_host="node-a")]
    )
    device = SimpleNamespace(
        power_status=AsyncMock(return_value={"power_status": "on"}),
        health=AsyncMock(return_value={"error": "unavailable"}),
    )
    cluster.responses["node-a", "nodes/node-a/status"] = {"error": "offline"}
    cluster.responses["node-a", "nodes/node-a/tasks"] = {"error": "permission denied"}
    result = await registered(cluster, config, {"device": device})["cluster_health"](
        "node-a"
    )
    assert result["error"] == "offline"
    assert result["bmc"]["power"] == "on"
    assert result["bmc"]["error"] == "unavailable"
    assert (
        result["recent_errors"] is None and result["tasks_error"] == "permission denied"
    )


async def test_health_never_selects_arbitrary_bmc_behind_shared_jump_host(cluster):
    devices = [
        SimpleNamespace(id=name, type="redfish", jump_host="node-a")
        for name in ("left", "right")
    ]
    registry = {device.id: AsyncMock() for device in devices}
    cluster.responses["node-a", "nodes/node-a/status"] = {"uptime": 0}
    cluster.responses["node-a", "nodes/node-a/tasks"] = []
    result = await registered(cluster, SimpleNamespace(bmc_devices=devices), registry)[
        "cluster_health"
    ]("node-a")
    assert result["bmc"]["error"] and result["cpu_pct"] is None
    assert result["uptime_h"] == 0
    for device in registry.values():
        device.power_status.assert_not_called()


async def test_health_omits_active_tasks_from_recent_failures(cluster):
    cluster.responses["node-a", "nodes/node-a/status"] = {"uptime": 1}
    cluster.responses["node-a", "nodes/node-a/tasks"] = [
        {
            "upid": f"UPID:node-a:00001234:00000000:640B77FA:qmstart:{index}:ops@pve:",
            "status": status,
        }
        for index, status in enumerate(
            ("RUNNING", "OK", "disk full", "WARNINGS: 1"), 100
        )
    ]
    result = await registered(cluster)["cluster_health"]("node-a")
    assert [item["status"] for item in result["recent_errors"]] == ["disk full"]


def test_storage_tool_matches_overview_and_rejects_bad_pool_names(cluster):
    cluster.responses["node-b", "nodes/node-b/storage"] = [{"storage": "not/a/pool"}]
    storage = registered(cluster)["proxmox_storage_status"]()["storage"]
    assert storage["node-a"][0]["usage_pct"] == 0
    assert storage["node-a"][1]["error"] == "offline"
    assert storage["node-a"][1]["usage_pct"] is None
    assert storage["node-b"][0]["error"]
    assert not any("not/a/pool" in path for _, path in cluster.calls)


def test_interface_unknown_activity_is_not_reported_inactive(cluster):
    cluster.responses["node-a", "nodes/node-a/network"] = [
        {"iface": "bond0"},
        {"iface": "link", "active": 0},
    ]
    network = registered(cluster)["proxmox_network_config"]
    interfaces = network("node-a")["interfaces"]
    assert interfaces[0]["active"] is None and interfaces[1]["active"] == 0
    cluster.responses["node-a", "nodes/node-a/network"] = [None]
    assert network("node-a")["error"]


def test_status_projection_skips_unused_configuration_and_keeps_requested_errors(
    cluster,
):
    cluster.responses["node-a", "nodes/node-a/qemu/101/status/current"] = {
        "status": "running",
        "cpu": 0.125,
    }
    vm_status = registered(cluster)["proxmox_vm_status"]
    assert vm_status("node-a", 101, ["cpu_pct"]) == {"cpu_pct": 12.5}
    assert len(cluster.calls) == 1
    assert vm_status("node-a", 101, ["config_summary"])["config_error"]


@pytest.mark.parametrize(
    "row", [{"vmid": 101, "node": "elsewhere"}, {"vmid": 101, "type": "lxc"}]
)
def test_conflicting_inventory_metadata_invalidates_bulk_resolution(cluster, row):
    cluster.responses["node-a", "nodes/node-a/qemu"] = [row]
    cluster.responses["node-b", "nodes/node-b/qemu"] = []
    cluster.responses["node-b", "nodes/node-b/lxc"] = []
    result = registered(cluster)["vm_bulk_action"]([101], "stop")
    assert result["ok"] == 0 and result["results"][0]["error"]
    cluster.post.assert_not_called()


@pytest.mark.parametrize("metadata", [{"errors": ["sync"]}, {"node": "other"}, {"partial": True}])
def test_identity_and_errors_survive_a_guest_config_projection(cluster, metadata):
    cluster.responses["node-a", "nodes/node-a/qemu/101/status/current"] = {
        "status": "running", "vmid": 101,
    }
    cluster.responses["node-a", "nodes/node-a/qemu/101/config"] = {
        "description": "stale", **metadata,
    }
    projected = registered(cluster)["proxmox_vm_status"]("node-a", 101, ["config_summary"])
    assert projected["config_error"] and "config_summary" not in projected


@pytest.mark.parametrize("metadata", [{"errors": ["sync"]}, {"node": "other"}, {"partial": True}])
def test_incomplete_node_status_is_not_an_authoritative_reading(cluster, metadata):
    cluster.responses["node-a", "nodes/node-a/status"] = {"cpu": 0.2, **metadata}
    result = registered(cluster)["proxmox_node_status"]("node-a", fields=["cpu_pct"])
    assert result["error"] and "cpu_pct" not in result


@pytest.mark.parametrize("scope", ["row", "detail"])
@pytest.mark.parametrize("metadata", [{"errors": ["sync"]}, {"node": "other"}, {"partial": True}])
def test_partial_or_misdirected_pool_data_preserves_other_sources(cluster, scope, metadata):
    data = {"used": 5, "total": 10, **metadata}
    if scope == "row":
        cluster.responses["node-a", "nodes/node-a/storage"][1].update(data)
    else:
        cluster.responses["node-a", "nodes/node-a/storage/nfs/status"] = data
    result = registered(cluster)["proxmox_storage_status"]("node-a")["storage"]
    local, remote = result["node-a"]
    assert local["usage_pct"] == 0
    assert remote["error"] and remote["usage_pct"] is None
    assert remote["used_gb"] is remote["total_gb"] is None
    if scope == "row":
        assert ("node-a", "nodes/node-a/storage/nfs/status") not in cluster.calls


def test_conflicting_pool_status_cannot_fill_in_missing_metrics(cluster):
    cluster.responses["node-a", "nodes/node-a/storage/nfs/status"] = {
        "storage": "other", "used": 5, "total": 10,
    }
    result = registered(cluster)["proxmox_storage_status"]("node-a")["storage"]
    remote = result["node-a"][1]
    assert remote["error"] and remote["usage_pct"] is None


def test_duplicate_self_report_never_confirms_node_health(cluster):
    cluster.responses["node-a", "nodes"].append({"node": "node-a", "status": "offline"})
    result = registered(cluster)["proxmox_list_nodes"](fields=["status"])["nodes"]
    assert result[0]["error"] and result[0]["status"] == "unknown"


def test_storage_fallback_never_nests_thread_pools():
    from threading import Lock
    from time import sleep

    class Pools:
        configured_nodes = [f"node-{n}" for n in range(8)]
        active = peak = 0

        def __init__(self):
            self.lock = Lock()

        def get(self, node, path):
            if path.endswith("/storage"):
                return [{"storage": f"pool-{k}"} for k in range(8)]
            with self.lock:
                self.active += 1
                self.peak = max(self.peak, self.active)
            sleep(0.005)
            with self.lock:
                self.active -= 1
            return {"total": 80, "used": 25}

    client = Pools()
    pools = registered(client)["proxmox_storage_status"]()["storage"]
    assert 0 < client.peak <= 8
    assert all(len(rows) == 8 for rows in pools.values())
    assert all(entry["usage_pct"] == 31.2 for rows in pools.values() for entry in rows)
