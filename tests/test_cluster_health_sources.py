"""Integration contracts for independent health sources on each node."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer

from beaconmcp.proxmox.aggregators import register_aggregator_tools


class Cluster:
    configured_nodes = ["node-a", "node-b"]

    def __init__(self):
        complete = {"uptime": 0, "cpu": 0, "memory": {"used": 0, "total": 1073741824}}
        self.responses = {
            node: {"status": complete, "tasks": []} for node in self.configured_nodes
        }

    def get(self, node, path, **params):
        value = self.responses[node][path.rsplit("/", 1)[1]]
        if isinstance(value, Exception):
            raise value
        return value


async def health(cluster, device=None, node="node-a"):
    mcp = MCPServer("cluster health")
    binding = SimpleNamespace(id="ilo", type="hp_ilo", jump_host="node-a")
    config = SimpleNamespace(bmc_devices=[binding] if device else [])
    registry = {"ilo": device} if device else {}
    register_aggregator_tools(mcp, cluster, config, registry)
    async with Client(mcp) as client:
        reply = await client.call_tool("cluster_health", {"node": node})
    assert not reply.is_error
    return reply.structured_content


def controller(power, readings):
    return SimpleNamespace(
        power_status=AsyncMock(side_effect=[power]),
        health=AsyncMock(side_effect=[readings]),
    )


async def test_cluster_propagates_sensor_and_history_failures_while_preserving_readings():
    cluster = Cluster()
    cluster.responses["node-b"]["tasks"] = {"error": "unavailable"}
    device = controller(
        {"power_status": "ON"},
        {
            "overall_health": "OK",
            "temperatures": [{"reading_celsius": 0}],
            "private": "omitted",
            "partial": True,
            "errors": ["Power supplies unavailable."],
        },
    )
    result = await health(cluster, device, node="")
    first, second = result["nodes"]
    assert result["partial"] and first["partial"] and second["partial"]
    assert [(e["node"], e["source"]) for e in result["errors"]] == [
        ("node-a", "bmc.health"),
        ("node-b", "tasks"),
    ]
    assert first["cpu_pct"] == 0 and first["recent_errors"] == []
    assert first["bmc"]["power"] == "ON"
    report = first["bmc"]["health_summary"]
    assert report["overall_health"] == "OK" and report["partial"]
    assert report["temperatures"][0]["reading_celsius"] == 0
    assert (
        report["errors"] == ["Power supplies unavailable."] and "private" not in report
    )
    assert second["tasks_error"] == "unavailable" and second["recent_errors"] is None
    device.power_status.assert_awaited_once()
    device.health.assert_awaited_once()


@pytest.mark.parametrize("source", ["status", "tasks", "bmc.power", "bmc.health"])
async def test_one_unexpected_failure_does_not_hide_the_rest_of_the_cluster(source):
    cluster = Cluster()
    failure = OSError("private exception")
    if source in ("status", "tasks"):
        cluster.responses["node-a"][source] = failure
    device = controller(
        failure if source == "bmc.power" else {"power_status": "OFF"},
        failure if source == "bmc.health" else {"health_at_a_glance": {"power": "OK"}},
    )
    result = await health(cluster, device, node="")
    assert result["partial"] and len(result["errors"]) == 1
    assert result["errors"][0]["source"] == source
    assert "private" not in str(result)
    affected, valid = result["nodes"]
    assert not valid.get("partial") and valid["uptime_h"] == 0
    assert affected["partial"]
    if source != "bmc.power":
        assert affected["bmc"]["power"] == "OFF"
    if source != "bmc.health":
        assert affected["bmc"]["health_summary"]["health_at_a_glance"] == {
            "power": "OK"
        }


async def test_invalid_power_status_and_missing_metrics_are_not_zero():
    cluster = Cluster()
    cluster.responses["node-a"]["status"] = {"uptime": 0}
    result = await health(cluster, controller(None, {"overall": "OK"}))
    assert result["partial"] and {e["source"] for e in result["errors"]} == {
        "status",
        "bmc.power",
    }
    assert (
        result["uptime_h"] == 0
        and result["mem_used_gb"] is None
        and result["cpu_pct"] is None
    )
    assert result["bmc"].get("power") is None


async def test_slow_bmc_read_is_cancelled_and_keeps_power(monkeypatch):
    from beaconmcp.proxmox import aggregators

    stopped = asyncio.Event()

    async def hold():
        try:
            await asyncio.sleep(0.2)
            return {"overall": "OK"}
        finally:
            stopped.set()

    device = controller({"power_status": "ON"}, None)
    device.health.side_effect = hold
    monkeypatch.setattr(aggregators, "_BMC_READ_TIMEOUT", 0.02, raising=False)
    result = await health(Cluster(), device)
    assert result["bmc"]["power"] == "ON"
    assert result["errors"][0]["source"] == "bmc.health"
    assert "timed out" in result["errors"][0]["error"]
    assert stopped.is_set()


async def test_complete_zero_readings_and_real_hardware_warning_are_still_complete():
    result = await health(
        Cluster(),
        controller({"power_status": "ON"}, {"health_at_a_glance": {"fans": "Warning"}}),
    )
    assert result["cpu_pct"] == result["uptime_h"] == result["mem_used_gb"] == 0
    assert not result.get("partial") and not result.get("errors")
    assert result["bmc"]["health_summary"]["health_at_a_glance"]["fans"] == "Warning"


@pytest.mark.parametrize("conflict", [
    {"power_state": "off"}, {"device_id": "other"}, {"partial": True},
    {"error": "failed"}, {"errors": ["failed"]}, {"type": "other"},
])
async def test_cluster_never_labels_a_conflicting_power_reading_authoritative(conflict):
    device = controller({"power_status": "ON", **conflict}, {"overall": "OK"})
    result = await health(Cluster(), device)
    assert result["partial"] and result["errors"][0]["source"] == "bmc.power"
    assert result["bmc"]["power"] is None
    assert result["bmc"]["health_summary"] == {"overall": "OK"}
