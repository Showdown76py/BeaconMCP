"""Redfish contract checks using isolated response fixtures."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from beaconmcp.bmc.redfish import RedfishBackend
from beaconmcp.config import BMCDevice

SYSTEMS = "/redfish/v1/Systems"
SYSTEM = SYSTEMS + "/System.Embedded.1"
SECOND = SYSTEMS + "/2"
CHASSIS = "/redfish/v1/Chassis/c"
MANAGER = "/redfish/v1/Managers/m"
LOGS = MANAGER + "/LogServices"
ACTION = SYSTEM + "/Actions/ComputerSystem.Reset"


def backend(system_id=None, host="controller.example.invalid"):
    device = BMCDevice("rack", "redfish", host, "reader", "dummy", verify_tls=True)
    device.system_id = system_id
    return RedfishBackend(device, MagicMock())


def collection(*paths):
    return {
        "Members": [{"@odata.id": p} for p in paths],
        "Members@odata.count": len(paths),
    }


def system():
    return {
        "@odata.id": SYSTEM,
        "Id": "System.Embedded.1",
        "PowerState": "On",
        "Status": {"Health": "OK", "HealthRollup": "Warning", "State": "Enabled"},
        "Actions": {
            "#ComputerSystem.Reset": {
                "target": ACTION,
                "ResetType@Redfish.AllowableValues": [
                    "ForceRestart",
                    "ForceOff",
                    "GracefulShutdown",
                    "On",
                ],
            }
        },
        "Links": {
            "Chassis": [{"@odata.id": CHASSIS}],
            "ManagedBy": [{"@odata.id": MANAGER}],
        },
    }


@pytest.mark.parametrize(
    "data",
    [
        {**collection(SYSTEM), "Members@odata.count": 2},
        {**collection(SYSTEM), "Members@odata.count": True},
        {**collection(SYSTEM), "@odata.id": "/redfish/v1/Managers"},
        {**collection(SYSTEM), "@odata.nextLink": "next"},
        {"Members": [{"@odata.id": SYSTEM, "Id": "2"}]},
        collection(CHASSIS),
        collection(SYSTEM + "/nested"),
        collection(SYSTEM + "?query"),
        collection("https://controller.example.invalid/redfish/v1/Systems/1"),
        collection("//controller.example.invalid/redfish/v1/Systems/1"),
        collection(SYSTEMS + "/.."),
        collection(SYSTEMS + "/a%2fb"),
        {"Members": "bad"},
        {"Members": [None]},
        collection(),
        {},
    ],
)
async def test_invalid_or_incomplete_system_collections_never_submit(data):
    client = backend()
    client._request = AsyncMock(side_effect=[data, {}])
    result = await client.power_on()
    assert "error" in result
    assert result.get("code") in ("selection", "invalid_response")
    client._request.assert_awaited_once_with("GET", SYSTEMS)


@pytest.mark.parametrize(
    "systems",
    [
        collection(SYSTEM, SYSTEM),
        collection(SECOND),
        {
            **collection(SYSTEM, SECOND),
            "Members@odata.nextLink": "/redfish/v1/Systems?$skip=2",
        },
        {**collection(SYSTEM, SECOND), "Members@odata.count": 3},
        {**collection(SYSTEM, SECOND), "Members": [{"@odata.id": SYSTEM}, {}]},
    ],
)
async def test_explicit_target_does_not_override_invalid_inventory(systems):
    client = backend("System.Embedded.1")
    client._request = AsyncMock(return_value=systems)
    result = await client.power_off()
    assert result.get("code") in ("selection", "invalid_response")
    client._request.assert_awaited_once_with("GET", SYSTEMS)


async def test_explicit_target_is_exact_and_checked_on_every_read():
    client = backend("2")
    client._request = AsyncMock(
        side_effect=[
            collection(SYSTEM, SECOND),
            {"@odata.id": SECOND, "Id": "2", "PowerState": "Off"},
            collection(SYSTEM),
        ]
    )
    result = await client.power_status()
    assert result == {"power_state": "off", "power_status": "off"}
    assert (await client.power_status())["code"] == "selection"
    assert [c.args for c in client._request.await_args_list] == [
        ("GET", SYSTEMS),
        ("GET", SECOND),
        ("GET", SYSTEMS),
    ]


@pytest.mark.parametrize(
    "conflict",
    [
        {"@odata.id": SECOND},
        {"Id": "2"},
        {"Id": None, "@odata.id": None},
        {"@odata.type": "#Manager.v1_0_0.Manager"},
        {"Actions": {}},
        {"Actions": None},
        {"Actions": {"#ComputerSystem.Reset": {"target": ACTION + "/other"}}},
        {
            "Actions": {
                "#ComputerSystem.Reset": {
                    "target": SECOND + "/Actions/ComputerSystem.Reset"
                }
            }
        },
        {
            "Actions": {
                "#ComputerSystem.Reset": {
                    "target": ACTION,
                    "ResetType@Redfish.AllowableValues": ["ForceOff"],
                }
            }
        },
        {
            "Actions": {
                "#ComputerSystem.Reset": {
                    "target": ACTION,
                    "ResetType@Redfish.AllowableValues": "GracefulShutdown",
                }
            }
        },
    ],
)
async def test_reset_requires_matching_target_and_advertised_mode(conflict):
    client = backend()
    client._request = AsyncMock(
        side_effect=[collection(SYSTEM), {**system(), **conflict}]
    )
    result = await client.power_off()
    assert "error" in result
    assert [c.args for c in client._request.await_args_list] == [
        ("GET", SYSTEMS),
        ("GET", SYSTEM),
    ]


@pytest.mark.parametrize(
    ("method", "args", "mode"),
    [
        ("power_off", (), "GracefulShutdown"),
        ("power_off", (True,), "ForceOff"),
        ("power_on", (), "On"),
        ("power_reset", (), "ForceRestart"),
    ],
)
async def test_exact_power_request(method, args, mode):
    client = backend("System.Embedded.1")
    client._request = AsyncMock(side_effect=[collection(SECOND, SYSTEM), system(), {}])
    result = await getattr(client, method)(*args)
    assert result == {"action": mode, "status": "success", "state": "requested"}
    client._request.assert_awaited_with("POST", ACTION, json={"ResetType": mode})


@pytest.mark.parametrize(
    "bad",
    [
        {"PowerState": None},
        {"PowerState": False},
        {},
        {"PowerState": "maybe"},
        {"PowerState": "On", "Id": "2"},
    ],
)
async def test_invalid_power_status_is_not_a_state(bad):
    client = backend()
    client._request = AsyncMock(side_effect=[collection(SYSTEM), bad])
    assert "error" in await client.power_status()


@pytest.fixture
def serve(monkeypatch):
    make_client = httpx.AsyncClient
    requests = []
    clients = []

    def use(handler):
        def factory(*args, **kwargs):
            def record(request):
                requests.append(request)
                return handler(request)

            client = make_client(*args, **kwargs, transport=httpx.MockTransport(record))
            clients.append(client)
            return client

        monkeypatch.setattr(httpx, "AsyncClient", factory)
        return requests, clients

    return use


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(200, json=["private"]), "invalid_response"),
        (httpx.Response(200, json={"error": "private detail"}), "invalid_response"),
        (httpx.Response(200, content=b"invalid private"), "invalid_response"),
        (httpx.Response(206, json=collection(SYSTEM)), "invalid_response"),
        (
            httpx.Response(307, headers={"location": "https://other.invalid/private"}),
            "redirect",
        ),
        (httpx.Response(401, text="private"), "authentication"),
        (httpx.Response(403, text="private"), "permission"),
        (httpx.Response(404, text="private"), "unsupported"),
        (httpx.Response(503, text="private"), "unreachable"),
        (httpx.ReadTimeout("private"), "timeout"),
        (httpx.ConnectError("private"), "unreachable"),
    ],
)
async def test_wire_failures_are_safe_and_classified(serve, response, code):
    def reply(_):
        if isinstance(response, Exception):
            raise response
        return response

    requests, clients = serve(reply)
    result = await backend().power_status()
    assert len(requests) == 1
    assert all(c.is_closed for c in clients)
    assert "private" not in str(result) and "controller.example.invalid" not in str(
        result
    )
    assert "error" in result and result["code"] == code


@pytest.mark.parametrize(
    ("http_status", "state"),
    [(200, "requested"), (202, "pending"), (204, "requested"), (500, "unknown")],
)
async def test_action_response_distinguishes_pending_work(serve, http_status, state):
    def reply(request):
        if request.url.path == SYSTEMS:
            return httpx.Response(200, json=collection(SYSTEM))
        if request.url.path == SYSTEM:
            return httpx.Response(200, json=system())
        return httpx.Response(http_status)

    requests, clients = serve(reply)
    result = await backend().power_reset()
    assert result["state"] == state
    if state == "pending":
        assert result["status"] == "accepted"
    if state == "unknown":
        assert "error" in result
    assert [(r.method, r.url.path) for r in requests] == [
        ("GET", SYSTEMS),
        ("GET", SYSTEM),
        ("POST", ACTION),
    ]
    assert all(
        r.url.host == "controller.example.invalid"
        and r.url.scheme == "https"
        and r.headers["authorization"].startswith("Basic ")
        for r in requests
    )
    assert json.loads(requests[-1].content) == {"ResetType": "ForceRestart"}
    assert len(clients) == 1 and clients[0].is_closed


async def test_rejects_excessive_response(serve, monkeypatch):
    from beaconmcp.bmc import redfish

    monkeypatch.setattr(redfish, "_MAX_RESPONSE", 256, raising=False)
    requests, clients = serve(lambda _: httpx.Response(200, content=b" " * 2048))
    result = await backend().server_info()
    assert result.get("code") == "too_large"
    assert len(requests) == 1 and clients[0].is_closed


async def test_overlapping_actions_are_not_queued(serve):
    started = asyncio.Event()
    release = asyncio.Event()

    async def hold(request):
        if request.url.path == SYSTEMS:
            return httpx.Response(200, json=collection(SYSTEM))
        if request.url.path == SYSTEM:
            return httpx.Response(200, json=system())
        started.set()
        await release.wait()
        return httpx.Response(202)

    requests, clients = serve(hold)
    client = backend()
    action = asyncio.create_task(client.power_reset())
    try:
        await asyncio.wait_for(started.wait(), 1)
        assert (await asyncio.wait_for(client.power_on(), 0.2))["code"] == "busy"
    finally:
        release.set()
        await action
    assert [req.method for req in requests].count("POST") == 1
    assert all(c.is_closed for c in clients)


def map_requests(replies):
    def respond(method, path):
        return replies.get(path, {"error": "unavailable", "code": "unsupported"})

    client = backend()
    client._request = AsyncMock(side_effect=respond)
    return client


def route(system_info=None):
    return {
        SYSTEMS: collection(SYSTEM),
        SYSTEM: system() if system_info is None else system_info,
    }


def called(client):
    return [c.args[1] for c in client._request.await_args_list]


async def test_health_uses_linked_chassis_and_distinguishes_zero_from_missing():
    client = map_requests(
        {
            **route(),
            CHASSIS + "/Thermal": {
                "Fans": [
                    {"Name": "fan", "Reading": 0, "Status": {"Health": "Critical"}}
                ],
                "Temperatures": [{"Name": "sensor", "ReadingCelsius": None}],
            },
            CHASSIS + "/Power": {
                "PowerSupplies": [{"Name": "supply", "PowerCapacityWatts": 410}]
            },
        }
    )
    result = await client.health()
    assert result["overall_health"] == "Warning"
    assert result["fans"][0] == {"name": "fan", "reading": 0, "health": "Critical"}
    assert result["temperatures"][0]["reading_celsius"] is None
    assert result["power_supplies"][0]["power_capacity_watts"] == 410
    assert called(client) == [SYSTEMS, SYSTEM, CHASSIS + "/Thermal", CHASSIS + "/Power"]


@pytest.mark.parametrize("linked", [True, False])
async def test_health_missing_sensor_data_is_partial(linked):
    info = system()
    if not linked:
        info.pop("Links")
    client = map_requests(
        {
            **route(info),
            "/redfish/v1/Chassis": collection(CHASSIS),
            CHASSIS + "/Thermal": {
                "Fans": [None, {"Name": "fan", "Reading": 1}],
                "Temperatures": "invalid",
            },
            CHASSIS + "/Power": {"error": "denied", "code": "permission"},
        }
    )
    result = await client.health()
    assert result["fans"][0]["reading"] == 1
    assert result.get("partial") and len(result["errors"]) >= 2
    assert result["overall_health"] == "Warning"


@pytest.mark.parametrize(
    ("resource", "relation", "operation"),
    [("Chassis", "Chassis", "health"), ("Managers", "ManagedBy", "event_log")],
)
@pytest.mark.parametrize("links", [True, False])
async def test_health_and_logs_never_use_an_arbitrary_member(
    resource, relation, operation, links
):
    root = "/redfish/v1/" + resource
    info = system()
    data = collection(root + "/1", root + "/2")
    if links:
        info["Links"][relation] = data["Members"]
    else:
        info.pop("Links")
    client = map_requests({**route(info), root: data})
    result = await getattr(client, operation)()
    assert result.get("code") == "selection"
    assert not any(path.startswith(root + "/") for path in called(client))


@pytest.mark.parametrize("operation", ["health", "event_log"])
async def test_chassis_and_logs_stop_when_system_is_ambiguous(operation):
    client = map_requests({SYSTEMS: collection(SYSTEM, SECOND)})
    result = await getattr(client, operation)()
    assert result.get("code") == "selection"
    assert called(client) == [SYSTEMS]


async def test_log_prefers_the_system_event_log_over_other_services():
    entries = LOGS + "/SEL/Entries"
    recent = {
        "Id": "recent",
        "Created": "2026-04-04T02:00:00+00:00",
        "Message": "supply restored",
        "Severity": "OK",
    }
    old = {
        "Id": "old",
        "Created": "2026-04-04T01:00:00Z",
        "Message": "supply down",
        "Severity": "Warning",
    }
    client = map_requests(
        {
            **route(),
            LOGS: collection(LOGS + "/Audit", LOGS + "/SEL"),
            entries: {"Members": [old, recent], "Members@odata.count": 2},
        }
    )
    result = await client.event_log(1)
    assert result["logs"] == [
        {
            "id": "recent",
            "severity": "OK",
            "created": recent["Created"],
            "message": "supply restored",
        }
    ]
    assert called(client) == [SYSTEMS, SYSTEM, LOGS, entries]


async def test_log_reports_incomplete_results_and_unexpanded_entries():
    entries = LOGS + "/IML/Entries"
    client = map_requests(
        {
            **route(),
            LOGS: collection(LOGS + "/IML"),
            entries: {
                "Members": [
                    {"@odata.id": entries + "/2"},
                    None,
                    {"Message": "available"},
                ],
                "Members@odata.nextLink": entries + "?$skip=3",
                "Members@odata.count": 24,
            },
        }
    )
    result = await client.event_log()
    assert len(result["logs"]) == 1
    assert result["logs"][0]["message"] == "available"
    assert result["partial"] and result["errors"]


async def test_ambiguous_or_incomplete_log_service_is_not_selected():
    client = map_requests(
        {**route(), LOGS: collection(LOGS + "/Audit", LOGS + "/Debug")}
    )
    result = await client.event_log()
    assert result["code"] == "selection"
    assert called(client) == [SYSTEMS, SYSTEM, LOGS]


async def test_info_returns_only_known_fields():
    client = map_requests(
        route(
            {
                **system(),
                "Model": "HPC",
                "SerialNumber": "synthetic",
                "Other": "private",
            }
        )
    )
    result = await client.server_info()
    assert result["model"] == "HPC" and result["serial"] == "synthetic"
    assert result["health"] == "OK"
    assert "private" not in str(result)


@pytest.mark.parametrize(
    "host",
    [
        "bad:99999",
        "https://invalid",
        "example.invalid/path",
        "user@host",
        "example.invalid#port",
    ],
)
def test_redfish_requires_a_bare_controller_address(host):
    with pytest.raises(ValueError, match="host"):
        backend(host=host)


async def test_redfish_ipv6_endpoint_stays_on_configured_origin(serve):
    requests, _ = serve(lambda _: httpx.Response(200, json=collection()))
    result = await backend(host="2001:db8::1").power_status()
    assert "error" in result
    assert str(requests[0].url) == "https://[2001:db8::1]/redfish/v1/Systems"


async def test_sensor_timeout_preserves_other_sources(serve):
    def reply(request):
        path = request.url.path
        if path == CHASSIS + "/Thermal":
            raise httpx.ReadTimeout("private detail")
        if path == CHASSIS + "/Power":
            return httpx.Response(
                200, json={"PowerSupplies": [{"Name": "A", "PowerCapacityWatts": 1400}]}
            )
        return httpx.Response(200, json=route()[path])

    serve(reply)
    result = await backend().health()
    assert result.get("partial") is True
    assert result["power_supplies"][0]["power_capacity_watts"] == 1400
    assert result["overall_health"] == "Warning"
    assert "private" not in str(result)
    assert "timed out" in str(result["errors"])


async def test_tls_sessions_are_isolated_across_concurrent_devices(serve):
    async def reply(request):
        await asyncio.sleep(0.01)
        if request.url.path == SYSTEMS:
            return httpx.Response(200, json=collection(SYSTEM))
        return httpx.Response(
            200,
            json={"PowerState": "On" if request.url.host.startswith("one.") else "Off"},
        )

    requests, clients = serve(reply)
    first, other = await asyncio.gather(
        backend(host="one.example.invalid").power_status(),
        backend(host="two.example.invalid").power_status(),
    )
    assert [first["power_status"], other["power_status"]] == ["on", "off"]
    assert (
        sorted(r.url.host for r in requests)
        == ["one.example.invalid"] * 2 + ["two.example.invalid"] * 2
    )
    assert len(clients) == 2 and all(c.is_closed for c in clients)


@pytest.mark.parametrize("operation", ["health", "event_log"])
async def test_multi_system_discovery_does_not_guess_unlinked_components(operation):
    client = map_requests(
        {
            SYSTEMS: collection(SECOND, SYSTEM),
            SYSTEM: {"@odata.id": SYSTEM},
            "/redfish/v1/Chassis": collection(CHASSIS),
            "/redfish/v1/Managers": collection(MANAGER),
        }
    )
    client.device.system_id = "System.Embedded.1"
    result = await getattr(client, operation)()
    assert result.get("code") == "selection"
    assert called(client) == [SYSTEMS, SYSTEM]


@pytest.mark.parametrize(
    "body",
    [
        b'{"Members":[],"Members":[{"@odata.id":"/redfish/v1/Systems/one"}]}',
        b'{"Members":[{"@odata.id":"/redfish/v1/Systems/one"}],"invalid":NaN}',
    ],
)
async def test_inconsistent_json_stops_before_system_read(serve, body):
    requests, _ = serve(lambda _: httpx.Response(200, content=body))
    result = await backend().power_status()
    assert result["code"] == "invalid_response"
    assert len(requests) == 1


async def test_empty_identity_never_looks_like_valid_server_info():
    result = await map_requests(route({})).server_info()
    assert result.get("code") == "invalid_response"


@pytest.mark.parametrize(
    "payload",
    [
        {"TaskState": "Exception"},
        {"TaskState": "Cancelled"},
        {"TaskStatus": "Critical"},
    ],
)
async def test_failed_or_cancelled_job_is_not_reported_as_accepted(serve, payload):
    def reply(request):
        if request.method == "POST":
            return httpx.Response(202, json=payload)
        return httpx.Response(200, json=route()[request.url.path])

    serve(reply)
    result = await backend().power_on()
    assert "error" in result and result["state"] == "unknown"


async def test_operation_deadline_releases_pending_transport(serve, monkeypatch):
    from beaconmcp.bmc import redfish

    started, cancelled = asyncio.Event(), asyncio.Event()

    async def hang(request):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    requests, clients = serve(hang)
    monkeypatch.setattr(redfish, "_OPERATION_TIMEOUT", 0.1)
    result = await backend().power_status()
    assert result["code"] == "timeout"
    assert started.is_set() and cancelled.is_set()
    assert len(requests) == 1 and clients[0].is_closed


async def test_missing_identity_or_unavailable_system_prevents_power_request():
    for payload in ({"error": "unavailable"}, {"Actions": system()["Actions"]}):
        client = map_requests(route(payload))
        assert "error" in await client.power_on()
        assert called(client) == [SYSTEMS, SYSTEM]


@pytest.mark.parametrize("entries", [None, {"Members": "not a list"}])
async def test_event_log_resource_failure_is_not_an_empty_history(entries):
    data = {**route(), LOGS: collection(LOGS + "/SEL")}
    if entries is not None:
        data[LOGS + "/SEL/Entries"] = entries
    result = await map_requests(data).event_log()
    assert "error" in result and "logs" not in result


async def test_bad_sensor_reading_does_not_invent_zero(serve):
    def reply(request):
        responses = {
            **route({**system(), "Status": None}),
            CHASSIS + "/Thermal": {
                "Fans": [{"Name": "fan", "Reading": "unavailable"}],
                "Temperatures": [{"Name": "CPU", "ReadingCelsius": 35.5}],
            },
            CHASSIS + "/Power": {"PowerSupplies": []},
        }
        return httpx.Response(200, json=responses[request.url.path])

    serve(reply)
    result = await backend().health()
    assert result["partial"] and result["overall_health"] is None
    assert result["fans"][0]["reading"] is None
    assert result["temperatures"][0]["reading_celsius"] == 35.5


async def test_invalid_system_links_are_not_interpreted_as_empty():
    client = map_requests(route({**system(), "Links": "bad"}))
    assert "error" in await client.health()
    assert called(client) == [SYSTEMS, SYSTEM]
