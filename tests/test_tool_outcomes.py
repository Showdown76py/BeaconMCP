from types import SimpleNamespace

import pytest

from beaconmcp.dashboard import chat


@pytest.mark.parametrize(("payload", "outcome"), [
    ({"status": "success", "state": "pending", "upid": "fixture"}, "pending"),
    ({"state": "running", "status": "running"}, "running"),
    ({"status": "stopped", "state": "succeeded", "exitstatus": "OK"}, "ok"),
    ({"status": "stopped"}, "ok"),
    ({"status": "stopped", "state": "cancelled"}, "cancelled"),
    ({"status": "stopped", "state": "unknown"}, "unknown"),
    ({"state": "failed", "error": "job failed"}, "error"),
    ({"state": "warning"}, "warning"),
    ({"error": "bad response"}, "error"),
    ({"status": "timeout"}, "timeout"),
    ({"status": "completed", "exit_code": 1}, "error"),
    ({"status": "completed", "exit_code": 0}, "ok"),
    ({"ok": False}, "error"),
    ({"ok": True, "restart_scheduled": True}, "pending"),
    ({"action": "power_on", "result": "requested"}, "pending"),
    ({"action": "power_on", "result": "success", "state": "requested"}, "pending"),
    ({"status": "success", "action": "ForceRestart", "state": "requested"}, "pending"),
    ({"action": "power_reset", "state": "requested", "error": "failed"}, "error"),
    ({"status": "warning", "code": "tls_unverified", "power_status": "on"}, "warning"),
    ({"partial": True, "errors": [{"node": "lab"}]}, "partial"),
    ({"results": [{"state": "pending", "upid": "fixture"}, {"error": "failed"}], "ok": 1}, "partial"),
    ({"results": [{"state": "pending"}, {"state": "pending"}], "ok": 2}, "pending"),
    ({"results": [{"error": "missing"}], "ok": 0}, "error"),
    ({"results": [{"state": "unknown", "error": "lost"}], "ok": 0}, "unknown"),
    ({"state": "pending", "error": "unavailable"}, "error"),
    ({"state": ["ok"], "status": {"ignored": True}}, "unknown"),
])
def test_provider_gets_the_same_operation_outcome_as_audit(payload, outcome):
    result = SimpleNamespace(is_error=False, structured_content=payload, content=[])
    response = chat._mcp_call_result_to_response(result)
    assert response["outcome"] == outcome
    assert response["structured"] is payload
    assert bool(response.get("error")) is (outcome in {"error", "cancelled", "timeout"})
    from beaconmcp.outcomes import tool_outcome
    assert tool_outcome(payload) == outcome


def test_server_error_takes_priority_over_a_payload():
    result = SimpleNamespace(is_error=True, structured_content={"state": "succeeded"}, content=[])
    response = chat._mcp_call_result_to_response(result)
    assert response["outcome"] == "error"
    assert response["error"] is True


def test_command_contents_and_response_preview_stay_out_of_tool_history():
    _, calls, _ = chat.assemble_assistant_message([
        chat.ToolCallStart("a", "ssh_run", {"host": "lab", "command": "private input"}),
        chat.ToolCallEnd("a", "error", "private output", 12),
        chat.ToolCallStart("b", "proxmox_vm_config", {"node": "lab", "updates": {"cipassword": "private"}}),
        chat.ToolCallEnd("b", "ok", "private configuration", 3),
        chat.ToolCallStart("c", "proxmox_vm_panel", {"node": "lab", "vmid": 102}),
        chat.ToolCallEnd("c", "ok", "public summary", 3),
    ])
    assert "private" not in repr(calls)
    assert calls[0].args["host"] == "lab"
    assert calls[2].args == {"node": "lab", "vmid": 102}


@pytest.mark.asyncio
async def test_provider_exception_content_stays_private(capsys, caplog):
    async def broken(turn):
        raise RuntimeError("private diagnostic")
        yield

    engine = chat.GeminiChatEngine(api_key="fixture")
    engine._run = broken
    events = [event async for event in engine.run(SimpleNamespace(model="fixture"))]
    assert len(events) == 1
    assert events[0].code == "gemini_error"
    assert "private diagnostic" not in str(events) + caplog.text + capsys.readouterr().err


@pytest.mark.parametrize("reason", ["expired", "invalidated", "rejected", "unavailable"])
def test_failed_approval_is_specific(reason):
    status, payload = chat.denied_tool(reason)
    assert status == reason
    assert payload["error"]
    assert "not run" in payload["message"].lower()
    assert ("rejected" in payload["message"].lower()) == (reason == "rejected")
