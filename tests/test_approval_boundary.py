"""Approval cards must agree with the SDK's effective target."""

import pytest
from mcp import Client

from beaconmcp.dashboard.chat import _valid_call
from beaconmcp.dashboard.mcp_bridge import ApprovalRelay
from test_confirm import _server


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("vmid", [101, 101.0, 101.5], ids=["integer", "whole-number", "fraction"])
async def test_chat_approval_matches_schema_valid_guest_id(mode, vmid):
    calls = []
    relay = ApprovalRelay()
    name = "proxmox_snapshot_rollback"
    args = {"vmid": vmid, "node": "lab", "snapname": "snapshot"}
    async with Client(_server(calls, strict=True), mode=mode, elicitation_callback=relay.answer) as client:
        schema = next(tool.input_schema for tool in (await client.list_tools()).tools if tool.name == name)
        if vmid == 101.5:
            assert not _valid_call(schema, args)
            return
        assert _valid_call(schema, args)
        result = await relay.call(client, name, args, approved=True)
    assert not result.is_error
    assert calls == [(name, {**args, "vmid": 101, "dry_run": False})]


@pytest.mark.parametrize("name, args, expected", [
    ("proxmox_vm_clone", {"vmid": 101.0, "newid": 202.0}, {"vmid": 101, "newid": 202}),
    ("vm_bulk_action", {"vmids": [101.0, 202.0]}, {"vmids": [101, 202]}),
])
def test_reviewed_targets_match_validated_integer_ids(name, args, expected):
    from beaconmcp.confirm import _message

    assert _message(name, args) == _message(name, expected)
