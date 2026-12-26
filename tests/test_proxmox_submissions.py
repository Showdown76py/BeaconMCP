"""Lifecycle tools submit work once and report verifiable task handles."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from beaconmcp.proxmox.aggregators import register_aggregator_tools
from beaconmcp.proxmox.vms import register_vm_tools

UPID = "UPID:node-a:00001234:00000001:640B77FA:qmstart:100:ops@pve!api:"
WORKERS = {
    "vm_start": "qmstart", "vm_stop": "qmshutdown", "vm_restart": "qmreboot",
    "vm_create": "qmcreate", "vm_clone": "qmclone", "vm_migrate": "qmigrate",
    "snapshot_create": "qmsnapshot", "snapshot_delete": "qmdelsnapshot", "snapshot_rollback": "qmrollback",
    "backup_create": "vzdump", "backup_restore": "qmrestore",
}
ACTIONS = [
    ("vm_start", {}),
    ("vm_stop", {}),
    ("vm_restart", {}),
    ("vm_create", {}),
    ("vm_clone", {"newid": 101}),
    ("vm_migrate", {"target_node": "node-b"}),
    ("snapshot_create", {"snapname": "snap"}),
    ("snapshot_delete", {"snapname": "snap"}),
    ("snapshot_rollback", {"snapname": "snap"}),
    ("backup_create", {"storage": "local"}),
    ("backup_restore", {"archive": "local:backup/vzdump-qemu-100-example.vma.zst"}),
]


@pytest.fixture
def client():
    api = MagicMock(configured_nodes=["node-a"])
    api.get.return_value = {"status": "running", "vmid": 100}
    api.post.return_value = api.delete.return_value = UPID
    api.put.return_value = None
    return api


@pytest.fixture
def tools(client):
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_vm_tools(mcp, client)
    register_aggregator_tools(mcp, client, None)
    return tools


@pytest.mark.parametrize(("name", "extra"), ACTIONS)
def test_successful_submission_is_not_completion(name, extra, client, tools):
    expected = UPID.replace("qmstart", WORKERS[name])
    client.post.return_value = client.delete.return_value = expected
    result = tools[f"proxmox_{name}"]("node-a", 100, **extra)
    assert result["state"] == "pending" and result["upid"] == expected
    assert result["node"] == "node-a"
    assert client.post.call_count + client.delete.call_count == 1


@pytest.mark.parametrize(("name", "extra"), ACTIONS)
def test_missing_upid_in_positive_response_never_confirms_submission(
    name, extra, client, tools
):
    client.post.return_value = client.delete.return_value = None
    result = tools[f"proxmox_{name}"]("node-a", 100, **extra)
    assert result["error"] and result["state"] == "unknown"
    assert result.get("status") != "success" and "upid" not in result
    assert "proxmox_get_tasks" in result["error"]
    assert client.post.call_count + client.delete.call_count == 1


@pytest.mark.parametrize(
    "reply", ["OK", "UPID:bad", UPID.replace("node-a", "node-b"), {}, [], {"upid": []}]
)
def test_unusable_handles_cannot_count_as_successful_requests(client, tools, reply):
    client.post.return_value = reply
    result = tools["proxmox_vm_stop"]("node-a", 100)
    assert result["state"] == "unknown" and result["error"]
    client.post.assert_called_once()


def test_bulk_results_distinguish_accepted_and_unconfirmed_submissions(client, tools):
    client.get.side_effect = lambda n, path: (
        [{"vmid": 100}, {"vmid": 200}] if path.endswith("/qemu") else []
    )
    client.post.side_effect = lambda n, path: (
        {"upid": UPID.replace("qmstart", "qmshutdown")} if "/100/" in path else "OK"
    )
    result = tools["vm_bulk_action"]([100, 200, 200, 300], "stop")
    assert result["ok"] == 1 and result["total"] == 3
    assert result["results"][0]["state"] == "pending"
    assert result["results"][1]["state"] == "unknown"
    assert result["results"][2]["error"]
    assert client.post.call_count == 2


@pytest.mark.parametrize(
    "bad_response",
    [{"error": "connection failed"}, {"error": "access denied"}, None, {}],
)
def test_discovery_errors_never_silently_switch_guest_type(client, tools, bad_response):
    client.get.side_effect = [bad_response, {"status": "running", "vmid": 100}]
    assert tools["proxmox_vm_stop"]("node-a", 100)["error"]
    client.get.assert_called_once()
    client.post.assert_not_called()


@pytest.mark.parametrize(
    ("kind", "status", "params"),
    [
        ("qemu", "running", {"target": "node-b", "online": 1}),
        ("qemu", "stopped", {"target": "node-b"}),
        ("lxc", "stopped", {"target": "node-b"}),
    ],
)
def test_migration_uses_live_mode_only_for_running_vms(
    client, tools, kind, status, params
):
    guest = {"status": status, "vmid": 100}
    client.get.side_effect = (
        [guest] if kind == "qemu" else [{"error": "does not exist"}, guest]
    )
    result = tools["proxmox_vm_migrate"]("node-a", 100, "node-b")
    assert result["src_node"] == "node-a" and result["dst_node"] == "node-b"
    client.post.assert_called_once_with(
        "node-a", f"nodes/node-a/{kind}/100/migrate", **params
    )


def test_running_container_migration_never_implies_restart(client, tools):
    client.get.side_effect = [
        {"error": "does not exist"},
        {"status": "running", "vmid": 100},
    ]
    assert tools["proxmox_vm_migrate"]("node-a", 100, "node-b")["error"]
    client.post.assert_not_called()


@pytest.mark.parametrize("key", ["vmid", "node", "node_name", "path", "method", "self"])
def test_create_and_update_reject_reserved_target_parameters(client, tools, key):
    assert tools["proxmox_vm_create"]("node-a", 100, config={key: "x"})["error"]
    assert tools["proxmox_vm_config"]("node-a", 100, updates={key: "x"})["error"]
    client.post.assert_not_called()
    client.put.assert_not_called()


def test_applied_settings_never_echo_passwords(client, tools):
    updates = {"cipassword": "synthetic-only", "cores": 2}
    response = tools["proxmox_vm_config"]("node-a", 100, updates=updates)
    assert response["applied"]["cores"] == 2
    assert "synthetic-only" not in str(response)
    client.put.assert_called_once_with(
        "node-a", "nodes/node-a/qemu/100/config", **updates
    )


def test_config_does_not_confirm_malformed_response(client, tools):
    client.put.return_value = {"errors": b"invalid upstream data"}
    response = tools["proxmox_vm_config"]("node-a", 100, updates={"cores": 2})
    assert response["error"] and "applied" not in response
    client.put.assert_called_once()


@pytest.mark.parametrize("snapname", ["", "one/two", "snap\n", "_private"])
def test_snapshot_names_must_fit_one_path_segment(client, tools, snapname):
    for action in ("create", "delete", "rollback"):
        result = tools[f"proxmox_snapshot_{action}"]("node-a", 100, snapname)
        assert result["error"]
    client.post.assert_not_called()
    client.delete.assert_not_called()


def test_restore_infers_type_from_archive_not_storage_or_namespace(client, tools):
    client.post.return_value = UPID.replace("qmstart", "vzrestore")
    restore = tools["proxmox_backup_restore"]
    archive = "vzdump-qemu-pool:backup/vzdump-lxc-100-example.tar.zst"
    assert restore("node-a", 100, archive)["state"] == "pending"
    assert client.post.call_args.args[1] == "nodes/node-a/lxc"
    assert client.post.call_args.kwargs["ostemplate"] == archive
    client.get.assert_not_called()


def test_backup_listing_distinguishes_invalid_response_from_empty_storage(
    client, tools
):
    client.get.side_effect = [
        None,
        [],
        [{"volid": "local:backup/example", "size": None}],
    ]
    backups = tools["proxmox_backup_list"]
    assert backups("node-a", "local")["error"]
    assert backups("node-a", "local")["backups"] == []
    assert backups("node-a", "local")["backups"][0]["size_gb"] is None


def test_null_unprivileged_does_not_depend_on_platform_default(client, tools):
    tools["proxmox_vm_create"](
        "node-a", 100, vm_type="lxc", config={"unprivileged": None}
    )
    assert client.post.call_args.kwargs["unprivileged"] == 1


@pytest.mark.parametrize("updates", [{}, {"memory": None}])
def test_config_refuses_updates_that_proxmoxer_would_discard(client, tools, updates):
    response = tools["proxmox_vm_config"]("node-a", 100, updates=updates)
    assert response["error"] and "applied" not in response
    client.put.assert_not_called()


def test_linked_clone_with_explicit_storage_is_not_silently_submitted(client, tools):
    result = tools["proxmox_vm_clone"]("node-a", 100, 101, full=False, storage="local")
    assert result["error"]
    client.post.assert_not_called()


def test_config_reads_mask_credentials_after_projection(client, tools):
    client.get.side_effect = [
        {"status": "running", "vmid": 100},
        {"cores": 4, "cipassword": "synthetic-only", "description": "omitted"},
    ]
    result = tools["proxmox_vm_config"]("node-a", 100, fields=["cores", "cipassword"])
    assert result["config"] == {"cores": 4, "cipassword": "***"}


def test_restore_needs_unambiguous_metadata_for_renamed_archives(client, tools):
    archive = "storage:backup/renamed.archive"
    client.get.return_value = [
        {"volid": archive, "subtype": "lxc"},
        {"volid": archive, "subtype": "qemu"},
    ]
    assert tools["proxmox_backup_restore"]("node-a", 100, archive, force=True)["error"]
    client.post.assert_not_called()


@pytest.mark.parametrize(("name", "extra"), ACTIONS)
def test_authoritative_api_error_is_preserved_and_never_accepted(
    name, extra, client, tools
):
    client.post.return_value = client.delete.return_value = {
        "error": "permission denied"
    }
    result = tools[f"proxmox_{name}"]("node-a", 100, **extra)
    assert result["error"] == "permission denied" and result["status"] == "error"
    assert "upid" not in result and result["state"] == "unknown"


@pytest.mark.parametrize(
    "reply",
    [{"upid": UPID, "errors": {"node": "invalid"}}, {"upid": UPID, "status": "failed"}],
)
def test_upid_never_overrides_failure_markers(reply, client, tools):
    client.post.return_value = reply
    result = tools["proxmox_vm_stop"]("node-a", 100)
    assert result["error"] and result["state"] == "unknown"
    assert "upid" not in result


@pytest.mark.parametrize("vmids", [[], [100, 1], [101, 1000000000]])
def test_bulk_invalid_request_has_no_side_effects(vmids, client, tools):
    result = tools["vm_bulk_action"](vmids, "stop")
    assert result["error"]
    client.get.assert_not_called()
    client.post.assert_not_called()


@pytest.mark.parametrize("action", ["create", "delete", "rollback"])
def test_snapshot_preview_is_read_free(action, client, tools):
    preview = tools[f"proxmox_snapshot_{action}"]("node-a", 100, "snap", dry_run=True)
    assert preview["status"] == "dry_run"
    assert "snap" in preview["message"] and "node-a" in preview["message"]
    client.get.assert_not_called()
    client.post.assert_not_called()
    client.delete.assert_not_called()


@pytest.mark.parametrize("markers", [
    {"errors": {"vmid": "stale"}}, {"partial": True}, {"error": "does not exist"},
])
def test_incomplete_positive_guest_status_cannot_route_a_write(markers, client, tools):
    client.get.side_effect = [
        {"status": "running", "vmid": 100, **markers},
        {"status": "running", "vmid": 100},
    ]
    assert tools["proxmox_vm_stop"]("node-a", 100)["error"]
    client.get.assert_called_once()
    client.post.assert_not_called()


@pytest.mark.parametrize("markers", [{"errors": ["stale"]}, {"partial": True}])
def test_incomplete_guest_row_blocks_the_entire_batch(markers, client, tools):
    client.get.side_effect = lambda n, path: (
        [{"vmid": 100}, {"vmid": 200, **markers}] if path.endswith("/qemu") else []
    )
    result = tools["vm_bulk_action"]([100], "stop")
    assert result["ok"] == 0 and result["results"][0]["error"]
    client.post.assert_not_called()


@pytest.mark.parametrize("markers", [
    {"vmid": 101}, {"node": "other"}, {"type": "lxc"}, {"errors": ["stale"]}, {"partial": True},
])
def test_config_projection_refuses_an_unverified_guest(markers, client, tools):
    client.get.side_effect = [
        {"status": "running", "vmid": 100},
        {"cores": 4, "description": "another guest", **markers},
    ]
    result = tools["proxmox_vm_config"]("node-a", 100, fields=["description"])
    assert result["error"] and "another guest" not in str(result)


@pytest.mark.parametrize(("name", "extra"), ACTIONS)
def test_submission_rejects_another_guest_on_the_same_node(name, extra, client, tools):
    wrong = UPID.replace("qmstart", WORKERS[name]).replace(":100:", ":101:")
    client.post.return_value = client.delete.return_value = wrong
    result = tools[f"proxmox_{name}"]("node-a", 100, **extra)
    assert result["state"] == "unknown" and result["error"] and "upid" not in result
    assert client.post.call_count + client.delete.call_count == 1


@pytest.mark.parametrize("reply", [
    UPID, UPID.replace("qmstart", "vzshutdown"), UPID.replace("qmstart:100", "qmshutdown:"),
    *({"upid": UPID.replace("qmstart", "qmshutdown"), **metadata} for metadata in (
        {"node": "node-b"}, {"type": "qmstop"}, {"vmid": 101}, {"id": 101},
        {"partial": True}, {"state": "failed"},
    )),
])
def test_conflicting_submission_never_receives_a_follow_up_handle(client, tools, reply):
    client.post.return_value = reply
    result = tools["proxmox_vm_stop"]("node-a", 100)
    assert result["state"] == "unknown" and result["error"] and "upid" not in result
    client.post.assert_called_once()


@pytest.mark.parametrize("worker", ["hastop", "qmshutdown", "future-worker"])
def test_compatible_worker_names_keep_their_matching_handle(client, tools, worker):
    expected = UPID.replace("qmstart", worker)
    client.post.return_value = {"upid": expected, "type": worker, "id": 100}
    result = tools["proxmox_vm_stop"]("node-a", 100)
    assert result["state"] == "pending" and result["upid"] == expected


def test_bulk_action_receives_no_credit_for_a_different_operation(client, tools):
    client.get.side_effect = lambda n, path: [{"vmid": 100}] if path.endswith("/qemu") else []
    result = tools["vm_bulk_action"]([100], "stop")
    assert result["ok"] == 0 and result["results"][0]["state"] == "unknown"
    client.post.assert_called_once()
