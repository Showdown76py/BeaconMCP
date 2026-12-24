"""clients.json is shared with the ``beaconmcp auth`` CLI.

The CLI runs in its own process while the server is up. The server used to
read the file once at startup, so ``beaconmcp auth revoke`` left the client
authenticating until the next restart -- and, with refresh tokens, able to
mint new bearers indefinitely. These tests pin the on-disk change detection.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from beaconmcp.auth import ClientRegistryUnavailable, ClientStore, TokenStore


def test_cli_revoke_is_seen_by_running_server(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    cid, secret, _ = server.create("laptop")
    assert server.verify(cid, secret)

    cli = ClientStore(path)  # another process
    assert cli.revoke(cid)

    assert server.verify(cid, secret) is False
    assert server.exists(cid) is False
    assert server.get(cid) is None
    assert server.get_name(cid) is None
    assert server.list_clients() == []


def test_cli_create_is_seen_by_running_server(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    assert server.list_clients() == []

    cli = ClientStore(path)
    cid, secret, _ = cli.create("phone")

    assert server.exists(cid)
    assert server.verify(cid, secret)


def test_reload_reports_surviving_clients(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    keep, _, _ = server.create("keep")
    gone, _, _ = server.create("gone")
    seen: list[set[str]] = []
    server.on_clients_removed = seen.append

    ClientStore(path).revoke(gone)
    assert server.exists(keep)
    assert seen == [{keep}]

    # Repeated lookups don't re-fire: the file didn't change again.
    server.exists(keep)
    server.verify(keep, "wrong")
    assert seen == [{keep}]


def test_own_writes_do_not_fire_the_callback(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    seen: list[set[str]] = []
    server.on_clients_removed = seen.append
    a, _, _ = server.create("a")
    b, _, _ = server.create("b")
    assert server.revoke(a)
    assert server.exists(b)
    assert seen == []


def test_cli_create_only_fires_when_clients_disappear(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    server.create("a")
    seen: list[set[str]] = []
    server.on_clients_removed = seen.append
    ClientStore(path).create("b")
    assert len(server.list_clients()) == 2
    assert seen == []


def test_server_save_does_not_clobber_a_cli_change(tmp_path: Path) -> None:
    # Before the reload, a server-side save (DCR provisioning) rewrote the
    # file from the startup snapshot and silently dropped CLI-created rows.
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    owner, _, _ = server.create("owner")
    second, _, _ = ClientStore(path).create("second")

    derived, _ = server.create_dynamic(
        owner_client_id=owner, name="chatgpt", registration_source="chatgpt:x",
    )

    fresh = ClientStore(path)
    assert fresh.exists(owner)
    assert fresh.exists(second)
    assert fresh.exists(derived)


def test_broken_file_keeps_the_current_clients(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    cid, secret, _ = server.create("laptop")

    path.write_text("{not json")
    assert server.verify(cid, secret)
    assert server.exists(cid)

    # Once the file is readable again its content wins.
    path.write_text('{"clients": []}')
    assert server.exists(cid) is False


def test_missing_file_keeps_the_current_clients(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    cid, secret, _ = server.create("laptop")

    path.unlink()
    assert server.verify(cid, secret)

    # The file coming back (restored deploy, CLI create) is picked up.
    ClientStore(path).create("other")
    assert server.exists(cid) is False
    assert len(server.list_clients()) == 1


def test_file_created_after_startup_is_picked_up(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    assert server.list_clients() == []
    cid, secret, _ = ClientStore(path).create("first")
    assert server.verify(cid, secret)

def test_concurrent_creations_preserve_every_client(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / "clients.json"
    stores = [ClientStore(path) for _ in range(8)]
    with ThreadPoolExecutor(max_workers=8) as executor:
        ids = list(executor.map(lambda store: store.create("client")[0], stores))
    assert {row["client_id"] for row in ClientStore(path).list_clients()} == set(ids)
    assert path.stat().st_mode & 0o777 == 0o600


def test_new_dynamic_registration_preserves_callback_metadata(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    cid, _ = store.create_open_dcr(
        name="connector", redirect_uris=("https://client.example/callback",),
    )
    client = ClientStore(path).get(cid)
    assert client is not None
    assert client.redirect_uris == ("https://client.example/callback",)


def test_stat_failure_prevents_rewrite(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    client_id, _, _ = store.create("existing")
    original_stat = Path.stat

    def denied(self, *args, **kwargs):
        if self == path:
            raise PermissionError("test: inaccessible client store")
        return original_stat(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", denied)
        with pytest.raises(PermissionError):
            store.create("new")
    assert [row["client_id"] for row in ClientStore(path).list_clients()] == [client_id]


def test_missing_registry_refuses_dcr_without_losing_clients_or_tokens(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    keep, keep_secret, _ = server.create("keep")
    gone, _, _ = server.create("gone")
    tokens = TokenStore()
    keep_token, _ = tokens.issue(keep, name="kept")
    gone_token, _ = tokens.issue(gone, name="retired")
    server.on_clients_removed = tokens.prune_unknown_clients
    # The CLI revoked a client after the server last read the file. If the
    # registry disappears now, republishing the server cache would undo it.
    ClientStore(path).revoke(gone)
    authoritative = path.read_bytes()
    path.unlink()
    with pytest.raises(ClientRegistryUnavailable):
        server.create_open_dcr(name="new fixture")
    assert not path.exists()
    assert server.verify(keep, keep_secret)
    assert tokens.validate(keep_token) == keep
    path.write_bytes(authoritative)
    new, _ = server.create_open_dcr(name="new fixture")
    assert {row["client_id"] for row in ClientStore(path).list_clients()} == {keep, new}
    assert tokens.validate(gone_token) is None
    assert tokens.validate(keep_token) == keep


def test_failed_first_save_has_no_cached_client(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "clients.json"
    store = ClientStore(path)

    def fail():
        raise OSError("fixture save failure")

    with monkeypatch.context() as patch:
        patch.setattr(store, "_save", fail)
        with pytest.raises(OSError, match="fixture save failure"):
            store.create("not saved")
    assert not path.exists()
    assert store.list_clients() == []
    client, secret, _ = store.create("first saved client")
    assert store.verify(client, secret)


def test_failed_edit_restores_snapshot_when_registry_disappears(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "clients.json"
    store = ClientStore(path)
    cid = store.ensure_sso_user("issuer#subject", "original name")

    def fail():
        path.unlink()
        raise OSError("fixture save failure")

    monkeypatch.setattr(store, "_save", fail)
    with pytest.raises(OSError, match="fixture save failure"):
        store.ensure_sso_user("issuer#subject", "not saved")
    assert store.get_name(cid) == "original name"


def test_external_revocation_not_lost_when_later_mutation_fails(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "clients.json"
    server = ClientStore(path)
    gone, _, _ = server.create("gone")
    keep, _, _ = server.create("keep")
    ClientStore(path).revoke(gone)
    seen: list[set[str]] = []
    server.on_clients_removed = seen.append

    def fail():
        raise OSError("fixture save failure")

    monkeypatch.setattr(server, "_save", fail)
    with pytest.raises(OSError, match="fixture save failure"):
        server.create("not saved")
    assert not server.exists(gone)
    assert server.exists(keep)
    assert seen == [{keep}]
