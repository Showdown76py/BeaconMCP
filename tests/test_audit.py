"""Tests for the JSON-lines audit logger."""

from __future__ import annotations

import json
import logging

from beaconmcp import audit


def test_emit_writes_json_line(caplog) -> None:
    with caplog.at_level(logging.INFO, logger="beaconmcp.audit"):
        audit.emit("auth.login", client_id="c1", outcome="ok")
    rec = caplog.records[-1]
    data = json.loads(rec.getMessage())
    assert data["event"] == "auth.login"
    assert data["client_id"] == "c1"
    assert data["outcome"] == "ok"
    assert "ts" in data


def test_redacts_sensitive_fields(caplog) -> None:
    with caplog.at_level(logging.INFO, logger="beaconmcp.audit"):
        audit.emit(
            "tool.call",
            tool="ssh_run",
            args={"host": "pve1", "password": "hunter2", "nested": {"token": "abc"}},
        )
    data = json.loads(caplog.records[-1].getMessage())
    assert data["args"]["host"] == "pve1"
    assert data["args"]["password"] == "***"
    assert data["args"]["nested"]["token"] == "***"


def test_emit_never_raises(monkeypatch) -> None:
    def boom(_msg: str) -> None:
        raise RuntimeError("sink died")

    monkeypatch.setattr(audit._logger, "info", boom)
    # Should swallow the exception -- audit must never break a request.
    audit.emit("anything", x=1)


def test_redacts_top_level_fields(caplog) -> None:
    with caplog.at_level(logging.INFO, logger="beaconmcp.audit"):
        audit.emit("auth.authorize.ok", client_id="c1", totp="123456")
    data = json.loads(caplog.records[-1].getMessage())
    assert data["client_id"] == "c1"
    assert data["totp"] == "***"


def test_compact_args_collapses_long_strings() -> None:
    out = audit.compact_args({"node": "pve1", "blob": "x" * 500})
    assert out["node"] == "pve1"
    assert out["blob"] == "<str:500 chars>"


def test_compact_args_always_collapses_content_keys() -> None:
    # Short command lines / file payloads can embed secrets that key-based
    # redaction cannot see -- they must never reach the sink verbatim.
    out = audit.compact_args({
        "command": "mysql -u root -phunter2 db",
        "content": "DB_PASSWORD=hunter2",
        "path": "/root/.env",
    })
    assert "hunter2" not in str(out)
    assert out["command"] == "<str:26 chars>"
    assert out["content"] == "<str:19 chars>"
    assert out["path"] == "/root/.env"


def test_compact_nested_payloads() -> None:
    data = audit.compact_args({"nested": {"command": "private", "cipassword": "dummy"},
                               "config": {"custom": "dummy"}, "url": "https://example.invalid"})
    assert data["nested"]["command"] == "<str:7 chars>"
    assert data["nested"]["cipassword"] == "***"
    assert data["config"] == {"fields": [], "other_fields": 1}
    assert "example.invalid" not in repr(data)

def test_config_audit_keeps_known_field_names_without_payloads() -> None:
    data = audit.compact_args({
        "updates": {"hookscript": "private.path", "args": "secret", "hostpci0": "private-device",
                    "cores": 4, "arbitrary-secret-as-key": "private", "cipassword": "dummy"},
    })
    assert data["updates"] == {
        "fields": ["args", "cipassword", "cores", "hookscript", "hostpci0"],
        "other_fields": 1,
    }


def test_audit_lxc_config_keeps_bounded_known_keys_only(caplog) -> None:
    fields = {
        "lxc.mount.entry", "lxc.hook.pre-start", "lxc.apparmor.profile",
        "lxc.cgroup.devices.allow", "lxc.cgroup.devices.deny",
        "lxc.cgroup2.devices.allow", "lxc.cgroup2.devices.deny",
        "lxc.cap.drop", "lxc.cap.keep", "lxc.idmap", "lxc.net.0.script.up",
        "lxc.net.12.veth.pair", "lxc.net.999.ipv6.gateway",
    }
    unknown = {
        "lxc.fixture-key-private", "lxc.mount.entry\nfixture-key-private",
        "lxc.cgroup.fixture-key-private", "lxc.net.1000.link",
        "lxc.net.٠.link", "lxc.net.1.fixture-key-private",
        "lxc.net.1.link.fixture-key-private", "lxc.net.0.link\r",
    }
    config = dict.fromkeys(fields | unknown, {"private": "fixture-value-private"})
    for key in ("config", "updates"):
        args = audit.compact_args({key: config})
        expected = {"fields": sorted(fields), "other_fields": len(unknown)}
        assert args[key] == expected
        with caplog.at_level(logging.INFO, logger="beaconmcp.audit"):
            audit.emit("tool.call", args=args)
        line = caplog.records[-1].getMessage()
        assert json.loads(line)["args"][key] == expected
        assert "fixture-key-private" not in line
        assert "fixture-value-private" not in line
        assert "\n" not in line and "\r" not in line


def test_audit_lxc_config_keeps_existing_field_limit() -> None:
    config = {f"lxc.net.{i}.link": "fixture-value" for i in range(70)}
    config["lxc.unknown"] = "fixture-value"
    expected = sorted(k for k in config if k != "lxc.unknown")[:64]
    result = audit.compact_args({"config": config})["config"]
    assert result == {"fields": expected, "other_fields": len(config) - 64}
