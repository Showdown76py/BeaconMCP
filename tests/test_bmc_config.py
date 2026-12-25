import pytest
import yaml

from beaconmcp.config import Config, ConfigError


def load_config(tmp_path, kind, **settings):
    device = {
        "id": "rack",
        "type": kind,
        "host": "bmc.example.invalid",
        "user": "reader",
        "password": "synthetic",
        **settings,
    }
    jump = {
        "name": "jump",
        "host": "ssh.example.invalid",
        "user": "reader",
        "password": "dummy",
    }
    path = tmp_path / "test.yaml"
    path.write_text(
        yaml.safe_dump(
            {"version": 1, "bmc": {"devices": [device]}, "ssh": {"hosts": [jump]}}
        )
    )
    return Config.load(config_path=path)


@pytest.mark.parametrize("kind", ["redfish", "idrac", "supermicro"])
@pytest.mark.parametrize("system", ["System.Embedded.1", "001", "rack_2-a"])
def test_system_id_survives_load_and_export(tmp_path, kind, system):
    config = load_config(tmp_path, kind, system_id=system)
    assert config.bmc_devices[0].system_id == system
    assert config.redacted()["bmc"]["devices"][0]["system_id"] == system


@pytest.mark.parametrize(
    "system", ["", " ", " A ", ".", "..", "a/b", "one#two", 1, True, {}]
)
def test_system_id_must_be_one_exact_string(tmp_path, system):
    with pytest.raises(ConfigError, match="system_id"):
        load_config(tmp_path, "redfish", system_id=system)


@pytest.mark.parametrize("kind", ["hp_ilo", "ipmi"])
def test_wrong_backend_cannot_ignore_system_id(tmp_path, kind):
    with pytest.raises(ConfigError, match="system_id"):
        load_config(tmp_path, kind, system_id="rack-a")


@pytest.mark.parametrize("kind", ["redfish", "supermicro", "idrac", "ipmi"])
def test_direct_only_device_cannot_ignore_jump_host(tmp_path, kind):
    with pytest.raises(ConfigError, match="jump_host"):
        load_config(tmp_path, kind, jump_host="jump")


@pytest.mark.parametrize("jump", ["  ", 0, False, [], {}])
def test_invalid_jump_cannot_turn_into_direct_access(tmp_path, jump):
    with pytest.raises(ConfigError, match="jump_host"):
        load_config(tmp_path, "hp_ilo", jump_host=jump)
