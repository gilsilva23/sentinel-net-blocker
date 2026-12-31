import pytest

from sentinel.config import Config, load_config


def test_defaults_are_safe():
    cfg = load_config(None)
    assert cfg.ban_private is False
    assert cfg.ban_ttl_seconds == 3600


def test_load_toml(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        '[detection]\nport_scan_distinct_ports = 5\n'
        '[response]\nallowlist = ["203.0.113.0/24"]\n'
    )
    cfg = load_config(path)
    assert cfg.port_scan_distinct_ports == 5
    assert cfg.allowlist == ["203.0.113.0/24"]


def test_unknown_key_rejected(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[detection]\nbogus_key = 1\n")
    with pytest.raises(ValueError):
        load_config(path)


def test_invalid_allowlist_rejected():
    with pytest.raises(ValueError):
        Config(allowlist=["not-a-network"]).validate()
