"""Configuration loading (TOML) with safe defaults."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    interface: str = "eth0"
    # Detection thresholds
    window_seconds: float = 60.0
    port_scan_distinct_ports: int = 15
    syn_flood_count: int = 100
    ssh_bruteforce_count: int = 8
    ssh_port: int = 22
    alert_cooldown_seconds: float = 300.0
    # Response
    ban_ttl_seconds: int = 3600
    nft_table: str = "sentinel"
    nft_set: str = "blocklist"
    allowlist: list[str] = field(default_factory=list)
    ban_private: bool = False

    def allowlist_networks(self) -> list:
        nets = []
        for entry in self.allowlist:
            nets.append(ipaddress.ip_network(entry, strict=False))
        return nets

    def validate(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        for name in (
            "port_scan_distinct_ports",
            "syn_flood_count",
            "ssh_bruteforce_count",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if self.ban_ttl_seconds < 1:
            raise ValueError("ban_ttl_seconds must be >= 1")
        if not (1 <= self.ssh_port <= 65535):
            raise ValueError("ssh_port must be a valid port")
        self.allowlist_networks()  # raises on malformed entries


def load_config(path: str | Path | None = None) -> Config:
    """Load config from a TOML file, or return defaults when path is None."""
    if path is None:
        cfg = Config()
        cfg.validate()
        return cfg
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    flat: dict = {}
    for section in ("capture", "detection", "response"):
        flat.update(data.get(section, {}))
    flat.update({k: v for k, v in data.items() if not isinstance(v, dict)})
    known = set(Config.__dataclass_fields__)
    unknown = set(flat) - known
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    cfg = Config(**flat)
    cfg.validate()
    return cfg
