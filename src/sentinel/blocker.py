"""nftables response: add offending IPs to a timeout blocklist set.

Safety model
------------
- Dry-run by default: commands are logged, never executed, unless the
  operator explicitly passes ``--apply`` (``apply=True`` here).
- Every address is validated with :mod:`ipaddress` before use.
- Commands are argument lists passed to ``subprocess`` without a shell,
  so no value can inject extra commands.
- Allowlisted networks are never banned.
- Private, loopback, link-local, multicast, and reserved addresses are
  never banned unless ``ban_private`` is explicitly enabled in config
  (useful only in an isolated lab).
"""

from __future__ import annotations

import ipaddress
import subprocess
from collections.abc import Callable

from .config import Config

Runner = Callable[[list[str]], "subprocess.CompletedProcess"]


def _default_runner(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False)


class NftBlocker:
    def __init__(
        self,
        config: Config | None = None,
        apply: bool = False,
        runner: Runner | None = None,
    ) -> None:
        self.config = config or Config()
        self.apply = apply
        self._runner = runner or _default_runner
        self._allowlist = self.config.allowlist_networks()

    def ban_reason_blocked(self, ip: str) -> str | None:
        """Return why ``ip`` must not be banned, or None if bannable."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "invalid IP address"
        for net in self._allowlist:
            if addr.version == net.version and addr in net:
                return "allowlisted"
        # Explicit private ranges (RFC 1918 + ULA). Note: ipaddress's
        # is_private also covers documentation ranges (TEST-NET), which
        # we deliberately leave bannable so demos/tests with synthetic
        # addresses exercise the real ban path.
        private_nets = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("fc00::/7"),
        )
        is_private = any(
            addr.version == net.version and addr in net
            for net in private_nets
        )
        if not self.config.ban_private and (
            is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return "non-public address (ban_private is off)"
        return None

    def ban_command(self, ip: str) -> list[str]:
        """Build the nft argv for adding ``ip`` with a TTL timeout."""
        addr = ipaddress.ip_address(ip)  # validate; raises on bad input
        return [
            "nft",
            "add",
            "element",
            "inet",
            self.config.nft_table,
            self.config.nft_set,
            "{",
            f"{addr} timeout {self.config.ban_ttl_seconds}s",
            "}",
        ]

    def ban(self, ip: str) -> dict:
        """Ban ``ip`` (or simulate it in dry-run). Returns a result dict."""
        blocked = self.ban_reason_blocked(ip)
        if blocked:
            return {"ip": ip, "action": "skipped", "reason": blocked}
        argv = self.ban_command(ip)
        if not self.apply:
            return {"ip": ip, "action": "dry-run", "command": argv}
        result = self._runner(argv)
        return {
            "ip": ip,
            "action": "applied" if result.returncode == 0 else "failed",
            "command": argv,
            "returncode": result.returncode,
            "stderr": (result.stderr or "").strip(),
        }
