import subprocess

import pytest

from sentinel.blocker import NftBlocker
from sentinel.config import Config


def test_dry_run_is_default_and_executes_nothing():
    calls = []
    blocker = NftBlocker(runner=lambda argv: calls.append(argv))
    result = blocker.ban("203.0.113.9")
    assert result["action"] == "dry-run"
    assert calls == []
    assert result["command"][:3] == ["nft", "add", "element"]
    assert "203.0.113.9 timeout 3600s" in result["command"]


def test_apply_executes_argv_without_shell():
    seen = {}

    def runner(argv):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    blocker = NftBlocker(apply=True, runner=runner)
    result = blocker.ban("203.0.113.9")
    assert result["action"] == "applied"
    assert isinstance(seen["argv"], list)


def test_private_and_loopback_never_banned():
    blocker = NftBlocker(apply=True)
    for ip in ("10.0.0.5", "192.168.1.10", "127.0.0.1", "169.254.1.1"):
        assert blocker.ban(ip)["action"] == "skipped"


def test_allowlist_never_banned():
    cfg = Config(allowlist=["203.0.113.0/24"])
    blocker = NftBlocker(cfg, apply=True)
    assert blocker.ban("203.0.113.9")["reason"] == "allowlisted"


def test_invalid_ip_rejected():
    blocker = NftBlocker(apply=True)
    assert blocker.ban("203.0.113.9; rm -rf /")["action"] == "skipped"
    with pytest.raises(ValueError):
        blocker.ban_command("not-an-ip")


def test_ban_private_opt_in_for_lab():
    cfg = Config(ban_private=True)
    blocker = NftBlocker(cfg)
    assert blocker.ban("192.168.1.10")["action"] == "dry-run"
