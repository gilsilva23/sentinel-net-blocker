# sentinel-net-blocker

Automated intrusion detection daemon: Scapy packet inspection for port
scans, SYN floods, and SSH brute force, with a dynamic nftables blocklist
and TTL bans that expire cleanly.

**Safety first:** dry-run is the default. Nothing touches your firewall
unless you explicitly pass `--apply`. Allowlisted networks and
private/loopback addresses are never banned by default.

## Architecture

```
            ┌────────────┐   PacketEvent   ┌──────────────────┐
 packets ──▶│  capture   │────────────────▶│ detection engine │──┐
 (Scapy)    │  (adapter) │                 │ (pure, testable) │  │ Alert
            └────────────┘                 └──────────────────┘  ▼
                                                     ┌────────────────┐
                                                     │  nftables      │
                                                     │  blocklist set │
                                                     │  (TTL timeout) │
                                                     └────────────────┘
```

- `src/sentinel/capture.py` — Scapy adapters: live sniffing, offline pcap
  reading, and synthetic demo traffic. Scapy is imported lazily.
- `src/sentinel/detectors.py` — sliding-window detection engine over
  normalized `PacketEvent` objects. No capture library, no root, no
  wall-clock dependency: fully unit-testable with synthetic packets.
- `src/sentinel/blocker.py` — nftables response with IP validation,
  allowlist, private-range protection, and shell-free command execution.
- `src/sentinel/cli.py` — entry point; structured JSON logging (one
  object per line) for journald/SIEM ingestion.

## Detection logic

All detectors use a sliding window (default 60 s) per source address,
with a per-detector cooldown (default 300 s) so one incident produces one
alert and at most one ban action.

| Detector | Signal | Default threshold |
|---|---|---|
| `port_scan` | Distinct destination ports from one source | ≥ 15 ports / window |
| `syn_flood` | SYN-only packets (no ACK) from one source | ≥ 100 / window |
| `ssh_bruteforce` | SYN-only attempts to the SSH port | ≥ 8 / window |

## Quick start (safe, no root, no firewall changes)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Synthetic demo traffic (TEST-NET addresses) — dry-run output:
PYTHONPATH=src python -m sentinel --demo

# Analyze a capture file offline:
PYTHONPATH=src python -m sentinel --pcap capture.pcap
```

## Live mode

```bash
cp config.example.toml config.toml   # set interface, thresholds, allowlist
# Dry-run on a live interface (needs CAP_NET_RAW or root):
PYTHONPATH=src python -m sentinel --config config.toml
# Actually ban offenders (needs CAP_NET_ADMIN too):
PYTHONPATH=src python -m sentinel --config config.toml --apply
```

Before using `--apply`, load the example ruleset in
`deploy/nftables-sentinel.conf.example` (merge it into your existing
nftables config — do not blindly replace a production firewall). Bans are
added as timeout elements:

```
nft add element inet sentinel blocklist { 203.0.113.9 timeout 3600s }
```

so every ban expires automatically after `ban_ttl_seconds`. A hardened
systemd unit example is in `deploy/sentinel-net-blocker.service`
(dedicated user, `CAP_NET_RAW`/`CAP_NET_ADMIN` only, sandboxing options).

## Configuration

See `config.example.toml`: interface, window, per-detector thresholds,
SSH port, alert cooldown, ban TTL, nftables table/set names, allowlist
networks, and `ban_private` (lab-only opt-in; keep `false` in production).

## Safe lab testing

Test only against systems you own and control, on an isolated lab network:

1. Run the daemon in dry-run mode on the lab host.
2. From a second lab VM you own, generate a scan against the lab host
   (for example `nmap -sS <lab-host>`), then check the JSON alert output.
3. Repeat with `--apply` in the lab and verify with
   `nft list set inet sentinel blocklist` that the lab source appears
   with a timeout, and that it disappears after the TTL.

Never scan or block third parties. The `--demo` mode and unit tests use
only synthetic traffic and RFC 5737 TEST-NET addresses.

## Tuning and false positives

- **NAT / shared egress:** many users behind one address can look like a
  scan or brute force. Allowlist known NAT/VPN egress, or raise thresholds.
- **Monitoring and vulnerability scanners:** allowlist your own scanners.
- **Busy servers:** legitimate connection churn can trip `syn_flood`;
  raise `syn_flood_count` or lengthen the window, and watch dry-run
  output for a baseline period before enabling `--apply`.
- **Slow scans:** a scan slower than the window evades `port_scan`;
  lengthen `window_seconds` if that matters more than memory/state.
- Start in dry-run, review alerts, tune, then enable `--apply` with a
  modest TTL. Bans are temporary by design — a false positive self-heals.

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
ruff check src tests
pytest -q
```

CI (GitHub Actions) runs lint, tests, and the demo smoke test on
Python 3.11 and 3.12. Dependabot keeps pip and Actions dependencies
current.

## Limitations

- IPv4-focused nftables set in the example ruleset (detection itself is
  address-family agnostic).
- SYN-flood detection counts SYN-only packets from one source; it is a
  lightweight signal, not a replacement for SYN cookies or upstream
  DDoS mitigation.
- Single-host daemon; for fleet-wide correlation, ship the JSON logs to
  your SIEM.

## Author

Gil Silva — Cloud Security Engineer, Cybersecurity Consultant.
Network Engineering certification (Montgomery College).
