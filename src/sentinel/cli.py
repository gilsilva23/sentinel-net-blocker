"""Command-line entry point.

Modes: live capture (default), ``--pcap FILE`` offline analysis, and
``--demo`` synthetic traffic. Response is dry-run unless ``--apply``.
All output is structured JSON, one object per line.
"""

from __future__ import annotations

import argparse
import json
import sys

from .blocker import NftBlocker
from .config import load_config
from .detectors import DetectionEngine
from .models import PacketEvent


def log(record: dict) -> None:
    print(json.dumps(record, sort_keys=True), flush=True)


def handle_event(
    event: PacketEvent, engine: DetectionEngine, blocker: NftBlocker
) -> None:
    for alert in engine.process(event):
        result = blocker.ban(alert.src_ip)
        log({"event": "alert", **alert.to_dict(), "response": result})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-net-blocker",
        description="Intrusion detection daemon with nftables TTL bans "
        "(dry-run by default).",
    )
    parser.add_argument("--config", help="Path to config TOML file")
    parser.add_argument("--interface", help="Override capture interface")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually modify nftables rules (default: dry-run, log only)",
    )
    parser.add_argument("--pcap", help="Analyze a pcap file offline")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run synthetic demo traffic (TEST-NET addresses, dry-run safe)",
    )
    args = parser.parse_args(argv)

    config = load_config(args.config)
    if args.interface:
        config.interface = args.interface
    engine = DetectionEngine(config)
    blocker = NftBlocker(config, apply=args.apply)

    log(
        {
            "event": "startup",
            "mode": "demo" if args.demo else "pcap" if args.pcap else "live",
            "interface": config.interface,
            "apply": args.apply,
            "ban_ttl_seconds": config.ban_ttl_seconds,
        }
    )

    if args.demo:
        from .capture import demo_events

        for event in demo_events():
            handle_event(event, engine, blocker)
    elif args.pcap:
        from .capture import read_pcap

        for event in read_pcap(args.pcap):
            handle_event(event, engine, blocker)
    else:
        from .capture import sniff_live

        try:
            sniff_live(
                config.interface,
                lambda e: handle_event(e, engine, blocker),
            )
        except PermissionError:
            log(
                {
                    "event": "error",
                    "detail": "live capture needs CAP_NET_RAW or root",
                }
            )
            return 1
        except KeyboardInterrupt:
            log({"event": "shutdown"})
    return 0


if __name__ == "__main__":
    sys.exit(main())
