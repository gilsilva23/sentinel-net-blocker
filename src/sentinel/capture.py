"""Packet capture adapters (Scapy) and synthetic traffic for demos/tests.

Scapy is imported lazily so the detection engine and unit tests run
without it (and without root). Live capture needs CAP_NET_RAW (or root);
reading a pcap file does not.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from .models import PacketEvent


def packet_to_event(pkt) -> PacketEvent | None:
    """Convert a Scapy packet to a PacketEvent, or None if not TCP/UDP+IP."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return None
    tcp = pkt.getlayer(TCP)
    udp = pkt.getlayer(UDP)
    if tcp is not None:
        return PacketEvent(
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            timestamp=float(pkt.time),
            protocol="tcp",
            tcp_flags=str(tcp.flags),
        )
    if udp is not None:
        return PacketEvent(
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            timestamp=float(pkt.time),
            protocol="udp",
        )
    return None


def sniff_live(interface: str, on_event: Callable[[PacketEvent], None]) -> None:
    """Capture live traffic on ``interface`` (requires CAP_NET_RAW/root)."""
    from scapy.all import sniff

    def _handle(pkt) -> None:
        event = packet_to_event(pkt)
        if event is not None:
            on_event(event)

    sniff(iface=interface, prn=_handle, store=False)


def read_pcap(path: str) -> Iterable[PacketEvent]:
    """Yield events from a pcap file (offline analysis, no privileges)."""
    from scapy.all import PcapReader

    with PcapReader(path) as reader:
        for pkt in reader:
            event = packet_to_event(pkt)
            if event is not None:
                yield event


def demo_events(start: float = 0.0) -> list[PacketEvent]:
    """Synthetic traffic exercising all three detectors (TEST-NET IPs)."""
    events: list[PacketEvent] = []
    t = start
    # Port scan: 20 distinct ports from one source.
    for port in range(20, 40):
        events.append(
            PacketEvent("203.0.113.10", port, t, tcp_flags="S")
        )
        t += 0.1
    # SSH brute force: repeated attempts to port 22.
    for _ in range(10):
        events.append(PacketEvent("203.0.113.11", 22, t, tcp_flags="S"))
        t += 0.5
    # SYN flood: many SYN-only packets to one service.
    for _ in range(120):
        events.append(PacketEvent("203.0.113.12", 443, t, tcp_flags="S"))
        t += 0.01
    # Benign traffic that should not alert.
    events.append(PacketEvent("198.51.100.5", 443, t, tcp_flags="S"))
    events.append(PacketEvent("198.51.100.5", 443, t + 0.1, tcp_flags="SA"))
    return events
