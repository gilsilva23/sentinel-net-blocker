from sentinel.capture import demo_events
from sentinel.config import Config
from sentinel.detectors import DetectionEngine
from sentinel.models import PacketEvent


def run(events, config=None):
    engine = DetectionEngine(config or Config())
    alerts = []
    for event in events:
        alerts.extend(engine.process(event))
    return alerts


def test_port_scan_detected():
    events = [
        PacketEvent("203.0.113.1", port, float(i), tcp_flags="S")
        for i, port in enumerate(range(1000, 1020))
    ]
    alerts = run(events)
    assert [a.detector for a in alerts] == ["port_scan"]
    assert alerts[0].src_ip == "203.0.113.1"


def test_normal_traffic_no_alert():
    events = [
        PacketEvent("198.51.100.1", 443, float(i), tcp_flags="S")
        for i in range(5)
    ]
    assert run(events) == []


def test_syn_flood_detected():
    cfg = Config(syn_flood_count=50)
    events = [
        PacketEvent("203.0.113.2", 443, i * 0.01, tcp_flags="S")
        for i in range(60)
    ]
    assert "syn_flood" in [a.detector for a in run(events, cfg)]


def test_ssh_bruteforce_detected():
    events = [
        PacketEvent("203.0.113.3", 22, float(i), tcp_flags="S")
        for i in range(10)
    ]
    assert "ssh_bruteforce" in [a.detector for a in run(events)]


def test_window_expiry_prevents_alert():
    # Same ports, but spread far beyond the 60s window.
    events = [
        PacketEvent("203.0.113.4", port, float(i * 30), tcp_flags="S")
        for i, port in enumerate(range(1000, 1020))
    ]
    assert run(events) == []


def test_cooldown_suppresses_duplicates():
    events = [
        PacketEvent("203.0.113.5", port, float(i), tcp_flags="S")
        for i, port in enumerate(range(1000, 1060))
    ]
    alerts = run(events)
    assert [a.detector for a in alerts].count("port_scan") == 1


def test_demo_events_trigger_all_detectors():
    detectors = {a.detector for a in run(demo_events())}
    assert detectors == {"port_scan", "ssh_bruteforce", "syn_flood"}
