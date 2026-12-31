"""Sliding-window detection engine.

Pure logic over :class:`PacketEvent` objects: no capture library, no root,
and no wall-clock dependency, so every detector is unit-testable with
synthetic packets.
"""

from __future__ import annotations

from collections import defaultdict, deque

from .config import Config
from .models import Alert, PacketEvent


class DetectionEngine:
    """Stateful per-source detectors over a sliding time window.

    Detectors
    ---------
    port_scan
        One source touches >= ``port_scan_distinct_ports`` distinct
        destination ports inside the window (sequential or scattered).
    syn_flood
        One source sends >= ``syn_flood_count`` SYN-only packets inside
        the window (connection attempts that never complete a handshake
        from this vantage point).
    ssh_bruteforce
        One source makes >= ``ssh_bruteforce_count`` SYN-only connection
        attempts to the SSH port inside the window.

    After a detector fires for a source it is suppressed for
    ``alert_cooldown_seconds`` so one incident produces one alert (and at
    most one ban action) instead of a stream of duplicates.
    """

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()
        # src_ip -> deque[(timestamp, dst_port, is_syn_only)]
        self._events: dict[str, deque] = defaultdict(deque)
        # (src_ip, detector) -> last alert timestamp
        self._last_alert: dict[tuple[str, str], float] = {}

    def process(self, event: PacketEvent) -> list[Alert]:
        cfg = self.config
        now = event.timestamp
        history = self._events[event.src_ip]
        history.append((now, event.dst_port, event.is_syn_only))
        cutoff = now - cfg.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        alerts: list[Alert] = []
        distinct_ports = {port for _, port, _ in history}
        syn_only = sum(1 for _, _, syn in history if syn)
        ssh_attempts = sum(
            1 for _, port, syn in history if syn and port == cfg.ssh_port
        )

        if len(distinct_ports) >= cfg.port_scan_distinct_ports:
            alerts.append(
                self._maybe_alert(
                    "port_scan",
                    event,
                    f"{len(distinct_ports)} distinct destination ports "
                    f"in {cfg.window_seconds:.0f}s",
                    {"distinct_ports": sorted(distinct_ports)},
                )
            )
        if syn_only >= cfg.syn_flood_count:
            alerts.append(
                self._maybe_alert(
                    "syn_flood",
                    event,
                    f"{syn_only} SYN-only packets in "
                    f"{cfg.window_seconds:.0f}s",
                    {"syn_only_count": syn_only},
                )
            )
        if ssh_attempts >= cfg.ssh_bruteforce_count:
            alerts.append(
                self._maybe_alert(
                    "ssh_bruteforce",
                    event,
                    f"{ssh_attempts} SSH connection attempts in "
                    f"{cfg.window_seconds:.0f}s",
                    {"ssh_attempts": ssh_attempts, "ssh_port": cfg.ssh_port},
                )
            )
        return [a for a in alerts if a is not None]

    def _maybe_alert(
        self, detector: str, event: PacketEvent, detail: str, evidence: dict
    ) -> Alert | None:
        key = (event.src_ip, detector)
        last = self._last_alert.get(key)
        if last is not None and (
            event.timestamp - last < self.config.alert_cooldown_seconds
        ):
            return None
        self._last_alert[key] = event.timestamp
        return Alert(
            detector=detector,
            src_ip=event.src_ip,
            timestamp=event.timestamp,
            detail=detail,
            evidence=evidence,
        )
