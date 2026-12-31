"""Core data types shared by capture, detection, and response."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PacketEvent:
    """A normalized packet observation, independent of the capture library.

    ``tcp_flags`` uses single-letter flags (S=SYN, A=ACK, F=FIN, R=RST,
    P=PSH, U=URG). ``timestamp`` is seconds since the epoch (or any
    monotonic clock in tests).
    """

    src_ip: str
    dst_port: int
    timestamp: float
    protocol: str = "tcp"
    tcp_flags: str = ""
    dst_ip: str = ""
    src_port: int = 0

    @property
    def is_syn_only(self) -> bool:
        """True for a connection-opening SYN with no ACK (new attempt)."""
        return "S" in self.tcp_flags and "A" not in self.tcp_flags


@dataclass(frozen=True)
class Alert:
    """A detector finding for one source address."""

    detector: str
    src_ip: str
    timestamp: float
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "src_ip": self.src_ip,
            "timestamp": self.timestamp,
            "detail": self.detail,
            "evidence": self.evidence,
        }
