"""sentinel-net-blocker: intrusion detection with nftables TTL bans."""

from .blocker import NftBlocker
from .config import Config, load_config
from .detectors import DetectionEngine
from .models import Alert, PacketEvent

__all__ = [
    "Alert",
    "Config",
    "DetectionEngine",
    "NftBlocker",
    "PacketEvent",
    "load_config",
]
__version__ = "0.1.0"
