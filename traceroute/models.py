from dataclasses import dataclass
from typing import Literal

ProtocolType = Literal["tcp", "udp", "icmp"]
IpVersion = Literal[4, 6]


@dataclass(frozen=True, slots=True)
class TracerouteConfig:
    target_ip: str
    protocol: ProtocolType
    timeout: float
    port: int | None
    max_hops: int
    show_as: bool
    ip_version: IpVersion


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ip: str
    rtt_ms: float
    reached_destination: bool
