import os
import time
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
)
from scapy.packet import Packet
from scapy.sendrecv import sr1

from .models import ProbeResult, TracerouteConfig

DEFAULT_TCP_PORT = 80
DEFAULT_UDP_PORT = 33434
BASE_SOURCE_PORT = 40000
ICMP_ECHO_REPLY_TYPE = 0
ICMP_DEST_UNREACH_TYPE = 3


class ScapyProber:
    def __init__(self, config: TracerouteConfig) -> None:
        self._config = config
        self._icmp_id = os.getpid() & 0xFFFF

    def probe(self, ttl: int) -> ProbeResult | None:
        packet = self._build_packet(ttl)
        start = time.perf_counter()
        reply = sr1(packet, timeout=self._config.timeout, verbose=0)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if reply is None:
            return None
        source_ip = self._extract_source_ip(reply)
        reached = self._is_destination_reached(reply, source_ip)
        return ProbeResult(ip=source_ip, rtt_ms=elapsed_ms, reached_destination=reached)

    def _build_packet(self, ttl: int) -> Packet:
        ip_layer = self._build_ip_layer(ttl)
        transport_layer = self._build_transport_layer(ttl)
        return ip_layer / transport_layer

    def _build_ip_layer(self, ttl: int) -> Packet:
        if self._config.ip_version == 6:
            return IPv6(dst=self._config.target_ip, hlim=ttl)
        return IP(dst=self._config.target_ip, ttl=ttl)

    def _build_transport_layer(self, ttl: int) -> Packet:
        sport = BASE_SOURCE_PORT + ttl
        if self._config.protocol == "tcp":
            dport = (
                self._config.port if self._config.port is not None else DEFAULT_TCP_PORT
            )
            return TCP(sport=sport, dport=dport, flags="S", seq=ttl)
        if self._config.protocol == "udp":
            dport = (
                self._config.port if self._config.port is not None else DEFAULT_UDP_PORT
            )
            return UDP(sport=sport, dport=dport)
        if self._config.ip_version == 6:
            return ICMPv6EchoRequest(id=self._icmp_id, seq=ttl)
        return ICMP(id=self._icmp_id, seq=ttl)

    def _extract_source_ip(self, reply: Packet) -> str:
        if reply.haslayer(IPv6):
            layer: Any = reply.getlayer(IPv6)
            return str(layer.src)
        if reply.haslayer(IP):
            layer = reply.getlayer(IP)
            return str(layer.src)
        return "*"

    def _is_destination_reached(self, reply: Packet, source_ip: str) -> bool:
        if source_ip == self._config.target_ip:
            return True
        if reply.haslayer(TCP):
            return True
        if reply.haslayer(ICMP):
            icmp: Any = reply.getlayer(ICMP)
            return int(icmp.type) in (ICMP_ECHO_REPLY_TYPE, ICMP_DEST_UNREACH_TYPE)
        return bool(
            reply.haslayer(ICMPv6EchoReply) or reply.haslayer(ICMPv6DestUnreach)
        )
