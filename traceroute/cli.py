import argparse
import ipaddress
import sys
import threading
from collections.abc import Sequence

from .models import ProbeResult, TracerouteConfig
from .prober import ScapyProber
from .whois import WhoisClient

DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_HOPS = 30


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traceroute", description="Custom traceroute utility"
    )
    parser.add_argument(
        "-t",
        dest="timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Response timeout in seconds",
    )
    parser.add_argument(
        "-p",
        dest="port",
        type=int,
        default=None,
        help="Destination port for TCP or UDP",
    )
    parser.add_argument(
        "-n",
        dest="max_hops",
        type=int,
        default=DEFAULT_MAX_HOPS,
        help="Maximum number of hops",
    )
    parser.add_argument(
        "-v", dest="show_as", action="store_true", help="Show AS number via Whois"
    )
    parser.add_argument("ip_address", help="Target IPv4 or IPv6 address")
    parser.add_argument(
        "protocol", choices=("tcp", "udp", "icmp"), help="Probe protocol"
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> TracerouteConfig:
    args = build_parser().parse_args(argv)
    ip_obj = ipaddress.ip_address(args.ip_address)
    if args.timeout <= 0:
        raise ValueError("Timeout (-t) must be positive.")
    if args.max_hops <= 0:
        raise ValueError("Max hops (-n) must be positive.")
    if args.port is not None and not (1 <= args.port <= 65535):
        raise ValueError("Port (-p) must be between 1 and 65535.")
    ip_version = ip_obj.version
    protocol = args.protocol
    return TracerouteConfig(
        target_ip=str(ip_obj),
        protocol=protocol,
        timeout=args.timeout,
        port=args.port,
        max_hops=args.max_hops,
        show_as=bool(args.show_as),
        ip_version=ip_version,
    )


def format_hop_line(
    hop: int,
    result: ProbeResult | None,
    as_number: str | None = None,
    show_as: bool = False,
) -> str:
    if result is None:
        return f"{hop} *"
    base = f"{hop} {result.ip} {result.rtt_ms:.2f}ms"
    if not show_as:
        return base
    return f"{base} {as_number if as_number is not None else '-'}"


def run_traceroute(
    config: TracerouteConfig,
    prober: ScapyProber,
    whois_client: WhoisClient | None = None,
) -> int:
    for hop in range(1, config.max_hops + 1):
        result = prober.probe(hop)
        as_number = (
            whois_client.get_as(result.ip) if (result and whois_client) else None
        )
        print(
            format_hop_line(hop, result, as_number=as_number, show_as=config.show_as),
            flush=True,
        )
        if result is not None and result.reached_destination:
            break
    return 0


def _run_in_daemon(
    config: TracerouteConfig,
    prober: ScapyProber,
    whois_client: WhoisClient | None,
) -> int:
    error: list[PermissionError] = []
    result_code = [0]

    def worker() -> None:
        try:
            result_code[0] = run_traceroute(config, prober, whois_client)
        except PermissionError as exc:
            error.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    while thread.is_alive():
        thread.join(timeout=0.2)
    if error:
        raise error[0]
    return result_code[0]


def main(argv: Sequence[str] | None = None) -> int:
    try:
        config = parse_args(argv)
        prober = ScapyProber(config)
        whois_client = WhoisClient() if config.show_as else None
        return _run_in_daemon(config, prober, whois_client)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except PermissionError:
        print(
            "Error: raw socket permissions required",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        return 130
