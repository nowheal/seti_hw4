import ipaddress
import re
import socket

IANA_WHOIS_HOST = "whois.iana.org"
WHOIS_PORT = 43
RECV_BUFFER_SIZE = 4096

_REFER_RE = re.compile(r"^(?:refer|whois):\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_AS_PATTERNS = (
    re.compile(r"^OriginAS:\s*(?:AS)?(\d+)", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^origin:\s*(?:AS)?(\d+)", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^aut-num:\s*(?:AS)?(\d+)", re.IGNORECASE | re.MULTILINE),
)


class WhoisClient:
    def __init__(self, timeout: float = 5.0) -> None:
        self._timeout = timeout
        self._cache: dict[str, str | None] = {}

    def get_as(self, ip_str: str) -> str | None:
        if not self._is_global_ip(ip_str):
            return None
        if ip_str in self._cache:
            return self._cache[ip_str]
        as_number = self._fetch_as_number(ip_str)
        self._cache[ip_str] = as_number
        return as_number

    def _fetch_as_number(self, ip_str: str) -> str | None:
        try:
            rir_host = self._find_rir_server(ip_str)
            if rir_host is None:
                return None
            query = self._format_query(rir_host, ip_str)
            return self.parse_as_number(self._query_server(rir_host, query))
        except OSError:
            return None

    def _find_rir_server(self, ip_str: str) -> str | None:
        iana_response = self._query_server(IANA_WHOIS_HOST, f"{ip_str}\r\n")
        match = _REFER_RE.search(iana_response)
        return match.group(1).strip() if match else None

    def _query_server(self, host: str, query: str) -> str:
        chunks: list[bytes] = []
        with socket.create_connection(
            (host, WHOIS_PORT), timeout=self._timeout
        ) as sock:
            sock.sendall(query.encode("utf-8"))
            while True:
                data = sock.recv(RECV_BUFFER_SIZE)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")

    @staticmethod
    def _format_query(rir_host: str, ip_str: str) -> str:
        host = rir_host.lower()
        if "arin" in host:
            return f"n + {ip_str}\r\n"
        if "apnic" in host:
            return f"-V Md5.5.7 {ip_str}\r\n"
        return f"{ip_str}\r\n"

    @staticmethod
    def parse_as_number(response: str) -> str | None:
        for pattern in _AS_PATTERNS:
            matches = pattern.findall(response)
            if matches:
                return f"AS{matches[-1]}"
        return None

    @staticmethod
    def _is_global_ip(ip_str: str) -> bool:
        try:
            return ipaddress.ip_address(ip_str).is_global
        except ValueError:
            return False
