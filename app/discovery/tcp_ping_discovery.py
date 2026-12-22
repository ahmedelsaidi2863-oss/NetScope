import errno
import ipaddress
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger("NetScope.discovery.tcpping")

DEFAULT_PROBE_PORTS = (22, 80, 443, 445, 139, 21)


class TCPPingDiscovery:
    """
    Unprivileged TCP Connect probe host discovery.

    Useful when hosts drop ICMP Echo packets: both a completed TCP handshake
    and an immediate TCP RST (ConnectionRefused) prove that the host is UP.
    """

    def __init__(
        self,
        timeout: float = 0.7,
        max_workers: int = 25,
        probe_ports: tuple[int, ...] = DEFAULT_PROBE_PORTS,
    ):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 5:
            raise ValueError("Timeout must be between 0 and 5 seconds.")
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= 100:
            raise ValueError("Workers must be between 1 and 100.")
        self.timeout = float(timeout)
        self.max_workers = max_workers
        self.probe_ports = probe_ports

    def check_host(self, ip: str) -> dict:
        address = str(ipaddress.ip_address(ip))
        alive = False
        rtt_ms = None

        for port in self.probe_ports:
            started = time.perf_counter()
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(self.timeout)
                    code = sock.connect_ex((address, port))
                    elapsed = round((time.perf_counter() - started) * 1000, 2)

                    if code == 0 or code in {errno.ECONNREFUSED, 111, 10061}:
                        alive = True
                        rtt_ms = elapsed
                        break
            except OSError as error:
                if error.errno in {errno.ECONNREFUSED, 111, 10061}:
                    alive = True
                    rtt_ms = round((time.perf_counter() - started) * 1000, 2)
                    break

        return {
            "ip": address,
            "mac": None,
            "vendor": None,
            "method": "TCP_PING",
            "status": "UP" if alive else "NO_RESPONSE",
            "rtt_ms": rtt_ms,
            "ttl": None,
        }

    def scan_hosts(self, ips: list[str]) -> list[dict]:
        """Concurrently probe multiple IPv4 addresses via TCP Connect pings."""
        if not ips:
            return []

        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(ips))) as executor:
            futures = {executor.submit(self.check_host, ip): ip for ip in ips}
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
        return results
