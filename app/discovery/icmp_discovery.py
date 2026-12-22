import ipaddress
import logging
import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger("NetScope.discovery.icmp")

_TTL_PATTERN = re.compile(r"\bttl[=:]\s*(\d+)", re.IGNORECASE)
_RTT_PATTERN = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)


class ICMPDiscovery:
    """Check host availability using ICMP Echo requests and parse RTT/TTL telemetry."""

    def __init__(self, timeout: float = 1.0, max_workers: int = 25):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 5:
            raise ValueError("Timeout must be between 0 and 5 seconds.")
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= 100:
            raise ValueError("Workers must be between 1 and 100.")
        self.timeout = float(timeout)
        self.max_workers = max_workers

    @staticmethod
    def _parse_telemetry(output: str) -> tuple[float | None, int | None]:
        rtt_ms = None
        ttl = None

        ttl_match = _TTL_PATTERN.search(output or "")
        if ttl_match:
            ttl = int(ttl_match.group(1))

        rtt_match = _RTT_PATTERN.search(output or "")
        if rtt_match:
            rtt_ms = round(float(rtt_match.group(1)), 2)

        return rtt_ms, ttl

    def check_host(self, ip: str) -> dict:
        address = str(ipaddress.ip_address(ip))

        if platform.system().lower() == "windows":
            command = [
                "ping",
                "-n",
                "1",
                "-w",
                str(int(self.timeout * 1000)),
                address,
            ]
        else:
            command = [
                "ping",
                "-n",
                "-c",
                "1",
                "-W",
                str(max(1, int(self.timeout))),
                address,
            ]

        alive = False
        rtt_ms = None
        ttl = None

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout + 2,
                check=False,
            )
            alive = result.returncode == 0
            if alive:
                rtt_ms, ttl = self._parse_telemetry(result.stdout)
        except (subprocess.TimeoutExpired, OSError):
            alive = False

        return {
            "ip": address,
            "mac": None,
            "vendor": None,
            "method": "ICMP",
            "status": "UP" if alive else "NO_RESPONSE",
            "rtt_ms": rtt_ms,
            "ttl": ttl,
        }

    def scan_hosts(self, ips: list[str]) -> list[dict]:
        """Concurrently ping a list of IPv4 addresses and return all entries."""
        if not ips:
            return []

        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(ips))) as executor:
            futures = {executor.submit(self.check_host, ip): ip for ip in ips}
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
        return results
