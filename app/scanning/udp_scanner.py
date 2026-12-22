import errno
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.config.settings import (
    DEFAULT_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    MAX_PORTS_PER_SCAN,
)
from app.core.scope import validate_scanner_params, validate_target
from app.scanning.port_validator import validate_ports
from app.scanning.service_fingerprints import identify_service

logger = logging.getLogger("NetScope.scanning.udp")

# Protocol-specific UDP probe payloads so real UDP services respond cleanly.
UDP_PROBES: dict[int, bytes] = {
    # DNS query for version.bind (CHAOS TXT)
    53: (
        b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07version\x04bind\x00\x00\x10\x00\x03"
    ),
    # TFTP Read Request (RRQ)
    69: b"\x00\x01netscope_probe\x00octet\x00",
    # ONC-RPC / Portmapper (program 100000, vers 2, NULL procedure)
    111: (
        b"\x12\x34\x56\x78\x00\x00\x00\x00\x00\x00\x00\x02"
        b"\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00"
    ),
    # NTP v3 client mode-3 request (48 bytes)
    123: b"\x1b" + b"\x00" * 47,
    # NetBIOS Name Service (NBSTAT wildcard '*')
    137: (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    ),
    # SNMPv1 community 'public' GetRequest sysDescr.0 (1.3.6.1.2.1.1.1.0)
    161: (
        b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04"
        b"\x11\x22\x33\x44\x02\x01\x00\x02\x01\x00\x30\x0b"
        b"\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    ),
    # SSDP M-SEARCH
    1900: (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    ),
    # mDNS query for _services._dns-sd._udp.local
    5353: (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    ),
}

_CLOSED_ERRNOS = {errno.ECONNREFUSED, 111, 10054, 10061}


class UDPScanner:
    """
    Custom Protocol-Aware UDP Scanner.

    Uses Python UDP sockets with protocol-specific probes (DNS, NTP, SNMP,
    RPCbind, NetBIOS, TFTP, SSDP, mDNS) instead of external scanning tools.
    Only scans targets inside the authorized scope.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
    ):
        validate_scanner_params(timeout, max_workers)
        self.timeout = float(timeout)
        self.max_workers = max_workers

    def _validate_target(self, target: str) -> str:
        return validate_target(target)

    @staticmethod
    def _decode_response(data: bytes) -> str:
        text = data.decode("utf-8", errors="replace")
        cleaned = "".join(ch for ch in text if ch.isprintable() or ch in " \t").strip()
        if cleaned:
            return cleaned[:200]
        return f"<{len(data)} bytes binary UDP response>"

    def _scan_port(self, target: str, port: int) -> dict:
        """Send a protocol-aware UDP probe and classify the response."""
        result = {
            "ip": target,
            "port": port,
            "protocol": "UDP",
            "state": "OPEN|FILTERED",
            "service": identify_service(port, "UDP"),
            "banner": None,
            "latency_ms": None,
        }

        payload = UDP_PROBES.get(port, b"\x00\x00NetScope UDP probe\r\n")
        started = time.perf_counter()

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((target, port))
                sock.send(payload)

                try:
                    data = sock.recv(2048)
                    result["state"] = "OPEN"
                    result["banner"] = self._decode_response(data)
                    result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
                except socket.timeout:
                    # Single retry to guard against UDP packet drop
                    sock.send(payload)
                    try:
                        data = sock.recv(2048)
                        result["state"] = "OPEN"
                        result["banner"] = self._decode_response(data)
                        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
                    except socket.timeout:
                        result["state"] = "OPEN|FILTERED"
        except (ConnectionRefusedError, ConnectionResetError):
            result["state"] = "CLOSED"
            result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        except OSError as error:
            if error.errno in _CLOSED_ERRNOS:
                result["state"] = "CLOSED"
                result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
            else:
                logger.debug("UDP scan error on %s:%d: %s", target, port, error)

        return result

    def scan(
        self,
        target: str,
        ports: list[int],
    ) -> list[dict]:
        """Scan a validated IPv4 target using protocol-aware UDP sockets."""
        target = self._validate_target(target)
        validated_ports = validate_ports(ports)

        if len(validated_ports) > MAX_PORTS_PER_SCAN:
            raise ValueError(f"Maximum {MAX_PORTS_PER_SCAN} ports per scan.")

        logger.info("UDP scan started: %s (%d ports)", target, len(validated_ports))

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._scan_port, target, port): port
                for port in validated_ports
            }
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: item["port"])

        logger.info("UDP scan completed: %s (%d ports)", target, len(results))
        return results
