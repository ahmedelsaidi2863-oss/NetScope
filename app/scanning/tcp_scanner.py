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

logger = logging.getLogger("NetScope.scanning.tcp")


class TCPScanner:
    """
    Custom TCP Port Scanner.

    Supports both unprivileged TCP Connect scanning (Python sockets)
    and privileged TCP SYN half-open scanning (Scapy raw packets on Linux/root).
    Only scans targets inside the authorized scope.
    """

    SUPPORTED_MODES = {"CONNECT", "SYN"}

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
        scan_mode: str = "CONNECT",
    ):
        validate_scanner_params(timeout, max_workers)

        mode = scan_mode.upper() if isinstance(scan_mode, str) else ""
        if mode not in self.SUPPORTED_MODES:
            raise ValueError("Scan mode must be CONNECT or SYN.")

        self.timeout = float(timeout)
        self.max_workers = max_workers
        self.scan_mode = mode

    def _validate_target(self, target: str) -> str:
        return validate_target(target)

    def _scan_port_connect(self, target: str, port: int) -> dict:
        """Perform one TCP Connect attempt using Python sockets."""
        result = {
            "ip": target,
            "port": port,
            "protocol": "TCP",
            "state": "FILTERED",
            "service": identify_service(port, "TCP"),
            "scan_mode": "CONNECT",
            "latency_ms": None,
        }

        started = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                connection_result = sock.connect_ex((target, port))
                elapsed = round((time.perf_counter() - started) * 1000, 2)
                result["latency_ms"] = elapsed

                if connection_result == 0:
                    result["state"] = "OPEN"
                elif connection_result in {errno.ECONNREFUSED, 111, 10061}:
                    result["state"] = "CLOSED"
                elif connection_result in {
                    errno.EHOSTUNREACH,
                    errno.ENETUNREACH,
                    113,
                    10065,
                }:
                    result["state"] = "FILTERED"
        except socket.timeout:
            result["state"] = "FILTERED"
        except OSError as error:
            if error.errno in {errno.ECONNREFUSED, 111, 10061}:
                result["state"] = "CLOSED"
            else:
                logger.debug("TCP scan error on %s:%d: %s", target, port, error)

        return result

    def _scan_port_syn(self, target: str, port: int) -> dict:
        """Perform one TCP SYN half-open probe via Scapy (requires root/raw socket)."""
        from scapy.all import ICMP, IP, RandShort, TCP, send, sr1

        result = {
            "ip": target,
            "port": port,
            "protocol": "TCP",
            "state": "FILTERED",
            "service": identify_service(port, "TCP"),
            "scan_mode": "SYN",
            "latency_ms": None,
        }

        src_port = int(RandShort())
        syn_pkt = IP(dst=target) / TCP(sport=src_port, dport=port, flags="S")

        started = time.perf_counter()
        response = sr1(syn_pkt, timeout=self.timeout, verbose=False)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)

        if response is None:
            result["state"] = "FILTERED"
        elif response.haslayer(TCP):
            flags = int(response.getlayer(TCP).flags)
            # SYN+ACK (0x12) => OPEN; send RST to avoid leaving half-open connection
            if (flags & 0x12) == 0x12:
                result["state"] = "OPEN"
                rst_pkt = IP(dst=target) / TCP(
                    sport=src_port,
                    dport=port,
                    flags="R",
                    seq=response.getlayer(TCP).ack,
                )
                send(rst_pkt, verbose=False)
            elif flags & 0x04:  # RST
                result["state"] = "CLOSED"
        elif response.haslayer(ICMP):
            icmp_layer = response.getlayer(ICMP)
            if int(icmp_layer.type) == 3 and int(icmp_layer.code) in {1, 2, 3, 9, 10, 13}:
                result["state"] = "FILTERED"

        return result

    def _scan_port(self, target: str, port: int) -> dict:
        if self.scan_mode == "SYN":
            try:
                return self._scan_port_syn(target, port)
            except PermissionError:
                logger.warning("Insufficient privileges for SYN scan; falling back to CONNECT.")
                return self._scan_port_connect(target, port)
            except OSError as error:
                logger.warning("SYN scan unavailable (%s); falling back to CONNECT.", error)
                return self._scan_port_connect(target, port)
        return self._scan_port_connect(target, port)

    def scan(
        self,
        target: str,
        ports: list[int],
    ) -> list[dict]:
        """Scan a validated IPv4 target using the configured TCP mode."""
        target = self._validate_target(target)
        validated_ports = validate_ports(ports)

        if len(validated_ports) > MAX_PORTS_PER_SCAN:
            raise ValueError(f"Maximum {MAX_PORTS_PER_SCAN} ports per scan.")

        logger.info(
            "TCP (%s) scan started: %s (%d ports)",
            self.scan_mode,
            target,
            len(validated_ports),
        )

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._scan_port, target, port): port
                for port in validated_ports
            }
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: item["port"])

        logger.info(
            "TCP scan completed: %s (%d ports)",
            target,
            len(results),
        )
        return results
