import ipaddress
import json
import logging
import os
import platform
import shutil
import subprocess
import sys

from app.config.settings import BASE_DIR
from app.core.scope import (
    validate_network,
    ScopeValidationError,
)
from app.discovery.hostname_resolver import resolve_hostname
from app.discovery.icmp_discovery import ICMPDiscovery
from app.discovery.tcp_ping_discovery import TCPPingDiscovery
from app.utils.oui_lookup import lookup_vendor

logger = logging.getLogger("NetScope.discovery.manager")


class DiscoveryManager:
    """Coordinate multi-layer host discovery across ARP, ICMP, and TCP probes."""

    SUPPORTED_METHODS = {"ARP", "ICMP", "TCP_PING", "AUTO"}

    def __init__(self, timeout: float = 1.0, max_workers: int = 25):
        self.icmp_engine = ICMPDiscovery(timeout=min(timeout, 5.0), max_workers=max_workers)
        self.tcp_ping_engine = TCPPingDiscovery(timeout=min(timeout, 5.0), max_workers=max_workers)
        self.project_dir = BASE_DIR
        self.arp_helper = BASE_DIR / "tools" / "arp_helper.py"

    def _run_arp_helper(
        self,
        network: str,
        interface: str | None = None,
    ) -> list[dict]:
        if platform.system().lower() != "linux":
            raise RuntimeError("ARP discovery currently supports Linux only.")

        # If already running as root (e.g. `sudo python main.py`), run in-process directly.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            from app.discovery.arp_discovery import ARPDiscovery

            logger.info("Running in-process ARP discovery with root privileges.")
            return ARPDiscovery().scan(network, interface=interface, timeout=2.0)

        if not self.arp_helper.is_file():
            raise RuntimeError(f"ARP helper not found: {self.arp_helper}")

        pkexec_path = shutil.which("pkexec")
        sudo_path = shutil.which("sudo")

        if pkexec_path:
            command = [pkexec_path, sys.executable, str(self.arp_helper), network]
        elif sudo_path:
            command = [sudo_path, "-n", sys.executable, str(self.arp_helper), network]
        else:
            raise RuntimeError("Neither pkexec nor sudo was found for ARP discovery.")

        if interface:
            command.append(interface)

        logger.info("Starting privileged ARP discovery via %s.", command[0])

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("ARP discovery timed out.") from error
        except OSError as error:
            raise RuntimeError(f"Could not start ARP helper: {error}") from error

        if process.returncode != 0:
            error_message = process.stderr.strip() or "ARP helper failed or was cancelled."
            raise RuntimeError(error_message)

        try:
            results = json.loads(process.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError("ARP helper returned invalid JSON.") from error

        if not isinstance(results, list):
            raise RuntimeError("ARP helper returned an unexpected result.")

        return results

    @staticmethod
    def _target_ip_list(parsed: ipaddress.IPv4Network) -> list[str]:
        if parsed.prefixlen >= 31:
            return [str(addr) for addr in parsed]
        return [str(addr) for addr in parsed.hosts()]

    def discover(
        self,
        network: str,
        method: str = "AUTO",
        interface: str | None = None,
    ) -> list[dict]:
        try:
            parsed = validate_network(network)
        except ScopeValidationError as error:
            raise ValueError(str(error)) from error

        method = method.upper()
        if method not in self.SUPPORTED_METHODS:
            raise ValueError("Method must be ARP, ICMP, TCP_PING, or AUTO.")

        logger.info("Discovery started: %s (%s)", parsed, method)

        results: dict[str, dict] = {}
        target_ips = self._target_ip_list(parsed)

        # 1. Layer-2 ARP Discovery
        if method in {"ARP", "AUTO"}:
            try:
                arp_results = self._run_arp_helper(str(parsed), interface=interface)
                for host in arp_results:
                    if not isinstance(host, dict) or "ip" not in host:
                        continue
                    entry = host.copy()
                    if entry.get("mac") and not entry.get("vendor"):
                        entry["vendor"] = lookup_vendor(entry["mac"])
                    results[entry["ip"]] = entry
            except RuntimeError as error:
                if method == "ARP":
                    raise
                logger.warning("ARP discovery skipped in AUTO mode: %s", error)

        # 2. Layer-3 Concurrent ICMP Echo Discovery
        if method in {"ICMP", "AUTO"}:
            remaining_ips = [ip for ip in target_ips if ip not in results]
            for host in self.icmp_engine.scan_hosts(remaining_ips):
                if host["status"] == "UP":
                    results[host["ip"]] = host

        # 3. Layer-4 TCP Ping Fallback (catches ICMP-filtered hosts)
        if method in {"TCP_PING", "AUTO"}:
            remaining_ips = [ip for ip in target_ips if ip not in results]
            for host in self.tcp_ping_engine.scan_hosts(remaining_ips):
                if host["status"] == "UP":
                    results[host["ip"]] = host

        # 4. Reverse Hostname Resolution & Telemetry Normalization
        final_results: list[dict] = []
        for ip in sorted(results, key=ipaddress.ip_address):
            host = results[ip].copy()
            host.setdefault("mac", None)
            host.setdefault("vendor", lookup_vendor(host.get("mac")))
            host.setdefault("rtt_ms", None)
            host.setdefault("ttl", None)
            host["hostname"] = resolve_hostname(ip)
            final_results.append(host)

        logger.info("Discovery finished: %d active hosts", len(final_results))
        return final_results
