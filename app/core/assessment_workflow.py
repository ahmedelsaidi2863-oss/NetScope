"""
NetScope End-to-End Assessment Workflow Orchestrator.

Coordinates Scope Validation, Multi-Layer Host Discovery, TCP/UDP Port Scanning,
Banner Grabbing, Service Enumeration, DNS Gathering, OS Fingerprinting,
Attack Surface Risk Assessment, and SQLite Persistence.
"""

import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone

from app.config.settings import APP_NAME, APP_VERSION, DEFAULT_MAX_WORKERS, DEFAULT_TIMEOUT
from app.core.scope import get_target_summary, validate_network
from app.database.storage import NetScopeDatabase
from app.discovery.discovery_manager import DiscoveryManager
from app.enumeration.service_enumerator import ServiceEnumerator
from app.intelligence.nmap_validator import NmapValidator
from app.intelligence.os_fingerprinter import OSFingerprinter
from app.risk_engine.attack_surface import AttackSurfaceAssessor
from app.scanning.banner_grabber import BannerGrabber
from app.scanning.dns_gatherer import DNSGatherer
from app.scanning.port_validator import parse_port_range
from app.scanning.tcp_scanner import TCPScanner
from app.scanning.udp_scanner import UDPScanner
from app.utils.network_info import collect_environment_info

logger = logging.getLogger("NetScope.workflow")

ProgressCallback = Callable[[int, str, str], None]


class ReconWorkflow:
    """Executes the complete Project 1 network reconnaissance and assessment pipeline."""

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
        db: NetScopeDatabase | None = None,
    ):
        self.timeout = timeout
        self.max_workers = max_workers
        self.db = db or NetScopeDatabase()

    @staticmethod
    def _notify(callback: ProgressCallback | None, pct: int, stage: str, msg: str) -> None:
        if callback is not None:
            callback(pct, stage, msg)

    def run_assessment(
        self,
        target_network: str,
        discovery_method: str = "AUTO",
        tcp_port_spec: str = "standard",
        tcp_mode: str = "CONNECT",
        udp_port_spec: str | None = "udp-common",
        domain: str | None = None,
        interface: str | None = None,
        run_nmap_validation: bool = False,
        save_to_db: bool = True,
        progress_callback: ProgressCallback | None = None,
    ) -> dict:
        started_utc = datetime.now(timezone.utc)
        started_perf = time.perf_counter()
        scan_id = started_utc.strftime("NS_%Y%m%d_%H%M%S")

        # 0. Scope & Environment Setup
        self._notify(progress_callback, 5, "Scope Validation", f"Validating target {target_network}...")
        validated_net = validate_network(target_network)
        scope_summary = get_target_summary(str(validated_net))
        env_info = collect_environment_info()

        tcp_ports = parse_port_range(tcp_port_spec)
        udp_ports = parse_port_range(udp_port_spec) if udp_port_spec else []

        # 1. Host Discovery
        self._notify(progress_callback, 15, "Host Discovery", f"Discovering active hosts in {validated_net} ({discovery_method})...")
        discovery_mgr = DiscoveryManager(timeout=min(self.timeout, 5.0), max_workers=min(self.max_workers, 50))
        discovered_hosts = discovery_mgr.discover(
            str(validated_net),
            method=discovery_method,
            interface=interface,
        )

        # 2. Initialize engines
        tcp_scanner = TCPScanner(timeout=self.timeout, max_workers=self.max_workers, scan_mode=tcp_mode)
        udp_scanner = UDPScanner(timeout=self.timeout, max_workers=self.max_workers)
        banner_grabber = BannerGrabber(timeout=self.timeout, max_workers=min(self.max_workers, 20))
        enumerator = ServiceEnumerator(timeout=self.timeout, max_workers=min(self.max_workers, 15))
        os_fp = OSFingerprinter()
        assessor = AttackSurfaceAssessor()
        dns_gatherer = DNSGatherer(timeout=self.timeout)

        host_records: list[dict] = []
        total_hosts = len(discovered_hosts)

        for idx, host in enumerate(discovered_hosts):
            ip = host["ip"]
            base_pct = 25 + int((idx / max(total_hosts, 1)) * 55)

            # 3. TCP Port Scan
            self._notify(progress_callback, base_pct, "TCP Scanning", f"Scanning {len(tcp_ports)} TCP ports on {ip}...")
            tcp_results = tcp_scanner.scan(ip, tcp_ports)
            open_tcp_ports = [r["port"] for r in tcp_results if r["state"] == "OPEN"]

            # 4. Banner Grabbing on Open TCP Ports
            banner_map: dict[int, dict] = {}
            if open_tcp_ports:
                self._notify(progress_callback, base_pct + 5, "Banner Grabbing", f"Grabbing banners on {len(open_tcp_ports)} open TCP port(s) on {ip}...")
                for b_item in banner_grabber.scan(ip, open_tcp_ports):
                    banner_map[b_item["port"]] = b_item

            merged_ports: list[dict] = []
            for r in tcp_results:
                if r["state"] == "OPEN":
                    b_data = banner_map.get(r["port"], {})
                    r["banner"] = b_data.get("banner")
                    r["version"] = b_data.get("version")
                    r["tls_info"] = b_data.get("tls_info")
                if r["state"] in {"OPEN", "FILTERED"}:
                    # Retain OPEN and FILTERED; count CLOSED separately for concise storage
                    merged_ports.append(r)

            closed_tcp_count = sum(1 for r in tcp_results if r["state"] == "CLOSED")

            # 5. UDP Port Scan
            udp_results: list[dict] = []
            if udp_ports:
                self._notify(progress_callback, base_pct + 10, "UDP Scanning", f"Scanning {len(udp_ports)} UDP ports on {ip}...")
                udp_results = udp_scanner.scan(ip, udp_ports)
                for r in udp_results:
                    if r["state"] == "OPEN":
                        merged_ports.append(r)

            closed_udp_count = sum(1 for r in udp_results if r["state"] == "CLOSED")
            open_filtered_udp_count = sum(1 for r in udp_results if r["state"] == "OPEN|FILTERED")

            # 6. Service Enumeration on Confirmed OPEN Ports
            open_only = [p for p in merged_ports if p["state"] == "OPEN"]
            self._notify(progress_callback, base_pct + 14, "Service Enumeration", f"Enumerating {len(open_only)} open service(s) on {ip}...")
            enum_results = enumerator.enumerate_host(ip, open_only)

            # 7. OS Fingerprinting & Risk Scoring
            os_profile = os_fp.fingerprint(host, open_only, enum_results)
            risk_assessment = assessor.assess_host(host, open_only, enum_results, os_profile)

            host_records.append({
                **host,
                "ports": open_only,
                "filtered_tcp_ports": [r["port"] for r in tcp_results if r["state"] == "FILTERED"],
                "closed_tcp_count": closed_tcp_count,
                "closed_udp_count": closed_udp_count,
                "open_filtered_udp_count": open_filtered_udp_count,
                "enumerations": enum_results,
                "os_profile": os_profile,
                "risk_assessment": risk_assessment,
            })

        # 8. DNS Information Gathering
        self._notify(progress_callback, 82, "DNS Gathering", "Collecting PTR reverse DNS and domain records...")
        host_ips = [h["ip"] for h in host_records]
        reverse_dns = dns_gatherer.reverse_sweep(host_ips) if host_ips else []
        domain_dns = dns_gatherer.gather_extended(domain) if domain else None

        # 9. Network-wide Risk Summary
        risk_summary = assessor.summarize_network([h["risk_assessment"] for h in host_records])

        # 10. Optional Nmap Benchmark Validation
        nmap_validation = None
        if run_nmap_validation and host_records:
            validator = NmapValidator()
            if validator.is_available():
                self._notify(progress_callback, 90, "Nmap Validation", "Running Nmap reference comparison...")
                comparisons = []
                elapsed_so_far = round(time.perf_counter() - started_perf, 2)
                for host in host_records:
                    try:
                        nm_res = validator.run_nmap_reference(
                            host["ip"],
                            tcp_ports=tcp_ports,
                            include_udp=False,
                        )
                        if nm_res["hosts"]:
                            comp = validator.compare_host(
                                host,
                                nm_res["hosts"][0],
                                netscope_duration=elapsed_so_far,
                                nmap_duration=nm_res.get("elapsed_seconds") or nm_res.get("wall_seconds"),
                            )
                            comparisons.append(comp)
                    except Exception as exc:
                        logger.warning("Nmap comparison failed for %s: %s", host["ip"], exc)
                nmap_validation = {
                    "executed": True,
                    "comparisons": comparisons,
                }
            else:
                nmap_validation = {
                    "executed": False,
                    "reason": "Nmap binary was not found in system PATH.",
                    "comparisons": [],
                }

        finished_utc = datetime.now(timezone.utc)
        duration_seconds = round(time.perf_counter() - started_perf, 2)

        total_open_ports = sum(len(h["ports"]) for h in host_records)

        assessment = {
            "metadata": {
                "tool": APP_NAME,
                "version": APP_VERSION,
                "scan_id": scan_id,
                "target_network": str(validated_net),
                "strategy": f"Discovery:{discovery_method} | TCP:{tcp_mode}({len(tcp_ports)} ports) | UDP:{len(udp_ports)} ports",
                "started_at": started_utc.isoformat(),
                "finished_at": finished_utc.isoformat(),
                "duration_seconds": duration_seconds,
                "tcp_ports_scanned": len(tcp_ports),
                "udp_ports_scanned": len(udp_ports),
                "tcp_mode": tcp_mode,
                "discovery_method": discovery_method,
            },
            "scope": scope_summary,
            "environment": env_info,
            "summary": {
                "active_hosts": len(host_records),
                "total_open_ports": total_open_ports,
                "total_findings": risk_summary["total_findings"],
                "severity_totals": risk_summary["severity_totals"],
                "max_attack_surface_score": risk_summary["max_attack_surface_score"],
            },
            "hosts": host_records,
            "dns": {
                "reverse_lookups": reverse_dns,
                "domain_intelligence": domain_dns,
            },
            "risk_summary": risk_summary,
            "nmap_validation": nmap_validation,
            "limitations_and_safety": [
                "Target scope is strictly locked to authorized RFC 1918 private IPv4 ranges and capped at 256 addresses per scan.",
                "All port scans, banner grabs, and protocol probes are non-destructive and do not attempt brute-force or exploitation.",
                "TCP SYN half-open scanning and Layer-2 ARP discovery require root/CAP_NET_RAW privileges on Linux; unprivileged runs gracefully use TCP Connect / ICMP / TCP Ping.",
                "UDP scanning classifies unresponsive non-refused ports as OPEN|FILTERED due to stateless UDP transport semantics.",
                "OS fingerprinting uses passive multi-signal heuristics (TTL, MAC OUI, service banners) rather than intrusive TCP/IP stack ISN fuzzing.",
            ],
        }

        if save_to_db:
            self._notify(progress_callback, 96, "Saving Results", "Persisting assessment to SQLite database...")
            self.db.save_assessment(assessment)

        self._notify(progress_callback, 100, "Complete", f"Assessment {scan_id} finished in {duration_seconds}s.")
        return assessment
