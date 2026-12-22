"""
Validation Benchmark Engine comparing NetScope's custom Python engines against Nmap.

Nmap is strictly isolated to this validation comparator for academic benchmarking
and accuracy verification; NetScope never delegates scanning to Nmap.
"""

import logging
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET

from app.core.scope import validate_target

logger = logging.getLogger("NetScope.validation.nmap")


class NmapValidator:
    """Runs or parses Nmap XML output to benchmark NetScope accuracy and coverage."""

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nmap") is not None

    @staticmethod
    def parse_nmap_xml(xml_text: str) -> dict:
        """Parse Nmap XML (-oX) output into a normalized host/port structure."""
        root = ET.fromstring(xml_text)
        hosts_out: list[dict] = []

        for host_el in root.findall("host"):
            status_el = host_el.find("status")
            state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

            ip = None
            mac = None
            for addr_el in host_el.findall("address"):
                atype = addr_el.attrib.get("addrtype")
                if atype == "ipv4":
                    ip = addr_el.attrib.get("addr")
                elif atype == "mac":
                    mac = addr_el.attrib.get("addr")

            if not ip:
                continue

            ports_out: list[dict] = []
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    proto = port_el.attrib.get("protocol", "tcp").upper()
                    port_id = int(port_el.attrib.get("portid", 0))
                    state_el = port_el.find("state")
                    port_state = state_el.attrib.get("state", "unknown").upper() if state_el is not None else "UNKNOWN"

                    service_el = port_el.find("service")
                    service_name = None
                    version_str = None
                    if service_el is not None:
                        service_name = service_el.attrib.get("name")
                        product = service_el.attrib.get("product", "")
                        ver = service_el.attrib.get("version", "")
                        extrainfo = service_el.attrib.get("extrainfo", "")
                        parts = [p for p in (product, ver, extrainfo) if p]
                        version_str = " ".join(parts) if parts else None

                    ports_out.append({
                        "port": port_id,
                        "protocol": proto,
                        "state": port_state,
                        "service": service_name,
                        "version": version_str,
                    })

            os_matches: list[str] = []
            os_el = host_el.find("os")
            if os_el is not None:
                for match_el in os_el.findall("osmatch"):
                    name = match_el.attrib.get("name")
                    acc = match_el.attrib.get("accuracy")
                    if name:
                        os_matches.append(f"{name} ({acc}%)" if acc else name)

            hosts_out.append({
                "ip": ip,
                "mac": mac,
                "state": state,
                "ports": ports_out,
                "os_matches": os_matches[:3],
            })

        elapsed_s = None
        runstats = root.find("runstats/finished")
        if runstats is not None and "elapsed" in runstats.attrib:
            try:
                elapsed_s = float(runstats.attrib["elapsed"])
            except ValueError:
                elapsed_s = None

        return {
            "hosts": hosts_out,
            "elapsed_seconds": elapsed_s,
        }

    def run_nmap_reference(
        self,
        target_ip: str,
        tcp_ports: list[int],
        include_udp: bool = False,
        udp_ports: list[int] | None = None,
        timeout: int = 120,
    ) -> dict:
        """Execute Nmap against a single validated target IP for comparison only."""
        target = validate_target(target_ip)
        nmap_bin = shutil.which("nmap")
        if not nmap_bin:
            raise RuntimeError("Nmap binary is not installed in PATH.")

        if not tcp_ports:
            raise ValueError("At least one TCP port is required for validation.")

        port_specs = [f"T:{','.join(str(p) for p in sorted(set(tcp_ports)))}"]
        scan_flags = ["-sT"]  # Unprivileged default; works identically to TCP Connect

        if include_udp and udp_ports:
            scan_flags.append("-sU")
            port_specs.append(f"U:{','.join(str(p) for p in sorted(set(udp_ports)))}")

        command = [
            nmap_bin,
            *scan_flags,
            "-sV",
            "--version-intensity",
            "5",
            "-Pn",
            "-n",
            "-p",
            ",".join(port_specs),
            "-oX",
            "-",
            target,
        ]

        logger.info("Running Nmap comparison baseline: %s", " ".join(command))
        started = time.perf_counter()
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        wall_elapsed = round(time.perf_counter() - started, 2)

        if proc.returncode != 0 or not proc.stdout.strip().startswith("<"):
            err = proc.stderr.strip() or "Nmap failed to produce XML output."
            raise RuntimeError(err)

        parsed = self.parse_nmap_xml(proc.stdout)
        parsed["command"] = " ".join(command[:-2]) + f" -oX - {target}"
        parsed["wall_seconds"] = wall_elapsed
        return parsed

    @staticmethod
    def compare_host(netscope_host: dict, nmap_host: dict, netscope_duration: float | None = None, nmap_duration: float | None = None) -> dict:
        """Compute quantitative parity metrics between NetScope and Nmap for one host."""
        ns_open_tcp = {
            p["port"]: p
            for p in netscope_host.get("ports", [])
            if p.get("protocol", "TCP").upper() == "TCP" and p.get("state") == "OPEN"
        }
        nm_open_tcp = {
            p["port"]: p
            for p in nmap_host.get("ports", [])
            if p.get("protocol", "TCP").upper() == "TCP" and p.get("state") == "OPEN"
        }

        ns_set = set(ns_open_tcp)
        nm_set = set(nm_open_tcp)
        matched = sorted(ns_set & nm_set)
        only_netscope = sorted(ns_set - nm_set)
        only_nmap = sorted(nm_set - ns_set)
        union = ns_set | nm_set

        recall = round((len(matched) / len(nm_set)) * 100, 1) if nm_set else 100.0
        precision = round((len(matched) / len(ns_set)) * 100, 1) if ns_set else 100.0
        jaccard = round((len(matched) / len(union)) * 100, 1) if union else 100.0

        # Compare service & version identification on matched ports
        service_rows: list[dict] = []
        version_hits = 0
        for port in matched:
            ns_p = ns_open_tcp[port]
            nm_p = nm_open_tcp[port]
            ns_ver = ns_p.get("version") or ns_p.get("banner")
            if ns_p.get("version"):
                version_hits += 1
            service_rows.append({
                "port": port,
                "netscope_service": ns_p.get("service"),
                "netscope_version": ns_p.get("version") or "-",
                "nmap_service": (nm_p.get("service") or "-").upper(),
                "nmap_version": nm_p.get("version") or "-",
                "version_detected_by_netscope": bool(ns_ver),
            })

        version_rate = round((version_hits / len(matched)) * 100, 1) if matched else 0.0

        return {
            "ip": netscope_host.get("ip"),
            "netscope_open_tcp": sorted(ns_set),
            "nmap_open_tcp": sorted(nm_set),
            "matched_ports": matched,
            "only_netscope": only_netscope,
            "only_nmap": only_nmap,
            "tcp_recall_pct": recall,
            "tcp_precision_pct": precision,
            "tcp_jaccard_pct": jaccard,
            "version_detection_pct": version_rate,
            "netscope_duration_s": netscope_duration,
            "nmap_duration_s": nmap_duration,
            "service_comparison": service_rows,
        }
