# Project 1 — Network Reconnaissance and Attack Surface Assessment (Final Report & Viva Guide)

> Use `python tools/build_final_report.py` after running your live scan inside Kali Linux to auto-generate the populated Word (`.docx`) and PDF (`.pdf`) report with real tables and embedded screenshots. Use this document both as a Markdown reference template and as a technical defense guide when explaining NetScope to your instructor.

---

## Architecture & Lab Topology Diagram

```mermaid
flowchart LR
    K["Kali Linux Auditor VM\nNetScope v2.0.0\n(PySide6 GUI / Python CLI)"] --> SW["Isolated Lab Virtual Switch\n(VMware / VirtualBox NAT or Host-Only)"]
    SW --> M["Target VM (Metasploitable 2)\nRFC 1918 Private IP\ne.g. 192.168.246.136"]
    K -. "Optional Post-Scan Benchmark" .-> NM["Nmap Reference Check\n(app/intelligence/nmap_validator.py)"]
```

---

## How Each Requirement Is Implemented Without Delegating Scanning to Existing Tools

1. **Scope Control & Safety Guardrails (`app/core/scope.py`)**
   - Every target IP/CIDR is parsed with Python `ipaddress` and rejected (`ScopeValidationError`) unless it falls inside RFC 1918 private blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) with at most 256 addresses.
   - Prevents accidental scanning of public Internet infrastructure.

2. **Multi-Layer Host Discovery (`app/discovery/`)**
   - **Layer 2 (ARP):** `ARPDiscovery` constructs raw Ethernet broadcast (`ff:ff:ff:ff:ff:ff`) + ARP Who-Has frames via Scapy (`srp`) and resolves hardware/hypervisor vendor via our offline OUI database (`app/utils/oui_lookup.py`).
   - **Layer 3 (ICMP):** `ICMPDiscovery` runs concurrent ICMP probes with a thread pool and parses latency (`RTT ms`) and `TTL` directly from the ping output.
   - **Layer 4 (TCP Ping):** `TCPPingDiscovery` probes common ports (`22, 80, 443, 445, 139, 21`) with `socket.connect_ex`; both `0` (SYN-ACK) and `ECONNREFUSED` (TCP RST) prove the host is alive even when ICMP is firewalled.

3. **Custom Port Scanning Engines (`app/scanning/tcp_scanner.py`, `udp_scanner.py`)**
   - **TCP Connect (`CONNECT`):** Uses `socket.AF_INET, socket.SOCK_STREAM` and `connect_ex()` across `ThreadPoolExecutor`: `0` -> `OPEN`, `ECONNREFUSED` -> `CLOSED`, `timeout`/`EHOSTUNREACH` -> `FILTERED`.
   - **TCP SYN Half-Open (`SYN`):** Uses Scapy `IP/TCP(flags="S")` + `sr1()`: receiving `SYN+ACK (0x12)` marks `OPEN` and immediately sends `RST` so half-open sessions are closed cleanly; receiving `RST (0x04)` marks `CLOSED`. Falls back gracefully to `CONNECT` if unprivileged.
   - **Protocol-Aware UDP (`UDPScanner`):** Sends valid protocol payloads (DNS `version.bind`, NTP client mode-3, SNMPv1 `public`, ONC-RPC `NULL`, NetBIOS `NBSTAT`, TFTP `RRQ`, SSDP `M-SEARCH`, mDNS) so UDP services actually reply (`OPEN`) instead of silently timing out.

4. **Banner Grabbing & Service Enumeration (`banner_grabber.py`, `service_enumerator.py`)**
   - Collects initial server greetings (`SSH`, `FTP`, `SMTP`, `MySQL`, `VNC`), performs TLS wrapping (`ssl.SSLContext`) to read certificate subject/issuer/cipher, strips Telnet `IAC` negotiations, parses SSH `KEXINIT` binary lists per RFC 4253, sends ONC-RPC `PMAPPROC_DUMP` XDR packets to list dynamic RPC ports, tests read-only FTP anonymous capability, inspects HTTP security headers + `OPTIONS` + `robots.txt`, and detects unauthenticated Redis / VNC / SMBv1 exposure.

5. **OS Inference, Attack Surface Risk Engine & Persistence**
   - `OSFingerprinter` correlates ICMP `TTL`, `MAC OUI`, open port combinations, and service banners into a confidence-weighted OS family and host role.
   - `AttackSurfaceAssessor` scores every open port, known vulnerable version marker (e.g., `vsFTPd 2.3.4`, `UnrealIRCd 3.2.8.1`, `ingreslock 1524`, `rsh/rlogin/rexec 512-514`), and enumeration weakness into a `0–100` Attack Surface Score with prioritized remediation steps.
   - `NetScopeDatabase` stores every scan in SQLite (`results/netscope.db`) for history replay and multi-format reporting (`JSON`, `CSV`, `Markdown`, `HTML+SVG`, `PDF`, `Word DOCX`).

6. **Validation vs. Nmap (`app/intelligence/nmap_validator.py`)**
   - Runs Nmap independently after NetScope finishes, parses its `-oX` XML output, and computes **Recall %**, **Precision %**, **Jaccard Similarity %**, **Version Match Rate**, and **Scan Duration Comparison** to prove NetScope's accuracy empirically.

---

## Lab Execution & Screenshot Checklist (Before Building Final Word/PDF)

Capture and place `.png`/`.jpg` screenshots inside `results/screenshots/` (for example: `01_kali_env_and_scope.png`, `02_host_discovery.png`, `03_port_scan_and_banners.png`, `04_risk_findings_and_recommendations.png`, `05_nmap_validation_comparison.png`, `06_html_topology_report.png`), then run:

```bash
python tools/build_final_report.py
```

This generates the submission-ready `*_Final_Report.docx` (Word) and `*_Final_Report.pdf` (PDF) inside `results/reports/` containing all 9 sections (`Topology`, `Scope`, `Strategy`, `Tool Design`, `Results`, `Screenshots`, `Recommendations`, `Validation vs. Nmap`, `Limitations`).
