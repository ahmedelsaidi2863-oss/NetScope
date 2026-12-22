# NetScope — Custom Network Reconnaissance & Attack Surface Assessment Tool

**NetScope** is a custom, end-to-end **Python** network reconnaissance, service enumeration, and attack surface assessment console built specifically for **Project 1 — Network Reconnaissance and Attack Surface Assessment** in an authorized laboratory environment (**Kali Linux + Metasploitable 2**).

> **Important Design Principle:** Every discovery, TCP/UDP port scan, banner grabbing, protocol enumeration, DNS lookup, OS fingerprinting, and risk scoring engine in NetScope is implemented **natively in Python** (sockets, `scapy`, `dnspython`, `ssl`, `struct`). **Nmap is never used to perform NetScope's scans** — it is strictly isolated inside `app/intelligence/nmap_validator.py` as an optional post-scan **comparison benchmark** for validating accuracy against an industry reference tool.

---

## 1. Project Requirements Mapping

| Project 1 Deliverable | NetScope Implementation |
|---|---|
| Laboratory topology & target inventory | `app/utils/network_info.py` + dynamic SVG topology map in HTML report + SQLite inventory |
| IP addressing plan & reconnaissance scope | `app/core/scope.py` (enforces RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, max 256 targets) |
| Scanning strategy & custom engines | `app/discovery/`, `app/scanning/`, `app/enumeration/` (ARP + ICMP + TCP Ping, TCP Connect/SYN, UDP probes) |
| Banner grabbing & version detection | `app/scanning/banner_grabber.py` (HTTP/HTTPS+TLS, SSH, FTP, SMTP, Telnet IAC, MySQL, PostgreSQL, SMB, Redis) |
| Service & protocol enumeration | `app/enumeration/service_enumerator.py` (HTTP methods/headers/`robots.txt`, FTP anonymous check, SSH KEXINIT parser, ONC-RPC portmapper dump, SMBv1 dialect check, VNC auth check, Redis unauth check, JRMI) |
| DNS & network information gathering | `app/scanning/dns_gatherer.py` (A, AAAA, MX, NS, TXT, CNAME, SOA, batch PTR reverse sweeps, direct `version.bind`) |
| Attack surface scoring & recommendations | `app/risk_engine/attack_surface.py` + `app/intelligence/os_fingerprinter.py` |
| Validation vs. Nmap | `app/intelligence/nmap_validator.py` (Recall %, Precision %, Jaccard similarity, version match, timing) |
| Final Report (Word / PDF / HTML / MD) | `app/reporting/report_generator.py` + `tools/build_final_report.py` |

---

## 2. Repository Structure

```text
NetScope/
├── main.py                              # Unified entrypoint (GUI by default, CLI with subcommands)
├── requirements.txt                     # Python dependencies
├── README.md                            # Setup, architecture, and Kali Linux runbook
├── app/
│   ├── cli.py                           # Headless CLI (env, discover, dns, scan, history, export)
│   ├── config/settings.py               # Scope bounds, port presets, paths
│   ├── core/
│   │   ├── scope.py                     # RFC 1918 scope guard & IP addressing summary
│   │   ├── logger.py                    # Rotating/console + file logging
│   │   └── assessment_workflow.py       # End-to-end 8-stage assessment pipeline
│   ├── discovery/
│   │   ├── arp_discovery.py             # Scapy Layer-2 ARP discovery + MAC OUI lookup
│   │   ├── icmp_discovery.py            # Concurrent ICMP Echo + RTT/TTL extraction
│   │   ├── tcp_ping_discovery.py        # Unprivileged TCP SYN/RST host probe fallback
│   │   ├── hostname_resolver.py         # Reverse hostname lookup
│   │   ├── discovery_manager.py         # Multi-layer discovery coordinator (AUTO/ARP/ICMP/TCP_PING)
│   │   └── result_exporter.py           # Discovery JSON/CSV export
│   ├── scanning/
│   │   ├── port_validator.py            # Presets ('quick', 'standard', 'well-known', 'udp-common') & ranges
│   │   ├── service_fingerprints.py      # Port-to-service baseline database
│   │   ├── tcp_scanner.py               # Custom TCP Connect & Scapy TCP SYN scanner
│   │   ├── udp_scanner.py               # Protocol-aware UDP scanner (DNS, NTP, SNMP, RPCbind, NetBIOS, TFTP, SSDP, mDNS)
│   │   ├── banner_grabber.py            # Multi-protocol banner grabber + TLS certificate extractor
│   │   └── dns_gatherer.py              # Forward/reverse/extended DNS gatherer
│   ├── enumeration/
│   │   └── service_enumerator.py        # Non-destructive protocol enumerator
│   ├── intelligence/
│   │   ├── os_fingerprinter.py          # Multi-signal OS & role inference (TTL, OUI, ports, banners)
│   │   └── nmap_validator.py            # Nmap XML parser & quantitative accuracy benchmark
│   ├── risk_engine/
│   │   └── attack_surface.py            # Severity scoring (0-100), vulnerability indicators & recommendations
│   ├── database/
│   │   └── storage.py                   # SQLite persistence (results/netscope.db)
│   ├── reporting/
│   │   └── report_generator.py          # JSON, CSV, Markdown, HTML+SVG, PDF, Word (.docx)
│   ├── ui/
│   │   └── main_window.py               # 5-tab PySide6 Security Console
│   └── utils/
│       ├── oui_lookup.py                # Offline MAC OUI vendor resolver
│       └── network_info.py              # Local Kali interface, gateway & capability inspector
├── tools/
│   ├── arp_helper.py                    # Privileged ARP helper (invoked via pkexec/sudo when needed)
│   └── build_final_report.py            # Final Word (.docx) & PDF submission generator (embeds screenshots)
├── scripts/
│   ├── setup_kali.sh                    # One-command Kali Linux setup & test verification
│   └── run_kali_scan.sh                 # One-command full lab assessment + Final Report builder
├── docs/
│   └── Final_Report_Template.md         # Architecture diagrams, screenshot checklist & instructor defense guide
└── tests/                               # Pytest unit & integration test suite
```

---

## 3. Installation & Setup on Kali Linux

### Quick One-Command Setup (Recommended on Kali)
```bash
git clone <YOUR_GITHUB_REPO_URL> NetScope
cd NetScope
chmod +x scripts/*.sh
./scripts/setup_kali.sh
```

### Manual Setup Step by Step
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

> **Note:** On Kali Linux, if you plan to run the PySide6 GUI or `arp_helper.py` with `pkexec`, ensure Qt system libs and `nmap` (for validation comparison only) are available:
```bash
sudo apt update
sudo apt install -y python3-pyqt6 libxcb-cursor0 nmap
```

### Step 2: Verify environment readiness
```bash
python main.py env
```

### Step 3: Run the unit & integration test suite
```bash
python -m pytest -v
```

---

## 4. Running NetScope in the Kali Linux + Metasploitable 2 Lab

Assume your Metasploitable 2 VM is on `192.168.246.136` (or replace with your lab subnet, e.g., `192.168.246.0/24`).

### Option A: Launch the PySide6 Graphical Security Console
```bash
# Unprivileged (TCP Connect + ICMP/TCP_PING; pkexec prompts automatically if ARP is selected)
python main.py

# Or with root privileges for native Layer-2 ARP discovery & TCP SYN half-open scanning
sudo .venv/bin/python main.py
```

In the GUI:
1. **Tab 1 (`Scope & Discovery`)**: Enter `192.168.246.0/24` (or `192.168.246.136/32`), click **Validate Scope**, choose `AUTO` discovery, `standard` (or `well-known`), toggle `Benchmark vs Nmap` if desired, and click **Run Full Reconnaissance Assessment**.
2. **Tab 2 (`Ports, Banners & Enumeration`)**: Inspect open TCP/UDP ports, grabbed banners, versions, and protocol enumeration summaries.
3. **Tab 3 (`DNS & OS Intelligence`)**: Inspect OS fingerprinting evidence and run forward/reverse DNS lookups.
4. **Tab 4 (`Attack Surface & Risk`)**: Review prioritized findings (`CRITICAL` -> `INFO`), host risk scores, and hardening recommendations.
5. **Tab 5 (`Nmap Validation & Reports`)**: View Nmap parity metrics (`Recall %`, `Precision %`, `Jaccard %`), load historical scans from SQLite, and export **HTML**, **PDF**, **Word (DOCX)**, **Markdown**, **JSON**, or **CSV**.

### Option B: Run Headless from Terminal (CLI)
```bash
# 1. Host discovery only
sudo .venv/bin/python main.py discover 192.168.246.0/24 --method AUTO

# 2. Full assessment + Nmap validation + export all report formats
sudo .venv/bin/python main.py scan 192.168.246.136/32 \
  --method AUTO \
  --ports standard \
  --tcp-mode SYN \
  --validate-nmap \
  --formats json,csv,md,html,pdf,docx

# 3. View saved scan history
python main.py history
```

---

## 5. Generating the Final Submission Report (Word & PDF with Screenshots)

1. Save screenshots of your Kali terminal, PySide6 GUI tabs, HTML topology report, and Nmap comparison into `results/screenshots/` (e.g., `01_discovery.png`, `02_ports_banners.png`, `03_risk_findings.png`, `04_nmap_comparison.png`).
2. Run the Final Report builder on your latest real scan:
```bash
python tools/build_final_report.py
```
This outputs:
- `results/reports/<SCAN_ID>_Final_Report.docx` (editable Microsoft Word report)
- `results/reports/<SCAN_ID>_Final_Report.pdf` (submission-ready PDF report)

Both files include all required sections: **Topology, Scope, Strategy, Tool Design, Results, Screenshots, Recommendations, Validation vs. Nmap, and Limitations**.

---

## 6. Safety & Ethical Boundaries

- Strictly enforces **RFC 1918 private IPv4** target validation (`ScopeValidationError` on public or IPv6 addresses).
- Maximum of **256 addresses** and **1,024 ports** per scan.
- **Zero exploitation or brute-force** payloads; only non-destructive discovery, banner collection, and configuration enumeration.
