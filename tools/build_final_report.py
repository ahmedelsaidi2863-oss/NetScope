"""
Builds the complete academic Final Report (Word .docx and PDF .pdf) from a real
NetScope SQLite assessment and optional lab screenshots in results/screenshots/.

Required Sections Covered:
1. Laboratory Topology & Target Inventory
2. IP Addressing Plan & Reconnaissance Scope
3. Scanning Strategy & Methodology Comparison
4. Custom Tool Design & Python Architecture
5. Assessment Results (Hosts, TCP/UDP Ports, Banners, Enumeration, DNS, OS)
6. Lab Execution Screenshots
7. Attack Surface Findings & Hardening Recommendations
8. Validation Benchmark vs. Nmap (Parity & Service Comparison)
9. Security Considerations & Limitations
"""

import argparse
import html
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.config.settings import REPORTS_DIR, RESULTS_DIR
from app.database.storage import NetScopeDatabase

SCREENSHOTS_DIR = RESULTS_DIR / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

ARCHITECTURE_MODULES = [
    ("app/core/scope.py", "Enforces RFC 1918 private-network boundaries (10/8, 172.16/12, 192.168/16), max 256 targets, and port/worker caps."),
    ("app/discovery/", "ARPDiscovery (Scapy L2), ICMPDiscovery (RTT/TTL telemetry), TCPPingDiscovery (L4 fallback), DiscoveryManager."),
    ("app/scanning/tcp_scanner.py", "Custom multi-threaded TCP Connect (socket.connect_ex) and Scapy TCP SYN half-open scanner."),
    ("app/scanning/udp_scanner.py", "Protocol-aware UDP scanner sending tailored payloads for DNS, NTP, SNMP, RPCbind, NetBIOS, TFTP, SSDP, mDNS."),
    ("app/scanning/banner_grabber.py", "Banner collection, TLS certificate extraction, and regex/binary version parsers (SSH, HTTP, FTP, MySQL, SMB, Redis)."),
    ("app/scanning/dns_gatherer.py", "DNS gatherer using dnspython for A, AAAA, MX, NS, TXT, CNAME, SOA, PTR sweeps, and version.bind probes."),
    ("app/enumeration/service_enumerator.py", "Non-destructive protocol inspection (HTTP headers/OPTIONS/robots.txt, FTP anonymous, SSH KEXINIT, RPC DUMP, SMBv1, VNC, Redis)."),
    ("app/intelligence/os_fingerprinter.py", "Multi-signal passive OS and host-role inference combining ICMP TTL, MAC OUI vendor, port profile, and banners."),
    ("app/risk_engine/attack_surface.py", "Rule-based vulnerability indicator matching, CVSS-style severity scoring, and 0-100 host Attack Surface Score."),
    ("app/intelligence/nmap_validator.py", "Isolated Nmap XML comparison module computing Recall %, Precision %, Jaccard %, and speed comparison."),
    ("app/database/ & app/reporting/", "SQLite persistence (netscope.db) and multi-format exporters (HTML+SVG, PDF, Word DOCX, Markdown, JSON, CSV)."),
]

STRATEGY_TECHNIQUES = [
    ("Layer-2 ARP Broadcast", "Discovery", "Resolves active MACs & OUI vendors on local subnet rapidly", "Requires root/CAP_NET_RAW & L2 adjacency"),
    ("Concurrent ICMP Echo", "Discovery", "Captures reachability, RTT latency, and OS TTL hints", "Can be dropped by host firewalls"),
    ("TCP Connect / SYN Ping", "Discovery", "Detects ICMP-filtered hosts via SYN-ACK or RST response", "Minimal footprint on probe ports"),
    ("TCP Connect / SYN Scan", "Port Scan", "Enumerates OPEN, CLOSED, and FILTERED TCP ports", "SYN requires root; Connect logs full handshake"),
    ("Protocol-Aware UDP Scan", "Port Scan", "Triggers replies from real UDP services (DNS/SNMP/NTP/RPC)", "Unresponsive ports remain OPEN|FILTERED"),
    ("Banner & Protocol Enum", "Enumeration", "Extracts versions, TLS metadata, KEX, RPC/SMB/FTP posture", "Non-destructive; zero brute-force or exploits"),
]


def _collect_screenshots(screenshots_dir: Path) -> list[Path]:
    exts = {".png", ".jpg", ".jpeg", ".bmp"}
    if not screenshots_dir.is_dir():
        return []
    return sorted(
        p for p in screenshots_dir.iterdir()
        if p.is_file() and p.suffix.lower() in exts
    )


def _add_docx_table(doc, headers: list[str], rows: list[list[str]]) -> None:
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    for idx, title in enumerate(headers):
        cell = table.rows[0].cells[idx]
        cell.text = title
        for run in cell.paragraphs[0].runs:
            run.bold = True
    for row_vals in rows:
        cells = table.add_row().cells
        for idx, val in enumerate(row_vals):
            cells[idx].text = str(val)


def build_final_docx(assessment: dict, screenshots: list[Path], out_path: Path) -> str:
    from docx import Document
    from docx.shared import Inches

    meta = assessment.get("metadata", {})
    scope = assessment.get("scope", {})
    env = assessment.get("environment", {})
    summary = assessment.get("summary", {})
    hosts = assessment.get("hosts", [])
    risk_summary = assessment.get("risk_summary", {})
    dns_data = assessment.get("dns", {})
    nmap_val = assessment.get("nmap_validation") or {}
    limitations = assessment.get("limitations_and_safety", [])

    doc = Document()
    doc.add_heading("Project 1 — Network Reconnaissance and Attack Surface Assessment", level=0)
    doc.add_paragraph(
        f"Tool: {meta.get('tool', 'NetScope')} v{meta.get('version', '2.0.0')} "
        "(Custom Python Reconnaissance & Attack Surface Engine)"
    )
    doc.add_paragraph(
        f"Scan ID: {meta.get('scan_id')} | Target Network: {meta.get('target_network')} | "
        f"Executed (UTC): {meta.get('started_at')} | Duration: {meta.get('duration_seconds')}s"
    )

    # 1. Topology & Target Inventory
    doc.add_heading("1. Laboratory Topology & Target Inventory", level=1)
    doc.add_paragraph(
        "The assessment was executed inside an isolated virtualized laboratory network connecting the "
        "Kali Linux reconnaissance workstation to authorized target virtual machines (e.g., Metasploitable 2). "
        "All traffic remains confined to the virtual lab switch without touching external networks."
    )
    _add_docx_table(
        doc,
        ["Role", "Hostname", "Operating System", "IP Address", "Notes"],
        [
            [
                "Scanner Console",
                str(env.get("hostname") or "kali"),
                str(env.get("os") or "Linux"),
                str(env.get("primary_ip") or "N/A"),
                f"Gateway: {env.get('default_gateway') or 'Lab Switch'} | Privileged: {env.get('is_privileged')}",
            ],
            *[
                [
                    "Target Host",
                    str(h.get("hostname") or "Unknown"),
                    str((h.get("os_profile") or {}).get("os_guess") or "Unknown"),
                    str(h.get("ip")),
                    f"MAC: {h.get('mac') or 'N/A'} | Vendor: {h.get('vendor') or 'N/A'}",
                ]
                for h in hosts
            ],
        ],
    )

    # 2. Scope & IP Addressing Plan
    doc.add_heading("2. Scope & IP Addressing Plan", level=1)
    _add_docx_table(
        doc,
        ["Scope Parameter", "Value"],
        [
            ["Authorized Target Network", str(scope.get("network"))],
            ["Subnet Mask / Prefix", f"{scope.get('netmask')} (/{scope.get('prefixlen')})"],
            ["Network & Broadcast Range", f"{scope.get('first_address')} – {scope.get('last_address')}"],
            ["Usable Host Range", f"{scope.get('first_usable')} – {scope.get('last_usable')} ({scope.get('usable_hosts')} usable)"],
            ["Total Address Budget", f"{scope.get('total_addresses')} (Hard safety cap: 256 addresses)"],
            ["Port Scope", f"TCP: {meta.get('tcp_ports_scanned')} ports ({meta.get('tcp_mode')}) | UDP: {meta.get('udp_ports_scanned')} ports"],
            ["Authorization Policy", "Strictly enforced RFC 1918 private ranges only; zero exploitation"],
        ],
    )

    # 3. Scanning Strategy
    doc.add_heading("3. Scanning Strategy & Methodology", level=1)
    doc.add_paragraph(f"Active Execution Pipeline: {meta.get('strategy')}")
    _add_docx_table(
        doc,
        ["Technique", "Phase", "Objective", "Operational Tradeoff"],
        [list(row) for row in STRATEGY_TECHNIQUES],
    )

    # 4. Custom Tool Design
    doc.add_heading("4. Custom Tool Design (NetScope Architecture)", level=1)
    doc.add_paragraph(
        "NetScope implements every reconnaissance, protocol probing, parsing, OS inference, and risk-prioritization "
        "capability natively in Python. External tools such as Nmap are strictly excluded from the scanning engine "
        "and isolated in app/intelligence/nmap_validator.py solely for post-scan comparison benchmarks."
    )
    _add_docx_table(
        doc,
        ["Package / Module", "Core Responsibility"],
        [list(row) for row in ARCHITECTURE_MODULES],
    )

    # 5. Results
    doc.add_heading("5. Reconnaissance & Enumeration Results", level=1)
    sev = summary.get("severity_totals", {})
    doc.add_paragraph(
        f"Active Hosts: {summary.get('active_hosts', 0)} | Open Ports: {summary.get('total_open_ports', 0)} | "
        f"Findings: {summary.get('total_findings', 0)} (CRITICAL={sev.get('CRITICAL', 0)}, HIGH={sev.get('HIGH', 0)}, "
        f"MEDIUM={sev.get('MEDIUM', 0)}, LOW={sev.get('LOW', 0)}, INFO={sev.get('INFO', 0)}) | "
        f"Peak Attack Surface Score: {summary.get('max_attack_surface_score', 0)}/100"
    )

    for host in hosts:
        os_prof = host.get("os_profile") or {}
        risk = host.get("risk_assessment") or {}
        doc.add_heading(
            f"Host {host.get('ip')} ({host.get('hostname') or 'Unknown'}) — "
            f"OS: {os_prof.get('os_guess')} ({os_prof.get('confidence')}%) — "
            f"Risk: {risk.get('attack_surface_score', 0)}/100 [{risk.get('risk_rating', 'MINIMAL')}]",
            level=2,
        )
        doc.add_paragraph(
            f"Role: {os_prof.get('device_role')} | Discovery: {host.get('method')} "
            f"(RTT={host.get('rtt_ms')} ms, TTL={host.get('ttl')}) | "
            f"Evidence: {'; '.join(os_prof.get('evidence') or [])}"
        )

        port_rows = [
            [
                str(p["port"]),
                p["protocol"],
                p["state"],
                str(p.get("service") or ""),
                str(p.get("version") or "-"),
                str((p.get("banner") or "").replace("\r", " ").replace("\n", " ")[:85] or "-"),
            ]
            for p in host.get("ports", [])
        ]
        if port_rows:
            _add_docx_table(doc, ["Port", "Proto", "State", "Service", "Version", "Banner"], port_rows)

        if host.get("enumerations"):
            doc.add_paragraph("Protocol Enumeration Findings:")
            for enum in host["enumerations"]:
                doc.add_paragraph(
                    f"{enum['protocol']}/{enum['port']} ({enum['service']}): {enum['summary']}",
                    style="List Bullet",
                )

    if dns_data.get("reverse_lookups") or dns_data.get("domain_intelligence"):
        doc.add_heading("DNS & Network Information Gathering", level=2)
        for item in dns_data.get("reverse_lookups") or []:
            recs = ", ".join(item.get("records") or []) or item.get("status")
            doc.add_paragraph(f"PTR {item.get('ip')} -> {recs}", style="List Bullet")
        dom = dns_data.get("domain_intelligence")
        if dom:
            for rtype, rdata in (dom.get("records") or {}).items():
                recs = ", ".join(rdata.get("records") or []) or rdata.get("status")
                doc.add_paragraph(f"{dom.get('domain')} [{rtype}] -> {recs}", style="List Bullet")

    # 6. Screenshots
    doc.add_heading("6. Lab Execution Screenshots", level=1)
    if screenshots:
        for idx, img in enumerate(screenshots, start=1):
            doc.add_paragraph(f"Figure {idx}: {img.stem.replace('_', ' ').title()}")
            doc.add_picture(str(img), width=Inches(6.2))
    else:
        doc.add_paragraph(
            f"Place Kali GUI, CLI, HTML topology, and Nmap comparison screenshots inside '{SCREENSHOTS_DIR}' "
            "and re-run tools/build_final_report.py to embed them automatically."
        )

    # 7. Recommendations
    doc.add_heading("7. Prioritized Attack Surface Findings & Recommendations", level=1)
    finding_rows = [
        [
            f["severity"],
            str(f["score"]),
            f"{f['ip']} ({f['protocol']}/{f['port']})",
            f["title"],
            f["recommendation"],
        ]
        for f in risk_summary.get("prioritized_findings", [])
    ]
    if finding_rows:
        _add_docx_table(doc, ["Severity", "Score", "Target / Port", "Finding", "Recommendation"], finding_rows)
    else:
        doc.add_paragraph("No risk findings recorded.")

    # 8. Validation vs Nmap
    doc.add_heading("8. Validation Benchmark vs. Nmap", level=1)
    if nmap_val.get("comparisons"):
        nm_rows = [
            [
                c["ip"],
                str(len(c["netscope_open_tcp"])),
                str(len(c["nmap_open_tcp"])),
                f"{c['tcp_recall_pct']}%",
                f"{c['tcp_precision_pct']}%",
                f"{c['tcp_jaccard_pct']}%",
                f"{c['version_detection_pct']}%",
                f"{c.get('netscope_duration_s', '-')}s vs {c.get('nmap_duration_s', '-')}s",
            ]
            for c in nmap_val["comparisons"]
        ]
        _add_docx_table(
            doc,
            ["Target IP", "NetScope TCP", "Nmap TCP", "Recall", "Precision", "Jaccard", "Version Match", "Duration"],
            nm_rows,
        )
        for c in nmap_val["comparisons"]:
            if c.get("service_comparison"):
                doc.add_paragraph(f"Per-Port Service Comparison for {c['ip']}:")
                svc_rows = [
                    [
                        str(r["port"]),
                        str(r["netscope_service"]),
                        str(r["netscope_version"]),
                        str(r["nmap_service"]),
                        str(r["nmap_version"]),
                    ]
                    for r in c["service_comparison"]
                ]
                _add_docx_table(
                    doc,
                    ["Port", "NetScope Service", "NetScope Version", "Nmap Service", "Nmap Version"],
                    svc_rows,
                )
    else:
        doc.add_paragraph(
            "Run NetScope with --validate-nmap inside Kali Linux to automatically populate Nmap parity metrics here."
        )

    # 9. Security Considerations & Limitations
    doc.add_heading("9. Security Considerations & Limitations", level=1)
    for lim in limitations:
        doc.add_paragraph(lim, style="List Bullet")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return str(out_path)


def build_final_pdf(assessment: dict, screenshots: list[Path], out_path: Path) -> str:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Image as RLImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    out_path.parent.mkdir(parents=True, exist_ok=True)

    meta = assessment.get("metadata", {})
    scope = assessment.get("scope", {})
    env = assessment.get("environment", {})
    summary = assessment.get("summary", {})
    hosts = assessment.get("hosts", [])
    risk_summary = assessment.get("risk_summary", {})
    nmap_val = assessment.get("nmap_validation") or {}
    limitations = assessment.get("limitations_and_safety", [])

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=34,
        rightMargin=34,
        topMargin=38,
        bottomMargin=38,
        title=f"NetScope Project 1 Report - {meta.get('scan_id', '')}",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], textColor=colors.HexColor("#065f46"), spaceAfter=8)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#0f172a"), spaceBefore=10, spaceAfter=5)
    body = styles["BodyText"]
    small = ParagraphStyle("Small", parent=styles["BodyText"], fontSize=8, leading=10.5)

    def _tbl(data, col_widths=None, hdr_color="#0f172a"):
        table = Table(data, repeatRows=1, colWidths=col_widths)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(hdr_color)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return table

    story = [
        Paragraph("Project 1 — Network Reconnaissance &amp; Attack Surface Assessment", h1),
        Paragraph(
            f"<b>Tool:</b> {html.escape(str(meta.get('tool', 'NetScope')))} v{html.escape(str(meta.get('version', '2.0.0')))} | "
            f"<b>Scan ID:</b> {html.escape(str(meta.get('scan_id')))} | "
            f"<b>Target:</b> {html.escape(str(meta.get('target_network')))} | "
            f"<b>Duration:</b> {meta.get('duration_seconds')}s",
            body,
        ),
        Spacer(1, 8),
        Paragraph("1. Laboratory Topology &amp; Target Inventory", h2),
        Paragraph(
            f"Scanner Console: <b>{html.escape(str(env.get('hostname')))}</b> ({html.escape(str(env.get('os')))}), "
            f"Primary IP: {html.escape(str(env.get('primary_ip')))}. "
            "Isolated virtual lab switch connecting the Kali Linux auditor VM to authorized target VMs (e.g. Metasploitable 2).",
            body,
        ),
        Spacer(1, 4),
        Paragraph("2. Scope &amp; IP Addressing Plan", h2),
        _tbl(
            [
                ["Scope Parameter", "Value"],
                ["Authorized Target CIDR", html.escape(str(scope.get("network")))],
                ["Subnet Mask / Prefix", f"{html.escape(str(scope.get('netmask')))} (/{scope.get('prefixlen')})"],
                ["Address Range", f"{html.escape(str(scope.get('first_address')))} - {html.escape(str(scope.get('last_address')))} ({scope.get('total_addresses')} addrs)"],
                ["Port & Safety Bounds", f"TCP: {meta.get('tcp_ports_scanned')} ports ({meta.get('tcp_mode')}) | UDP: {meta.get('udp_ports_scanned')} ports | RFC 1918 only"],
            ],
            col_widths=[145, 375],
            hdr_color="#1e293b",
        ),
        Spacer(1, 6),
        Paragraph("3. Scanning Strategy &amp; Methodology", h2),
        Paragraph(f"Active Pipeline: {html.escape(str(meta.get('strategy', '')))}", body),
        Spacer(1, 4),
        _tbl(
            [["Technique", "Phase", "Objective", "Operational Tradeoff"]] + [
                [Paragraph(html.escape(a), small), Paragraph(html.escape(b), small), Paragraph(html.escape(c), small), Paragraph(html.escape(d), small)]
                for a, b, c, d in STRATEGY_TECHNIQUES
            ],
            col_widths=[105, 65, 185, 165],
            hdr_color="#1e293b",
        ),
        Spacer(1, 6),
        Paragraph("4. Custom Tool Design (NetScope Architecture)", h2),
        Paragraph(
            "All discovery, port scanning, banner grabbing, service enumeration, DNS, OS fingerprinting, and risk scoring "
            "modules are implemented natively in Python. Nmap is strictly isolated to post-scan comparison benchmarks.",
            small,
        ),
        Spacer(1, 4),
        _tbl(
            [["Module", "Responsibility"]] + [
                [Paragraph(html.escape(m), small), Paragraph(html.escape(r), small)]
                for m, r in ARCHITECTURE_MODULES
            ],
            col_widths=[145, 375],
            hdr_color="#1e293b",
        ),
        Spacer(1, 6),
        Paragraph("5. Reconnaissance &amp; Enumeration Results", h2),
        Paragraph(
            f"Active Hosts: <b>{summary.get('active_hosts', 0)}</b> | Open Ports: <b>{summary.get('total_open_ports', 0)}</b> | "
            f"Findings: <b>{summary.get('total_findings', 0)}</b> | Peak Risk: <b>{summary.get('max_attack_surface_score', 0)}/100</b>",
            body,
        ),
        Spacer(1, 4),
    ]

    host_rows = [["IP", "MAC", "Hostname", "Method", "OS Guess", "Open", "Risk"]]
    for h in hosts:
        host_rows.append([
            h.get("ip", ""),
            h.get("mac") or "N/A",
            (h.get("hostname") or "Unknown")[:14],
            h.get("method", ""),
            ((h.get("os_profile") or {}).get("os_guess") or "Unknown")[:22],
            str(len(h.get("ports", []))),
            f"{(h.get('risk_assessment') or {}).get('attack_surface_score', 0)} ({(h.get('risk_assessment') or {}).get('risk_rating', '-')})",
        ])
    story.append(_tbl(host_rows, col_widths=[74, 78, 68, 48, 128, 36, 88]))
    story.append(Spacer(1, 6))

    for h in hosts:
        if h.get("ports"):
            story.append(Paragraph(f"<b>Open Services on {html.escape(h['ip'])}:</b>", small))
            p_rows = [["Port", "Proto", "Service", "Version", "Banner"]]
            for p in h["ports"]:
                p_rows.append([
                    str(p["port"]),
                    p["protocol"],
                    str(p.get("service") or ""),
                    Paragraph(html.escape(str(p.get("version") or "-")), small),
                    Paragraph(html.escape((p.get("banner") or "").replace("\n", " ")[:80] or "-"), small),
                ])
            story.append(_tbl(p_rows, col_widths=[40, 38, 84, 120, 238], hdr_color="#0f766e"))
            story.append(Spacer(1, 6))

    story.append(Paragraph("6. Lab Execution Screenshots", h2))
    if screenshots:
        for idx, img in enumerate(screenshots, start=1):
            story.append(Paragraph(f"Figure {idx}: {html.escape(img.name)}", small))
            story.append(RLImage(str(img), width=460, height=270, kind="proportional"))
            story.append(Spacer(1, 6))
    else:
        story.append(
            Paragraph(
                f"No screenshots found in {html.escape(str(SCREENSHOTS_DIR))}. Add PNG/JPG screenshots and re-run.",
                small,
            )
        )

    story.append(Paragraph("7. Prioritized Attack Surface Findings &amp; Recommendations", h2))
    find_rows = [["Severity", "Target", "Port", "Finding", "Recommendation"]]
    for f in (risk_summary.get("prioritized_findings") or [])[:40]:
        find_rows.append([
            f["severity"],
            f["ip"],
            f"{f['protocol']}/{f['port']}",
            Paragraph(html.escape(f["title"]), small),
            Paragraph(html.escape(f["recommendation"]), small),
        ])
    if len(find_rows) > 1:
        story.append(_tbl(find_rows, col_widths=[50, 72, 50, 168, 180], hdr_color="#065f46"))
    else:
        story.append(Paragraph(html.escape(meta.get("empty_findings_note", "No risk findings recorded.")), body))
    story.append(Spacer(1, 6))

    story.append(Paragraph("8. Validation Benchmark vs. Nmap", h2))
    if nmap_val.get("comparisons"):
        nm_rows = [["IP", "NetScope TCP", "Nmap TCP", "Recall", "Precision", "Jaccard", "Ver %"]]
        for c in nmap_val["comparisons"]:
            nm_rows.append([
                c["ip"],
                str(len(c["netscope_open_tcp"])),
                str(len(c["nmap_open_tcp"])),
                f"{c['tcp_recall_pct']}%",
                f"{c['tcp_precision_pct']}%",
                f"{c['tcp_jaccard_pct']}%",
                f"{c['version_detection_pct']}%",
            ])
        story.append(_tbl(nm_rows, col_widths=[95, 72, 72, 68, 72, 72, 69], hdr_color="#1e293b"))
    else:
        story.append(Paragraph("Run with --validate-nmap on Kali Linux to automatically populate Nmap parity metrics.", body))

    story.append(Paragraph("9. Security Considerations &amp; Limitations", h2))
    for lim in limitations:
        story.append(Paragraph(f"• {html.escape(lim)}", small))

    doc.build(story)
    return str(out_path)


def build_template_assessment() -> dict:
    """Create a clean non-fabricated draft assessment for structural report preview."""
    return {
        "metadata": {
            "tool": "NetScope",
            "version": "2.0.0",
            "scan_id": "TEMPLATE_DRAFT",
            "target_network": "192.168.x.0/24 (Pending Live Kali Lab Scan)",
            "strategy": "Discovery:AUTO (ARP->ICMP->TCP_PING) | TCP:CONNECT/SYN | UDP:udp-common",
            "started_at": "Pending Kali Linux Execution",
            "duration_seconds": 0,
            "tcp_ports_scanned": 56,
            "udp_ports_scanned": 20,
            "tcp_mode": "SYN/CONNECT",
            "empty_findings_note": (
                "Pending live Kali Linux + Metasploitable 2 execution. Run ./scripts/run_kali_scan.sh "
                "and python tools/build_final_report.py to auto-populate prioritized findings and recommendations."
            ),
        },
        "scope": {
            "network": "192.168.x.0/24 (RFC 1918 Authorized Lab Subnet)",
            "netmask": "255.255.255.0",
            "prefixlen": 24,
            "total_addresses": 256,
            "usable_hosts": 254,
            "first_address": "192.168.x.0",
            "last_address": "192.168.x.255",
            "first_usable": "192.168.x.1",
            "last_usable": "192.168.x.254",
        },
        "environment": {
            "hostname": "kali (Pending Live Run)",
            "os": "Kali Linux (Virtual Lab Auditor)",
            "primary_ip": "192.168.x.x",
            "default_gateway": "Lab Switch",
            "is_privileged": True,
        },
        "summary": {
            "active_hosts": 0,
            "total_open_ports": 0,
            "total_findings": 0,
            "severity_totals": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "max_attack_surface_score": 0,
        },
        "hosts": [],
        "dns": {"reverse_lookups": [], "domain_intelligence": None},
        "risk_summary": {"prioritized_findings": [], "top_recommendations": []},
        "nmap_validation": None,
        "limitations_and_safety": [
            "Scope is strictly locked to authorized RFC 1918 private IPv4 ranges and capped at 256 addresses per scan.",
            "All probes are non-destructive: zero exploitation, brute-force, or credential tampering is performed.",
            "Raw Layer-2 ARP discovery and TCP SYN half-open scanning require root/CAP_NET_RAW privileges on Linux; unprivileged runs fall back to TCP Connect / ICMP / TCP Ping.",
            "Stateless UDP probes classify unresponsive non-refused ports as OPEN|FILTERED.",
            "OS fingerprinting uses multi-signal passive heuristics (TTL, MAC OUI, banners, port profiles).",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Word (.docx) & PDF Final Report from NetScope scan")
    parser.add_argument("--scan-id", help="Specific Scan ID from SQLite; defaults to latest saved scan")
    parser.add_argument("--screenshots-dir", default=str(SCREENSHOTS_DIR))
    parser.add_argument("--template", action="store_true", help="Generate draft report into docs/ before live Kali scan")
    args = parser.parse_args()

    screenshots = _collect_screenshots(Path(args.screenshots_dir))

    if args.template:
        assessment = build_template_assessment()
        docs_dir = PROJECT_ROOT / "docs"
        docx_out = docs_dir / "NetScope_Project1_Final_Report_Draft.docx"
        pdf_out = docs_dir / "NetScope_Project1_Final_Report_Draft.pdf"
    else:
        db = NetScopeDatabase()
        scan_id = args.scan_id
        if not scan_id:
            scans = db.list_scans(limit=1)
            if not scans:
                print("No saved scans found in SQLite. Run a NetScope scan first.", file=sys.stderr)
                return 1
            scan_id = scans[0]["scan_id"]

        assessment = db.get_assessment(scan_id)
        if not assessment:
            print(f"Scan ID not found: {scan_id}", file=sys.stderr)
            return 1

        docx_out = REPORTS_DIR / f"{scan_id}_Final_Report.docx"
        pdf_out = REPORTS_DIR / f"{scan_id}_Final_Report.pdf"

    try:
        print("DOCX ->", build_final_docx(assessment, screenshots, docx_out))
    except ImportError as exc:
        print(f"DOCX skipped (install python-docx): {exc}", file=sys.stderr)

    try:
        print("PDF  ->", build_final_pdf(assessment, screenshots, pdf_out))
    except ImportError as exc:
        print(f"PDF skipped (install reportlab): {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
