"""
Multi-Format Assessment Report Generator for NetScope.

Exports JSON, CSV, Markdown, Interactive HTML (with dynamic SVG topology map),
PDF (via ReportLab), and Microsoft Word DOCX (via python-docx).
"""

import csv
import html
import json
from pathlib import Path

from app.config.settings import REPORTS_DIR


class ReportGenerator:
    """Generates structured reconnaissance and attack surface deliverables."""

    def __init__(self, output_dir: Path | str = REPORTS_DIR):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def _base_path(self, assessment: dict, suffix: str) -> Path:
        scan_id = assessment.get("metadata", {}).get("scan_id", "NS_report")
        return self.output_dir / f"{scan_id}.{suffix}"

    def export_json(self, assessment: dict, output_path: Path | None = None) -> str:
        path = Path(output_path) if output_path else self._base_path(assessment, "json")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            json.dump(assessment, handle, indent=4, ensure_ascii=False)
        return str(path)

    def export_csv(self, assessment: dict, output_path: Path | None = None) -> str:
        path = Path(output_path) if output_path else self._base_path(assessment, "csv")
        path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "ip",
            "hostname",
            "os_guess",
            "port",
            "protocol",
            "state",
            "service",
            "version",
            "banner",
            "host_risk_rating",
            "host_attack_surface_score",
        ]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for host in assessment.get("hosts", []):
                os_guess = (host.get("os_profile") or {}).get("os_guess")
                risk = host.get("risk_assessment") or {}
                ports = host.get("ports") or []
                if not ports:
                    writer.writerow({
                        "ip": host.get("ip"),
                        "hostname": host.get("hostname"),
                        "os_guess": os_guess,
                        "port": "",
                        "protocol": "",
                        "state": "NO_OPEN_PORTS",
                        "service": "",
                        "version": "",
                        "banner": "",
                        "host_risk_rating": risk.get("risk_rating"),
                        "host_attack_surface_score": risk.get("attack_surface_score"),
                    })
                    continue
                for p in ports:
                    writer.writerow({
                        "ip": host.get("ip"),
                        "hostname": host.get("hostname"),
                        "os_guess": os_guess,
                        "port": p.get("port"),
                        "protocol": p.get("protocol"),
                        "state": p.get("state"),
                        "service": p.get("service"),
                        "version": p.get("version"),
                        "banner": (p.get("banner") or "").replace("\r", " ").replace("\n", " "),
                        "host_risk_rating": risk.get("risk_rating"),
                        "host_attack_surface_score": risk.get("attack_surface_score"),
                    })
        return str(path)

    def export_markdown(self, assessment: dict, output_path: Path | None = None) -> str:
        path = Path(output_path) if output_path else self._base_path(assessment, "md")
        path.parent.mkdir(parents=True, exist_ok=True)

        meta = assessment.get("metadata", {})
        scope = assessment.get("scope", {})
        env = assessment.get("environment", {})
        summary = assessment.get("summary", {})
        hosts = assessment.get("hosts", [])
        risk_summary = assessment.get("risk_summary", {})
        dns_data = assessment.get("dns", {})
        nmap_val = assessment.get("nmap_validation")
        limitations = assessment.get("limitations_and_safety", [])

        lines: list[str] = [
            f"# NetScope Network Reconnaissance & Attack Surface Assessment Report",
            "",
            f"- **Scan ID:** `{meta.get('scan_id')}`",
            f"- **Tool:** {meta.get('tool')} v{meta.get('version')}",
            f"- **Target Network:** `{meta.get('target_network')}`",
            f"- **Strategy:** {meta.get('strategy')}",
            f"- **Started (UTC):** {meta.get('started_at')}",
            f"- **Duration:** {meta.get('duration_seconds')} seconds",
            "",
            "## 1. Executive Summary",
            f"- **Active Hosts Discovered:** {summary.get('active_hosts', 0)}",
            f"- **Total Open Ports:** {summary.get('total_open_ports', 0)}",
            f"- **Total Risk Findings:** {summary.get('total_findings', 0)}",
            f"- **Highest Host Attack Surface Score:** {summary.get('max_attack_surface_score', 0)}/100",
            f"- **Severity Breakdown:** CRITICAL={summary.get('severity_totals', {}).get('CRITICAL', 0)}, "
            f"HIGH={summary.get('severity_totals', {}).get('HIGH', 0)}, "
            f"MEDIUM={summary.get('severity_totals', {}).get('MEDIUM', 0)}, "
            f"LOW={summary.get('severity_totals', {}).get('LOW', 0)}, "
            f"INFO={summary.get('severity_totals', {}).get('INFO', 0)}",
            "",
            "## 2. Scope & IP Addressing Plan",
            f"- **Authorized CIDR:** `{scope.get('network')}` (Netmask: `{scope.get('netmask')}`)",
            f"- **Total Addresses:** {scope.get('total_addresses')} (Usable Hosts: {scope.get('usable_hosts')})",
            f"- **Range:** `{scope.get('first_address')}` – `{scope.get('last_address')}`",
            "- **Authorization Policy:** Restricted strictly to RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) with a 256-address cap.",
            "",
            "## 3. Laboratory Topology & Reconnaissance Environment",
            f"- **Scanner Hostname:** `{env.get('hostname')}` ({env.get('os')})",
            f"- **Scanner Primary IP:** `{env.get('primary_ip')}` | Gateway: `{env.get('default_gateway') or 'N/A'}`",
            f"- **Python Runtime:** {env.get('python_version')} | Privileged Mode: {env.get('is_privileged')}",
            "",
            "## 4. Scanning Strategy & Custom Tool Architecture",
            "NetScope implements its entire reconnaissance pipeline natively in Python without delegating scanning to external binaries:",
            "1. **Scope Guard (`app/core/scope.py`)**: Enforces RFC 1918 private-range compliance before any socket or frame is transmitted.",
            "2. **Multi-Layer Discovery (`app/discovery/`)**: Combines Scapy Layer-2 ARP broadcasts, concurrent ICMP Echo with RTT/TTL parsing, and unprivileged TCP Ping fallback.",
            "3. **Custom Port Engines (`app/scanning/`)**: Threaded TCP Connect / Scapy TCP SYN scanner and protocol-aware UDP prober (DNS, NTP, SNMP, RPCbind, NetBIOS, TFTP, SSDP, mDNS).",
            "4. **Banner & Enumeration (`banner_grabber.py`, `app/enumeration/`)**: Extracts protocol greetings, TLS certificates, SSH KEX algorithms, ONC-RPC dumps, SMBv1 negotiation, FTP anonymous status, and HTTP security headers.",
            "5. **OS & Risk Engine (`app/intelligence/`, `app/risk_engine/`)**: Multi-signal OS fingerprinting and prioritized attack surface scoring.",
            "",
            "## 5. Active Host Inventory & Attack Surface Summary",
            "| IP Address | MAC / Vendor | Hostname | Discovery | OS Guess | Open Ports | Risk Score | Rating |",
            "|---|---|---|---|---|---:|---:|---|",
        ]

        for host in hosts:
            os_prof = host.get("os_profile") or {}
            risk = host.get("risk_assessment") or {}
            mac_vendor = host.get("mac") or "N/A"
            if host.get("vendor"):
                mac_vendor = f"{mac_vendor} ({host['vendor']})"
            lines.append(
                f"| `{host.get('ip')}` | {mac_vendor} | {host.get('hostname') or 'Unknown'} | "
                f"{host.get('method')} | {os_prof.get('os_guess') or 'Unknown'} ({os_prof.get('confidence', 0)}%) | "
                f"{len(host.get('ports', []))} | {risk.get('attack_surface_score', 0)}/100 | **{risk.get('risk_rating', 'MINIMAL')}** |"
            )

        lines.extend(["", "## 6. Exposed Ports, Banners & Service Enumeration"])
        for host in hosts:
            lines.extend([
                f"### Host `{host.get('ip')}` ({(host.get('os_profile') or {}).get('device_role', 'Host')})",
                "| Port | Proto | State | Service | Version / Banner |",
                "|---:|---|---|---|---|",
            ])
            for p in host.get("ports", []):
                ver_banner = p.get("version") or (p.get("banner") or "").replace("\r", " ").replace("\n", " ")[:90] or "-"
                lines.append(f"| {p['port']} | {p['protocol']} | {p['state']} | {p.get('service')} | {ver_banner} |")
            if host.get("enumerations"):
                lines.append("")
                lines.append("**Protocol Enumeration Highlights:**")
                for enum in host["enumerations"]:
                    lines.append(f"- **{enum['protocol']}/{enum['port']} ({enum['service']})**: {enum['summary']}")
            lines.append("")

        # DNS Section
        lines.extend(["## 7. DNS & Network Information Gathering"])
        rev = dns_data.get("reverse_lookups") or []
        if rev:
            lines.append("| IP Address | PTR Status | Records |")
            lines.append("|---|---|---|")
            for item in rev:
                recs = ", ".join(item.get("records") or []) or item.get("error") or "-"
                lines.append(f"| `{item.get('ip')}` | {item.get('status')} | {recs} |")
        else:
            lines.append("No PTR records resolved for discovered hosts.")

        dom = dns_data.get("domain_intelligence")
        if dom:
            lines.extend(["", f"### Domain Records for `{dom.get('domain')}`"])
            for rtype, rdata in (dom.get("records") or {}).items():
                recs = ", ".join(rdata.get("records") or []) or rdata.get("status")
                lines.append(f"- **{rtype}**: {recs}")

        # Risk Findings & Recommendations
        lines.extend(["", "## 8. Prioritized Attack Surface Findings & Recommendations"])
        prioritized = risk_summary.get("prioritized_findings") or []
        if prioritized:
            lines.append("| Severity | Score | Target | Port | Finding | Recommendation |")
            lines.append("|---|---:|---|---:|---|---|")
            for f in prioritized:
                lines.append(
                    f"| **{f['severity']}** | {f['score']} | `{f['ip']}` | {f['protocol']}/{f['port']} | "
                    f"{f['title']} | {f['recommendation']} |"
                )
        else:
            lines.append("No exposed risk findings recorded.")

        lines.extend(["", "### Top Remediation Priorities"])
        for idx, rec in enumerate(risk_summary.get("top_recommendations") or [], start=1):
            lines.append(f"{idx}. {rec}")

        # Nmap Validation Section
        lines.extend(["", "## 9. Validation vs. Nmap"])
        if nmap_val and nmap_val.get("comparisons"):
            lines.append("| Target IP | NetScope Open TCP | Nmap Open TCP | Recall % | Precision % | Jaccard % | NetScope (s) | Nmap (s) |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            for comp in nmap_val["comparisons"]:
                lines.append(
                    f"| `{comp['ip']}` | {len(comp['netscope_open_tcp'])} | {len(comp['nmap_open_tcp'])} | "
                    f"{comp['tcp_recall_pct']}% | {comp['tcp_precision_pct']}% | {comp['tcp_jaccard_pct']}% | "
                    f"{comp.get('netscope_duration_s', '-')} | {comp.get('nmap_duration_s', '-')} |"
                )
        else:
            reason = (nmap_val or {}).get("reason", "Nmap comparison was not requested for this run.")
            lines.append(f"*{reason}*")

        # Security Considerations & Limitations
        lines.extend(["", "## 10. Security Considerations & Limitations"])
        for item in limitations:
            lines.append(f"- {item}")

        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)

    @staticmethod
    def _build_topology_svg(scanner_ip: str | None, hosts: list[dict]) -> str:
        """Render an inline SVG lab topology diagram linking scanner -> switch -> targets."""
        width = 860
        count = max(len(hosts), 1)
        height = max(240, 120 + count * 68)
        scanner_label = html.escape(scanner_ip or "Kali Scanner")

        risk_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#3b82f6",
            "MINIMAL": "#22c55e",
        }

        nodes = [
            f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
            f'style="width:100%;max-width:860px;background:#0f172a;border-radius:10px;border:1px solid #334155;">',
            '<rect x="30" y="85" width="180" height="70" rx="10" fill="#1e293b" stroke="#22c55e" stroke-width="2"/>',
            '<text x="120" y="114" fill="#22c55e" font-size="13" font-weight="bold" text-anchor="middle">NetScope Scanner</text>',
            f'<text x="120" y="135" fill="#e2e8f0" font-size="12" text-anchor="middle">{scanner_label}</text>',
            '<rect x="310" y="90" width="150" height="60" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="2"/>',
            '<text x="385" y="118" fill="#38bdf8" font-size="13" font-weight="bold" text-anchor="middle">Lab Segment</text>',
            '<text x="385" y="136" fill="#94a3b8" font-size="11" text-anchor="middle">Virtual Switch</text>',
            '<line x1="210" y1="120" x2="310" y2="120" stroke="#64748b" stroke-width="2"/>',
        ]

        if not hosts:
            nodes.append('<text x="640" y="125" fill="#94a3b8" font-size="13" text-anchor="middle">No active hosts discovered</text>')
        else:
            start_y = 30
            step = max(62, (height - 60) // len(hosts))
            for idx, host in enumerate(hosts):
                cy = start_y + idx * step + 25
                risk = host.get("risk_assessment") or {}
                rating = risk.get("risk_rating", "MINIMAL")
                color = risk_colors.get(rating, "#22c55e")
                ip_txt = html.escape(host.get("ip", ""))
                os_txt = html.escape(((host.get("os_profile") or {}).get("os_family") or "Unknown")[:22])
                port_cnt = len(host.get("ports", []))
                score = risk.get("attack_surface_score", 0)

                nodes.append(f'<line x1="460" y1="120" x2="540" y2="{cy}" stroke="#64748b" stroke-width="2"/>')
                nodes.append(f'<rect x="540" y="{cy - 24}" width="290" height="48" rx="8" fill="#1e293b" stroke="{color}" stroke-width="2"/>')
                nodes.append(f'<text x="554" y="{cy - 4}" fill="#f8fafc" font-size="12" font-weight="bold">{ip_txt} ({os_txt})</text>')
                nodes.append(
                    f'<text x="554" y="{cy + 14}" fill="{color}" font-size="11">'
                    f'Open Ports: {port_cnt} | Score: {score}/100 | {rating}</text>'
                )

        nodes.append("</svg>")
        return "\n".join(nodes)

    def export_html(self, assessment: dict, output_path: Path | None = None) -> str:
        path = Path(output_path) if output_path else self._base_path(assessment, "html")
        path.parent.mkdir(parents=True, exist_ok=True)

        meta = assessment.get("metadata", {})
        summary = assessment.get("summary", {})
        scope = assessment.get("scope", {})
        env = assessment.get("environment", {})
        hosts = assessment.get("hosts", [])
        risk_summary = assessment.get("risk_summary", {})
        nmap_val = assessment.get("nmap_validation")
        limitations = assessment.get("limitations_and_safety", [])

        topology_svg = self._build_topology_svg(env.get("primary_ip"), hosts)
        sev_totals = summary.get("severity_totals", {})

        host_rows = []
        for host in hosts:
            os_prof = host.get("os_profile") or {}
            risk = host.get("risk_assessment") or {}
            rating = risk.get("risk_rating", "MINIMAL")
            host_rows.append(
                f"<tr><td><code>{html.escape(host.get('ip', ''))}</code></td>"
                f"<td>{html.escape(host.get('mac') or 'N/A')}</td>"
                f"<td>{html.escape(host.get('hostname') or 'Unknown')}</td>"
                f"<td>{html.escape(host.get('method', ''))}</td>"
                f"<td>{html.escape(os_prof.get('os_guess') or 'Unknown')} ({os_prof.get('confidence', 0)}%)</td>"
                f"<td>{len(host.get('ports', []))}</td>"
                f"<td>{risk.get('attack_surface_score', 0)}/100</td>"
                f"<td><span class='badge badge-{rating.lower()}'>{rating}</span></td></tr>"
            )

        finding_rows = []
        for f in risk_summary.get("prioritized_findings", []):
            sev = f["severity"]
            finding_rows.append(
                f"<tr><td><span class='badge badge-{sev.lower()}'>{sev}</span></td>"
                f"<td>{f['score']}</td>"
                f"<td><code>{html.escape(f['ip'])}</code></td>"
                f"<td>{html.escape(f['protocol'])}/{f['port']}</td>"
                f"<td><strong>{html.escape(f['title'])}</strong><br><small>{html.escape(f['rationale'])}</small></td>"
                f"<td>{html.escape(f['recommendation'])}</td></tr>"
            )

        port_sections = []
        for host in hosts:
            rows = []
            for p in host.get("ports", []):
                ver = html.escape(p.get("version") or "-")
                banner = html.escape((p.get("banner") or "").replace("\n", " ")[:140] or "-")
                rows.append(
                    f"<tr><td>{p['port']}</td><td>{p['protocol']}</td><td>{p['state']}</td>"
                    f"<td>{html.escape(p.get('service') or '')}</td><td>{ver}</td><td><code>{banner}</code></td></tr>"
                )
            enum_items = "".join(
                f"<li><strong>{html.escape(e['protocol'])}/{e['port']} ({html.escape(e['service'])})</strong>: {html.escape(e['summary'])}</li>"
                for e in host.get("enumerations", [])
            )
            port_sections.append(
                f"<div class='card'><h3>Host {html.escape(host.get('ip', ''))} — "
                f"{html.escape((host.get('os_profile') or {}).get('device_role', ''))}</h3>"
                f"<table><thead><tr><th>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Version</th><th>Banner</th></tr></thead>"
                f"<tbody>{''.join(rows) or '<tr><td colspan=6>No open ports found</td></tr>'}</tbody></table>"
                + (f"<h4>Protocol Enumeration</h4><ul>{enum_items}</ul>" if enum_items else "")
                + "</div>"
            )

        nmap_html = "<p><em>Nmap validation benchmark was not executed for this scan.</em></p>"
        if nmap_val and nmap_val.get("comparisons"):
            nm_rows = []
            for c in nmap_val["comparisons"]:
                nm_rows.append(
                    f"<tr><td><code>{html.escape(c['ip'])}</code></td>"
                    f"<td>{len(c['netscope_open_tcp'])}</td>"
                    f"<td>{len(c['nmap_open_tcp'])}</td>"
                    f"<td>{c['tcp_recall_pct']}%</td>"
                    f"<td>{c['tcp_precision_pct']}%</td>"
                    f"<td>{c['tcp_jaccard_pct']}%</td>"
                    f"<td>{c.get('netscope_duration_s', '-')}s</td>"
                    f"<td>{c.get('nmap_duration_s', '-')}s</td></tr>"
                )
            nmap_html = (
                "<table><thead><tr><th>IP</th><th>NetScope Open</th><th>Nmap Open</th>"
                "<th>Recall</th><th>Precision</th><th>Jaccard</th><th>NetScope Time</th><th>Nmap Time</th></tr></thead>"
                f"<tbody>{''.join(nm_rows)}</tbody></table>"
            )

        rec_items = "".join(
            f"<li>{html.escape(rec)}</li>" for rec in (risk_summary.get("top_recommendations") or [])
        )
        lim_items = "".join(f"<li>{html.escape(item)}</li>" for item in limitations)

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NetScope Assessment Report - {html.escape(meta.get('scan_id', ''))}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 28px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .header {{ background: linear-gradient(135deg, #064e3b, #0f172a); padding: 24px; border-radius: 12px; border: 1px solid #10b981; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .stat {{ background: #1e293b; padding: 16px; border-radius: 10px; border: 1px solid #334155; }}
  .stat .num {{ font-size: 28px; font-weight: bold; color: #22c55e; }}
  .card {{ background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #0f172a; color: #94a3b8; }}
  code {{ background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #38bdf8; }}
  .badge {{ padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: bold; display: inline-block; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #713f12; color: #fef08a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-info, .badge-minimal {{ background: #14532d; color: #bbf7d0; }}
  @media print {{ body {{ background: #fff; color: #111; }} .card, .stat {{ border-color: #ccc; background: #fafafa; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>NetScope — Network Reconnaissance &amp; Attack Surface Assessment</h1>
    <p><strong>Scan ID:</strong> {html.escape(meta.get('scan_id', ''))} |
       <strong>Target:</strong> {html.escape(meta.get('target_network', ''))} |
       <strong>Strategy:</strong> {html.escape(meta.get('strategy', ''))} |
       <strong>Duration:</strong> {meta.get('duration_seconds', 0)}s</p>
  </div>

  <div class="grid">
    <div class="stat"><div>Active Hosts</div><div class="num">{summary.get('active_hosts', 0)}</div></div>
    <div class="stat"><div>Open Ports</div><div class="num">{summary.get('total_open_ports', 0)}</div></div>
    <div class="stat"><div>Risk Findings</div><div class="num">{summary.get('total_findings', 0)}</div></div>
    <div class="stat"><div>Critical / High</div><div class="num" style="color:#f87171;">{sev_totals.get('CRITICAL', 0)} / {sev_totals.get('HIGH', 0)}</div></div>
    <div class="stat"><div>Peak Host Risk</div><div class="num">{summary.get('max_attack_surface_score', 0)}/100</div></div>
  </div>

  <div class="card">
    <h2>1. Laboratory Topology &amp; Scope</h2>
    <p><strong>Scope:</strong> <code>{html.escape(str(scope.get('network')))}</code> ({scope.get('total_addresses')} addresses, authorized RFC 1918) |
       <strong>Scanner Host:</strong> {html.escape(str(env.get('hostname')))} ({html.escape(str(env.get('os')))})</p>
    {topology_svg}
  </div>

  <div class="card">
    <h2>2. Discovered Hosts Inventory</h2>
    <table><thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Method</th><th>OS Fingerprint</th><th>Open Ports</th><th>Risk Score</th><th>Rating</th></tr></thead>
    <tbody>{''.join(host_rows) or '<tr><td colspan=8>No active hosts found</td></tr>'}</tbody></table>
  </div>

  <h2>3. Port Scan, Banner &amp; Enumeration Results</h2>
  {''.join(port_sections)}

  <div class="card">
    <h2>4. Prioritized Attack Surface Findings</h2>
    <table><thead><tr><th>Severity</th><th>Score</th><th>Target</th><th>Port</th><th>Finding &amp; Rationale</th><th>Recommendation</th></tr></thead>
    <tbody>{''.join(finding_rows) or '<tr><td colspan=6>No risk findings recorded</td></tr>'}</tbody></table>
  </div>

  <div class="card">
    <h2>5. Recommendations for Reducing Service Exposure</h2>
    <ol>{rec_items or '<li>Maintain least-privilege firewall segmentation.</li>'}</ol>
  </div>

  <div class="card">
    <h2>6. Validation Benchmark vs. Nmap</h2>
    {nmap_html}
  </div>

  <div class="card">
    <h2>7. Security Considerations &amp; Limitations</h2>
    <ul>{lim_items}</ul>
  </div>
</div>
</body>
</html>
"""
        path.write_text(doc, encoding="utf-8")
        return str(path)

    def export_pdf(self, assessment: dict, output_path: Path | None = None) -> str:
        """Export a formal multi-page PDF assessment report using ReportLab."""
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        except ImportError as exc:
            raise RuntimeError(
                "ReportLab is required for PDF export. Install with: pip install reportlab"
            ) from exc

        path = Path(output_path) if output_path else self._base_path(assessment, "pdf")
        path.parent.mkdir(parents=True, exist_ok=True)

        meta = assessment.get("metadata", {})
        scope = assessment.get("scope", {})
        env = assessment.get("environment", {})
        summary = assessment.get("summary", {})
        hosts = assessment.get("hosts", [])
        risk_summary = assessment.get("risk_summary", {})
        nmap_val = assessment.get("nmap_validation")
        limitations = assessment.get("limitations_and_safety", [])

        doc = SimpleDocTemplate(
            str(path),
            pagesize=A4,
            leftMargin=36,
            rightMargin=36,
            topMargin=42,
            bottomMargin=42,
            title=f"NetScope Report {meta.get('scan_id', '')}",
        )
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle("NSH1", parent=styles["Heading1"], textColor=colors.HexColor("#065f46"), spaceAfter=10)
        h2 = ParagraphStyle("NSH2", parent=styles["Heading2"], textColor=colors.HexColor("#0f172a"), spaceBefore=12, spaceAfter=6)
        body = styles["BodyText"]
        small = ParagraphStyle("NSSmall", parent=styles["BodyText"], fontSize=8.5, leading=11)

        story = [
            Paragraph("NetScope — Network Reconnaissance &amp; Attack Surface Assessment Report", h1),
            Paragraph(
                f"<b>Scan ID:</b> {html.escape(str(meta.get('scan_id')))} | "
                f"<b>Target:</b> {html.escape(str(meta.get('target_network')))} | "
                f"<b>Duration:</b> {meta.get('duration_seconds')}s",
                body,
            ),
            Paragraph(f"<b>Strategy:</b> {html.escape(str(meta.get('strategy')))}", body),
            Spacer(1, 10),
            Paragraph("1. Scope, Topology &amp; Environment", h2),
            Paragraph(
                f"Authorized Scope: {html.escape(str(scope.get('network')))} ({scope.get('total_addresses')} addresses). "
                f"Scanner Host: {html.escape(str(env.get('hostname')))} ({html.escape(str(env.get('os')))}), "
                f"Primary IP: {html.escape(str(env.get('primary_ip')))}.",
                body,
            ),
            Spacer(1, 8),
            Paragraph("2. Executive Summary &amp; Active Host Inventory", h2),
            Paragraph(
                f"Active Hosts: <b>{summary.get('active_hosts', 0)}</b> | "
                f"Open Ports: <b>{summary.get('total_open_ports', 0)}</b> | "
                f"Findings: <b>{summary.get('total_findings', 0)}</b> | "
                f"Peak Risk Score: <b>{summary.get('max_attack_surface_score', 0)}/100</b>",
                body,
            ),
            Spacer(1, 6),
        ]

        host_table_data = [["IP Address", "Hostname", "Method", "OS Guess", "Open", "Risk"]]
        for host in hosts:
            os_prof = host.get("os_profile") or {}
            risk = host.get("risk_assessment") or {}
            host_table_data.append([
                host.get("ip", ""),
                (host.get("hostname") or "Unknown")[:18],
                host.get("method", ""),
                (os_prof.get("os_guess") or "Unknown")[:26],
                str(len(host.get("ports", []))),
                f"{risk.get('attack_surface_score', 0)} ({risk.get('risk_rating', 'MINIMAL')})",
            ])

        t_hosts = Table(host_table_data, repeatRows=1, colWidths=[85, 85, 58, 155, 40, 85])
        t_hosts.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(t_hosts)
        story.append(Spacer(1, 10))

        story.append(Paragraph("3. Exposed Services &amp; Prioritized Findings", h2))
        find_data = [["Sev", "Target", "Port", "Finding", "Recommendation"]]
        for f in (risk_summary.get("prioritized_findings") or [])[:40]:
            find_data.append([
                f["severity"],
                f["ip"],
                f"{f['protocol']}/{f['port']}",
                Paragraph(html.escape(f["title"]), small),
                Paragraph(html.escape(f["recommendation"]), small),
            ])
        if len(find_data) > 1:
            t_find = Table(find_data, repeatRows=1, colWidths=[48, 72, 52, 165, 175])
            t_find.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#065f46")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(t_find)
        else:
            story.append(Paragraph("No exposed risk findings recorded.", body))

        story.append(Spacer(1, 10))
        story.append(Paragraph("4. Validation vs. Nmap", h2))
        if nmap_val and nmap_val.get("comparisons"):
            nm_data = [["Target IP", "NetScope TCP", "Nmap TCP", "Recall", "Precision", "Jaccard"]]
            for c in nmap_val["comparisons"]:
                nm_data.append([
                    c["ip"],
                    str(len(c["netscope_open_tcp"])),
                    str(len(c["nmap_open_tcp"])),
                    f"{c['tcp_recall_pct']}%",
                    f"{c['tcp_precision_pct']}%",
                    f"{c['tcp_jaccard_pct']}%",
                ])
            t_nm = Table(nm_data, repeatRows=1, colWidths=[100, 80, 80, 80, 80, 80])
            t_nm.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]))
            story.append(t_nm)
        else:
            story.append(Paragraph("Nmap comparison benchmark not executed in this run.", body))

        story.append(Spacer(1, 10))
        story.append(Paragraph("5. Security Considerations &amp; Limitations", h2))
        for item in limitations:
            story.append(Paragraph(f"• {html.escape(item)}", small))

        doc.build(story)
        return str(path)

    def export_docx(self, assessment: dict, output_path: Path | None = None) -> str:
        """Export an editable Word (.docx) report using python-docx."""
        try:
            from docx import Document
        except ImportError as exc:
            raise RuntimeError(
                "python-docx is required for Word export. Install with: pip install python-docx"
            ) from exc

        path = Path(output_path) if output_path else self._base_path(assessment, "docx")
        path.parent.mkdir(parents=True, exist_ok=True)

        meta = assessment.get("metadata", {})
        scope = assessment.get("scope", {})
        env = assessment.get("environment", {})
        summary = assessment.get("summary", {})
        hosts = assessment.get("hosts", [])
        risk_summary = assessment.get("risk_summary", {})
        nmap_val = assessment.get("nmap_validation")
        limitations = assessment.get("limitations_and_safety", [])

        doc = Document()
        doc.add_heading("NetScope — Network Reconnaissance & Attack Surface Assessment", level=0)
        doc.add_paragraph(
            f"Scan ID: {meta.get('scan_id')} | Target: {meta.get('target_network')} | "
            f"Strategy: {meta.get('strategy')} | Duration: {meta.get('duration_seconds')}s"
        )

        doc.add_heading("1. Scope, Topology & Environment", level=1)
        doc.add_paragraph(
            f"Authorized Network: {scope.get('network')} (Netmask {scope.get('netmask')}, "
            f"{scope.get('total_addresses')} addresses). Scanner: {env.get('hostname')} "
            f"({env.get('os')}), Primary IP {env.get('primary_ip')}."
        )

        doc.add_heading("2. Active Hosts & Attack Surface Summary", level=1)
        doc.add_paragraph(
            f"Active Hosts: {summary.get('active_hosts', 0)} | "
            f"Open Ports: {summary.get('total_open_ports', 0)} | "
            f"Risk Findings: {summary.get('total_findings', 0)} | "
            f"Peak Risk Score: {summary.get('max_attack_surface_score', 0)}/100"
        )

        table = doc.add_table(rows=1, cols=6)
        hdr = table.rows[0].cells
        for i, title in enumerate(["IP Address", "MAC", "Hostname", "OS Guess", "Open Ports", "Risk"]):
            hdr[i].text = title
        for host in hosts:
            row = table.add_row().cells
            row[0].text = str(host.get("ip", ""))
            row[1].text = str(host.get("mac") or "N/A")
            row[2].text = str(host.get("hostname") or "Unknown")
            row[3].text = str((host.get("os_profile") or {}).get("os_guess") or "Unknown")
            row[4].text = str(len(host.get("ports", [])))
            risk = host.get("risk_assessment") or {}
            row[5].text = f"{risk.get('attack_surface_score', 0)} ({risk.get('risk_rating', 'MINIMAL')})"

        doc.add_heading("3. Prioritized Findings & Recommendations", level=1)
        for f in risk_summary.get("prioritized_findings", []):
            doc.add_paragraph(
                f"[{f['severity']} | {f['score']}] {f['ip']} ({f['protocol']}/{f['port']}): "
                f"{f['title']} — Recommendation: {f['recommendation']}",
                style="List Bullet",
            )

        doc.add_heading("4. Validation vs. Nmap", level=1)
        if nmap_val and nmap_val.get("comparisons"):
            for c in nmap_val["comparisons"]:
                doc.add_paragraph(
                    f"{c['ip']}: NetScope={len(c['netscope_open_tcp'])}, Nmap={len(c['nmap_open_tcp'])}, "
                    f"Recall={c['tcp_recall_pct']}%, Precision={c['tcp_precision_pct']}%, Jaccard={c['tcp_jaccard_pct']}%"
                )
        else:
            doc.add_paragraph("Nmap validation benchmark not executed in this run.")

        doc.add_heading("5. Limitations & Safety Controls", level=1)
        for item in limitations:
            doc.add_paragraph(item, style="List Bullet")

        doc.save(str(path))
        return str(path)
