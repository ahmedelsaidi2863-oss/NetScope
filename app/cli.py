"""
NetScope Command-Line Interface (CLI).

Enables headless execution on Kali Linux for automated reconnaissance,
Nmap validation benchmarking, history inspection, and multi-format report export.
"""

import argparse
import json
import sys

from app.config.settings import APP_NAME, APP_VERSION
from app.core.assessment_workflow import ReconWorkflow
from app.core.scope import ScopeValidationError
from app.database.storage import NetScopeDatabase
from app.discovery.discovery_manager import DiscoveryManager
from app.reporting.report_generator import ReportGenerator
from app.scanning.dns_gatherer import DNSGatherer
from app.utils.network_info import collect_environment_info


def _print_progress(pct: int, stage: str, msg: str) -> None:
    print(f"[{pct:3d}%] {stage}: {msg}", flush=True)


def _cmd_env(_args: argparse.Namespace) -> int:
    info = collect_environment_info()
    print(json.dumps(info, indent=2))
    return 0


def _cmd_discover(args: argparse.Namespace) -> int:
    manager = DiscoveryManager(timeout=args.timeout)
    hosts = manager.discover(args.target, method=args.method, interface=args.interface)
    print(f"\nDiscovered {len(hosts)} active host(s) in {args.target}:")
    for h in hosts:
        print(
            f"  - {h['ip']:15s} | MAC: {(h.get('mac') or 'N/A'):17s} | "
            f"Vendor: {(h.get('vendor') or 'N/A'):20s} | Method: {h.get('method'):8s} | "
            f"TTL: {str(h.get('ttl') or '-'):3s} | Hostname: {h.get('hostname') or 'Unknown'}"
        )
    return 0


def _cmd_dns(args: argparse.Namespace) -> int:
    gatherer = DNSGatherer(timeout=args.timeout)
    if args.reverse:
        res = gatherer.reverse_lookup(args.target)
    else:
        res = gatherer.gather_extended(args.target)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    workflow = ReconWorkflow(timeout=args.timeout, max_workers=args.workers)
    assessment = workflow.run_assessment(
        target_network=args.target,
        discovery_method=args.method,
        tcp_port_spec=args.ports,
        tcp_mode=args.tcp_mode,
        udp_port_spec=None if args.no_udp else args.udp_ports,
        domain=args.domain,
        interface=args.interface,
        run_nmap_validation=args.validate_nmap,
        save_to_db=not args.no_db,
        progress_callback=_print_progress,
    )

    summary = assessment["summary"]
    print("\n" + "=" * 68)
    print(f"{APP_NAME} v{APP_VERSION} Assessment Complete — Scan ID: {assessment['metadata']['scan_id']}")
    print("=" * 68)
    print(
        f"Active Hosts: {summary['active_hosts']} | Open Ports: {summary['total_open_ports']} | "
        f"Findings: {summary['total_findings']} | Peak Risk: {summary['max_attack_surface_score']}/100"
    )

    for host in assessment["hosts"]:
        os_prof = host.get("os_profile") or {}
        risk = host.get("risk_assessment") or {}
        print(
            f"\nHost {host['ip']} ({host.get('hostname') or 'Unknown'}) — "
            f"OS: {os_prof.get('os_guess')} ({os_prof.get('confidence')}%) — "
            f"Risk: {risk.get('attack_surface_score')}/100 [{risk.get('risk_rating')}]"
        )
        for p in host.get("ports", []):
            ver = p.get("version") or "-"
            print(f"    {p['protocol']:3s}/{p['port']:<5d} {p['state']:5s} {str(p.get('service')):16s} {ver}")

    formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    reporter = ReportGenerator()
    export_map = {
        "json": reporter.export_json,
        "csv": reporter.export_csv,
        "md": reporter.export_markdown,
        "html": reporter.export_html,
        "pdf": reporter.export_pdf,
        "docx": reporter.export_docx,
    }
    print("\nGenerated Reports:")
    for fmt in formats:
        fn = export_map.get(fmt)
        if not fn:
            print(f"  [!] Unknown format skipped: {fmt}")
            continue
        try:
            out_path = fn(assessment)
            print(f"  [+] {fmt.upper():4s} -> {out_path}")
        except Exception as exc:
            print(f"  [!] {fmt.upper():4s} failed: {exc}")

    return 0


def _cmd_history(_args: argparse.Namespace) -> int:
    db = NetScopeDatabase()
    scans = db.list_scans(limit=25)
    if not scans:
        print("No saved scans in database.")
        return 0
    for s in scans:
        print(
            f"{s['scan_id']} | {s['target_network']:18s} | Hosts: {s['total_hosts']:2d} | "
            f"Open Ports: {s['total_open_ports']:3d} | Peak Risk: {s['max_risk_score']:3d}/100 | "
            f"{s['started_at']}"
        )
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    db = NetScopeDatabase()
    assessment = db.get_assessment(args.scan_id)
    if not assessment:
        print(f"Scan ID not found: {args.scan_id}", file=sys.stderr)
        return 1

    reporter = ReportGenerator()
    export_map = {
        "json": reporter.export_json,
        "csv": reporter.export_csv,
        "md": reporter.export_markdown,
        "html": reporter.export_html,
        "pdf": reporter.export_pdf,
        "docx": reporter.export_docx,
    }
    for fmt in [f.strip().lower() for f in args.formats.split(",") if f.strip()]:
        fn = export_map.get(fmt)
        if fn:
            print(f"{fmt.upper()}: {fn(assessment)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="NetScope — Custom Python Network Reconnaissance & Attack Surface Assessment Tool",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("env", help="Display local Kali/host network & dependency readiness")

    p_disc = sub.add_parser("discover", help="Run host discovery (ARP, ICMP, TCP_PING, AUTO)")
    p_disc.add_argument("target", help="Authorized RFC 1918 IPv4 CIDR (e.g. 192.168.246.0/24)")
    p_disc.add_argument("--method", default="AUTO", choices=["AUTO", "ARP", "ICMP", "TCP_PING"])
    p_disc.add_argument("--interface", default=None)
    p_disc.add_argument("--timeout", type=float, default=1.5)

    p_dns = sub.add_parser("dns", help="Run DNS forward or reverse lookup")
    p_dns.add_argument("target", help="Domain name or IPv4 address with --reverse")
    p_dns.add_argument("--reverse", action="store_true")
    p_dns.add_argument("--timeout", type=float, default=2.0)

    p_scan = sub.add_parser("scan", help="Run full end-to-end reconnaissance & attack surface assessment")
    p_scan.add_argument("target", help="Authorized RFC 1918 IPv4 IP or CIDR (e.g. 192.168.246.136/32)")
    p_scan.add_argument("--method", default="AUTO", choices=["AUTO", "ARP", "ICMP", "TCP_PING"])
    p_scan.add_argument("--ports", default="standard", help="Preset (quick, standard, well-known) or range (e.g. 1-1024)")
    p_scan.add_argument("--tcp-mode", default="CONNECT", choices=["CONNECT", "SYN"])
    p_scan.add_argument("--udp-ports", default="udp-common", help="UDP preset or port list")
    p_scan.add_argument("--no-udp", action="store_true", help="Skip UDP scanning")
    p_scan.add_argument("--domain", default=None, help="Optional domain for DNS intelligence")
    p_scan.add_argument("--interface", default=None, help="Network interface for ARP discovery")
    p_scan.add_argument("--timeout", type=float, default=1.5)
    p_scan.add_argument("--workers", type=int, default=20)
    p_scan.add_argument("--validate-nmap", action="store_true", help="Run Nmap comparison benchmark")
    p_scan.add_argument("--formats", default="json,md,html", help="Comma-separated export formats: json,csv,md,html,pdf,docx")
    p_scan.add_argument("--no-db", action="store_true", help="Do not persist scan to SQLite")

    sub.add_parser("history", help="List previously saved assessments from SQLite")

    p_exp = sub.add_parser("export", help="Re-export a saved scan by scan_id")
    p_exp.add_argument("scan_id", help="Scan ID (e.g. NS_20261218_120000)")
    p_exp.add_argument("--formats", default="json,md,html,pdf,docx")

    return parser


def run_cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        dispatch = {
            "env": _cmd_env,
            "discover": _cmd_discover,
            "dns": _cmd_dns,
            "scan": _cmd_scan,
            "history": _cmd_history,
            "export": _cmd_export,
        }
        return dispatch[args.command](args)
    except (ScopeValidationError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
