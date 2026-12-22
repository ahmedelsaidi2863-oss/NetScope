import json
from pathlib import Path
from unittest.mock import patch

from app.core.assessment_workflow import ReconWorkflow
from app.database.storage import NetScopeDatabase
from app.reporting.report_generator import ReportGenerator


def test_full_workflow_db_and_reports(tmp_path):
    db = NetScopeDatabase(db_path=tmp_path / "test_netscope.db")
    workflow = ReconWorkflow(timeout=1.0, max_workers=5, db=db)

    fake_hosts = [{
        "ip": "192.168.246.136",
        "mac": "00:0c:29:fa:dd:2a",
        "vendor": "VMware, Inc.",
        "hostname": "metasploitable",
        "method": "ARP",
        "status": "UP",
        "rtt_ms": 0.8,
        "ttl": 64,
    }]

    fake_tcp = [
        {"ip": "192.168.246.136", "port": 21, "protocol": "TCP", "state": "OPEN", "service": "FTP", "scan_mode": "CONNECT", "latency_ms": 1.2},
        {"ip": "192.168.246.136", "port": 80, "protocol": "TCP", "state": "OPEN", "service": "HTTP", "scan_mode": "CONNECT", "latency_ms": 1.4},
    ]
    fake_banners = [
        {"ip": "192.168.246.136", "port": 21, "protocol": "TCP", "service": "FTP", "banner": "220 (vsFTPd 2.3.4)", "version": "vsFTPd 2.3.4", "tls_info": None, "state": "OPEN"},
        {"ip": "192.168.246.136", "port": 80, "protocol": "TCP", "service": "HTTP", "banner": "Server: Apache/2.2.8 (Ubuntu)", "version": "Apache/2.2.8", "tls_info": None, "state": "OPEN"},
    ]
    fake_enums = [
        {"ip": "192.168.246.136", "port": 21, "protocol": "TCP", "service": "FTP", "summary": "Anonymous login ALLOWED", "details": {}, "indicators": ["ftp_anonymous_login"]},
        {"ip": "192.168.246.136", "port": 80, "protocol": "TCP", "service": "HTTP", "summary": "HTTP/1.1 200 OK", "details": {"missing_security_headers": ["x-frame-options"]}, "indicators": ["missing_security_headers"]},
    ]
    fake_reverse = [{"ip": "192.168.246.136", "record_type": "PTR", "records": ["metasploitable.local."], "status": "SUCCESS", "error": None}]

    with (
        patch("app.core.assessment_workflow.DiscoveryManager.discover", return_value=fake_hosts),
        patch("app.core.assessment_workflow.TCPScanner.scan", return_value=fake_tcp),
        patch("app.core.assessment_workflow.BannerGrabber.scan", return_value=fake_banners),
        patch("app.core.assessment_workflow.UDPScanner.scan", return_value=[]),
        patch("app.core.assessment_workflow.ServiceEnumerator.enumerate_host", return_value=fake_enums),
        patch("app.core.assessment_workflow.DNSGatherer.reverse_sweep", return_value=fake_reverse),
    ):
        assessment = workflow.run_assessment(
            target_network="192.168.246.136/32",
            tcp_port_spec="21,80",
            udp_port_spec=None,
            run_nmap_validation=False,
        )

    assert assessment["summary"]["active_hosts"] == 1
    assert assessment["summary"]["total_open_ports"] == 2
    assert assessment["summary"]["severity_totals"]["CRITICAL"] >= 1

    scan_id = assessment["metadata"]["scan_id"]
    history = db.list_scans()
    assert len(history) == 1
    assert history[0]["scan_id"] == scan_id

    loaded = db.get_assessment(scan_id)
    assert loaded is not None
    assert loaded["metadata"]["target_network"] == "192.168.246.136/32"

    # Verify all report formats
    reporter = ReportGenerator(output_dir=tmp_path / "reports")
    json_p = Path(reporter.export_json(assessment))
    csv_p = Path(reporter.export_csv(assessment))
    md_p = Path(reporter.export_markdown(assessment))
    html_p = Path(reporter.export_html(assessment))

    assert json_p.is_file()
    assert csv_p.is_file()
    assert md_p.is_file()
    assert html_p.is_file()

    assert "vsFTPd 2.3.4" in md_p.read_text(encoding="utf-8")
    assert "<svg" in html_p.read_text(encoding="utf-8")
    parsed_json = json.loads(json_p.read_text(encoding="utf-8"))
    assert parsed_json["metadata"]["scan_id"] == scan_id

    # PDF export (ReportLab is installed in this environment)
    pdf_p = Path(reporter.export_pdf(assessment))
    assert pdf_p.is_file()
    assert pdf_p.stat().st_size > 1000

    # Final academic PDF builder smoke check
    from tools.build_final_report import build_final_pdf

    final_pdf = Path(build_final_pdf(assessment, [], tmp_path / "reports" / "final.pdf"))
    assert final_pdf.is_file()
    assert final_pdf.stat().st_size > 1000
