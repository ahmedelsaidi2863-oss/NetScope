import json

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.config.settings import APP_NAME, APP_VERSION
from app.core.assessment_workflow import ReconWorkflow
from app.core.logger import logger
from app.core.scope import ScopeValidationError, get_target_summary
from app.database.storage import NetScopeDatabase
from app.discovery.discovery_manager import DiscoveryManager
from app.discovery.result_exporter import export_results
from app.intelligence.nmap_validator import NmapValidator
from app.reporting.report_generator import ReportGenerator
from app.scanning.dns_gatherer import DNSGatherer
from app.utils.network_info import collect_environment_info

SEVERITY_COLORS = {
    "CRITICAL": "#FCA5A5",
    "HIGH": "#FDBA74",
    "MEDIUM": "#FDE047",
    "LOW": "#93C5FD",
    "INFO": "#86EFAC",
    "MINIMAL": "#86EFAC",
}


class DiscoveryWorker(QThread):
    results_ready = Signal(list)
    error_occurred = Signal(str)

    def __init__(self, network: str, method: str, interface: str | None = None):
        super().__init__()
        self.network = network
        self.method = method
        self.interface = interface or None

    def run(self):
        try:
            results = DiscoveryManager().discover(
                network=self.network,
                method=self.method,
                interface=self.interface,
            )
            self.results_ready.emit(results)
        except Exception as error:
            logger.exception("Discovery failed")
            self.error_occurred.emit(str(error))


class AssessmentWorker(QThread):
    progress_updated = Signal(int, str, str)
    assessment_ready = Signal(dict)
    error_occurred = Signal(str)

    def __init__(
        self,
        target_network: str,
        discovery_method: str,
        tcp_port_spec: str,
        tcp_mode: str,
        udp_port_spec: str | None,
        domain: str | None,
        interface: str | None,
        run_nmap_validation: bool,
    ):
        super().__init__()
        self.target_network = target_network
        self.discovery_method = discovery_method
        self.tcp_port_spec = tcp_port_spec
        self.tcp_mode = tcp_mode
        self.udp_port_spec = udp_port_spec
        self.domain = domain or None
        self.interface = interface or None
        self.run_nmap_validation = run_nmap_validation

    def run(self):
        try:
            workflow = ReconWorkflow(timeout=1.5, max_workers=20)
            assessment = workflow.run_assessment(
                target_network=self.target_network,
                discovery_method=self.discovery_method,
                tcp_port_spec=self.tcp_port_spec,
                tcp_mode=self.tcp_mode,
                udp_port_spec=self.udp_port_spec,
                domain=self.domain,
                interface=self.interface,
                run_nmap_validation=self.run_nmap_validation,
                progress_callback=lambda pct, st, msg: self.progress_updated.emit(pct, st, msg),
            )
            self.assessment_ready.emit(assessment)
        except Exception as error:
            logger.exception("Full assessment failed")
            self.error_occurred.emit(str(error))


class DNSWorker(QThread):
    dns_ready = Signal(dict)
    error_occurred = Signal(str)

    def __init__(self, target: str, reverse: bool = False):
        super().__init__()
        self.target = target
        self.reverse = reverse

    def run(self):
        try:
            gatherer = DNSGatherer()
            res = gatherer.reverse_lookup(self.target) if self.reverse else gatherer.gather_extended(self.target)
            self.dns_ready.emit(res)
        except Exception as error:
            self.error_occurred.emit(str(error))


class MainWindow(QMainWindow):
    """NetScope PySide6 Security Console covering Discovery, Port/Banner/Enum, DNS/OS, Risk & Reports."""

    def __init__(self):
        super().__init__()
        self.discovery_thread: DiscoveryWorker | None = None
        self.assessment_thread: AssessmentWorker | None = None
        self.dns_thread: DNSWorker | None = None

        self.discovery_results: list[dict] = []
        self.current_assessment: dict | None = None
        self.validated_network: str | None = None
        self.db = NetScopeDatabase()
        self.reporter = ReportGenerator()

        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} — Reconnaissance & Attack Surface Console")
        self.resize(1240, 820)
        self._apply_theme()
        self._build_ui()
        self._refresh_environment_banner()
        self._refresh_history_table()

    def _apply_theme(self):
        self.setStyleSheet("""
            QMainWindow, QWidget { background-color: #0F172A; color: #F8FAFC; font-family: 'Segoe UI', sans-serif; }
            QLabel { color: #E2E8F0; font-size: 13px; }
            QLineEdit, QComboBox, QTextEdit {
                background-color: #1E293B; color: #F8FAFC; border: 1px solid #334155;
                border-radius: 6px; padding: 8px; font-size: 13px;
            }
            QComboBox QAbstractItemView { background-color: #1E293B; color: white; selection-background-color: #15803D; }
            QPushButton {
                background-color: #16A34A; color: white; border: none;
                border-radius: 6px; padding: 9px 15px; font-weight: bold; font-size: 13px;
            }
            QPushButton:hover { background-color: #15803D; }
            QPushButton:disabled { background-color: #475569; color: #94A3B8; }
            QPushButton#secondary { background-color: #0284C7; }
            QPushButton#secondary:hover { background-color: #0369A1; }
            QFrame#panel { background-color: #1E293B; border: 1px solid #334155; border-radius: 10px; }
            QTabWidget::pane { border: 1px solid #334155; border-radius: 8px; background-color: #0F172A; }
            QTabBar::tab {
                background-color: #1E293B; color: #94A3B8; padding: 10px 18px;
                border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 4px; font-weight: bold;
            }
            QTabBar::tab:selected { background-color: #16A34A; color: white; }
            QTableWidget {
                background-color: #1E293B; color: #F8FAFC; gridline-color: #334155;
                border: 1px solid #334155; border-radius: 6px; font-size: 12px;
            }
            QHeaderView::section {
                background-color: #0F172A; color: #94A3B8; padding: 7px; border: none; font-weight: bold;
            }
            QProgressBar { background-color: #334155; border-radius: 5px; height: 12px; text-align: center; }
            QProgressBar::chunk { background-color: #22C55E; border-radius: 5px; }
            QCheckBox { color: #E2E8F0; font-size: 13px; spacing: 6px; }
        """)

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(20, 16, 20, 14)
        root.setSpacing(12)

        # Header Bar
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel(f"{APP_NAME} v{APP_VERSION}")
        title.setStyleSheet("font-size: 26px; font-weight: bold; color: #22C55E;")
        subtitle = QLabel("Custom Python Network Reconnaissance, Service Enumeration & Attack Surface Assessment")
        subtitle.setStyleSheet("color: #94A3B8; font-size: 13px;")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box)
        header_row.addStretch()

        self.env_badge = QLabel("Environment: Checking...")
        self.env_badge.setStyleSheet(
            "background-color: #1E293B; border: 1px solid #334155; border-radius: 6px; padding: 8px 12px; color: #38BDF8;"
        )
        header_row.addWidget(self.env_badge)
        root.addLayout(header_row)

        # Global Progress Bar
        progress_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.status_banner = QLabel("Ready — configure an authorized RFC 1918 target to begin.")
        self.status_banner.setStyleSheet("color: #38BDF8; font-weight: bold;")
        progress_row.addWidget(self.progress_bar, 2)
        progress_row.addWidget(self.status_banner, 3)
        root.addLayout(progress_row)

        # Tabs
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        self._build_discovery_tab()
        self._build_ports_tab()
        self._build_dns_os_tab()
        self._build_risk_tab()
        self._build_reports_tab()

        footer = QLabel(f"{APP_NAME} v{APP_VERSION} | Authorized RFC 1918 Laboratory Assessment Only | Pure Python Engine")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet("color: #64748B; font-size: 11px;")
        root.addWidget(footer)

    def _build_discovery_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        # Target & Strategy Config Panel
        panel = QFrame()
        panel.setObjectName("panel")
        p_layout = QVBoxLayout(panel)
        p_layout.setContentsMargins(16, 16, 16, 16)
        p_layout.setSpacing(10)

        row1 = QHBoxLayout()
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Authorized IPv4 IP or CIDR (e.g. 192.168.246.0/24 or 192.168.246.136/32)")
        self.validate_button = QPushButton("Validate Scope")
        self.validate_button.clicked.connect(self.validate_target)
        row1.addWidget(QLabel("Target Scope:"))
        row1.addWidget(self.target_input, 3)
        row1.addWidget(self.validate_button)
        p_layout.addLayout(row1)

        self.scope_details_label = QLabel("Scope status: Waiting for validation...")
        self.scope_details_label.setStyleSheet("color: #94A3B8;")
        p_layout.addWidget(self.scope_details_label)

        row2 = QHBoxLayout()
        self.method_combo = QComboBox()
        self.method_combo.addItems(["AUTO", "ARP", "ICMP", "TCP_PING"])
        self.interface_input = QLineEdit()
        self.interface_input.setPlaceholderText("Interface (optional, e.g. eth0)")

        self.ports_combo = QComboBox()
        self.ports_combo.setEditable(True)
        self.ports_combo.addItems(["standard", "quick", "well-known", "21,22,23,25,53,80,111,139,445,3306,8080"])

        self.tcp_mode_combo = QComboBox()
        self.tcp_mode_combo.addItems(["CONNECT", "SYN"])

        self.udp_checkbox = QCheckBox("Include UDP (udp-common)")
        self.udp_checkbox.setChecked(True)
        self.nmap_checkbox = QCheckBox("Benchmark vs Nmap")
        self.nmap_checkbox.setChecked(False)

        row2.addWidget(QLabel("Discovery:"))
        row2.addWidget(self.method_combo)
        row2.addWidget(QLabel("Iface:"))
        row2.addWidget(self.interface_input, 1)
        row2.addWidget(QLabel("TCP Ports:"))
        row2.addWidget(self.ports_combo, 2)
        row2.addWidget(QLabel("TCP Mode:"))
        row2.addWidget(self.tcp_mode_combo)
        row2.addWidget(self.udp_checkbox)
        row2.addWidget(self.nmap_checkbox)
        p_layout.addLayout(row2)

        btn_row = QHBoxLayout()
        self.start_discovery_btn = QPushButton("Discovery Only")
        self.start_discovery_btn.setObjectName("secondary")
        self.start_discovery_btn.clicked.connect(self.start_discovery)

        self.run_assessment_btn = QPushButton("Run Full Reconnaissance Assessment")
        self.run_assessment_btn.clicked.connect(self.start_full_assessment)

        self.export_discovery_btn = QPushButton("Export Discovery JSON")
        self.export_discovery_btn.setEnabled(False)
        self.export_discovery_btn.clicked.connect(self.export_discovery_results)

        btn_row.addWidget(self.start_discovery_btn)
        btn_row.addWidget(self.run_assessment_btn, 2)
        btn_row.addWidget(self.export_discovery_btn)
        p_layout.addLayout(btn_row)

        layout.addWidget(panel)

        self.hosts_table = self._make_table(["IP Address", "MAC Address", "Vendor", "Hostname", "Method", "RTT (ms)", "TTL", "OS Guess", "Risk"])
        layout.addWidget(self.hosts_table, 1)
        self.tabs.addTab(tab, "1. Scope && Discovery")

    def _build_ports_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.ports_table = self._make_table(["IP", "Port", "Proto", "State", "Service", "Version", "Banner / Protocol Enumeration"])
        layout.addWidget(self.ports_table)
        self.tabs.addTab(tab, "2. Ports, Banners && Enumeration")

    def _build_dns_os_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        dns_panel = QFrame()
        dns_panel.setObjectName("panel")
        d_layout = QHBoxLayout(dns_panel)
        d_layout.setContentsMargins(14, 14, 14, 14)

        self.dns_input = QLineEdit()
        self.dns_input.setPlaceholderText("Domain (e.g. example.local) or IP for PTR lookup")
        self.dns_reverse_chk = QCheckBox("Reverse PTR")
        self.dns_run_btn = QPushButton("Run DNS Query")
        self.dns_run_btn.clicked.connect(self.start_dns_query)

        d_layout.addWidget(QLabel("DNS Target:"))
        d_layout.addWidget(self.dns_input, 2)
        d_layout.addWidget(self.dns_reverse_chk)
        d_layout.addWidget(self.dns_run_btn)
        layout.addWidget(dns_panel)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.os_detail_text = QTextEdit()
        self.os_detail_text.setReadOnly(True)
        self.os_detail_text.setPlaceholderText("OS Fingerprinting & Host Role profiles will appear here after an assessment...")

        self.dns_detail_text = QTextEdit()
        self.dns_detail_text.setReadOnly(True)
        self.dns_detail_text.setPlaceholderText("DNS record lookups and PTR reverse sweep results will appear here...")

        splitter.addWidget(self.os_detail_text)
        splitter.addWidget(self.dns_detail_text)
        layout.addWidget(splitter, 1)
        self.tabs.addTab(tab, "3. DNS && OS Intelligence")

    def _build_risk_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.risk_kpi_label = QLabel("No assessment executed yet.")
        self.risk_kpi_label.setStyleSheet(
            "background-color: #1E293B; border: 1px solid #334155; border-radius: 8px; padding: 12px; font-weight: bold;"
        )
        layout.addWidget(self.risk_kpi_label)

        self.findings_table = self._make_table(["Severity", "Score", "Host IP", "Port", "Finding", "Recommendation"])
        layout.addWidget(self.findings_table, 2)

        self.recommendations_text = QTextEdit()
        self.recommendations_text.setReadOnly(True)
        self.recommendations_text.setMaximumHeight(160)
        self.recommendations_text.setPlaceholderText("Prioritized hardening recommendations will appear here...")
        layout.addWidget(self.recommendations_text, 1)
        self.tabs.addTab(tab, "4. Attack Surface && Risk")

    def _build_reports_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        export_panel = QFrame()
        export_panel.setObjectName("panel")
        e_layout = QHBoxLayout(export_panel)
        e_layout.setContentsMargins(14, 14, 14, 14)

        for label, fmt in [
            ("Export HTML (Topology)", "html"),
            ("Export PDF Report", "pdf"),
            ("Export Word (DOCX)", "docx"),
            ("Export Markdown", "md"),
            ("Export JSON", "json"),
            ("Export CSV", "csv"),
        ]:
            btn = QPushButton(label)
            btn.clicked.connect(lambda _checked=False, f=fmt: self.export_report_format(f))
            e_layout.addWidget(btn)

        layout.addWidget(export_panel)

        self.nmap_table = self._make_table(["Target IP", "NetScope Open", "Nmap Open", "Recall %", "Precision %", "Jaccard %", "NetScope (s)", "Nmap (s)"])
        self.nmap_table.setMaximumHeight(180)
        layout.addWidget(QLabel("Validation vs. Nmap Benchmark Parity:"))
        layout.addWidget(self.nmap_table)

        hist_row = QHBoxLayout()
        hist_row.addWidget(QLabel("Saved Assessments (SQLite History):"))
        load_btn = QPushButton("Load Selected Scan")
        load_btn.setObjectName("secondary")
        load_btn.clicked.connect(self.load_selected_history)
        hist_row.addStretch()
        hist_row.addWidget(load_btn)
        layout.addLayout(hist_row)

        self.history_table = self._make_table(["Scan ID", "Network", "Strategy", "Hosts", "Open Ports", "Peak Risk", "Started (UTC)"])
        layout.addWidget(self.history_table, 1)
        self.tabs.addTab(tab, "5. Nmap Validation && Reports")

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        tbl = QTableWidget()
        tbl.setColumnCount(len(headers))
        tbl.setHorizontalHeaderLabels(headers)
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        return tbl

    def _refresh_environment_banner(self):
        env = collect_environment_info()
        priv = "ROOT" if env["is_privileged"] else "USER"
        nmap_ok = "Nmap OK" if env["capabilities"]["nmap_validation_binary"] else "No Nmap"
        self.env_badge.setText(
            f"{env['hostname']} | {env['os']} | IP: {env['primary_ip'] or 'N/A'} | {priv} | {nmap_ok}"
        )

    def _set_busy(self, busy: bool):
        for widget in (
            self.start_discovery_btn,
            self.run_assessment_btn,
            self.validate_button,
            self.method_combo,
            self.ports_combo,
            self.tcp_mode_combo,
        ):
            widget.setEnabled(not busy)

    def validate_target(self) -> bool:
        target = self.target_input.text()
        try:
            summary = get_target_summary(target)
            self.validated_network = summary["network"]
            self.scope_details_label.setText(
                f"Authorized: {summary['network']} | Netmask: {summary['netmask']} | "
                f"Addresses: {summary['total_addresses']} ({summary['first_address']} - {summary['last_address']})"
            )
            self.scope_details_label.setStyleSheet("color: #22C55E; font-weight: bold;")
            logger.info("Target validated: %s", summary["network"])
            return True
        except ScopeValidationError as error:
            self.validated_network = None
            self.scope_details_label.setText(f"Validation rejected: {error}")
            self.scope_details_label.setStyleSheet("color: #F87171; font-weight: bold;")
            return False

    def start_discovery(self):
        if not self.validate_target() or not self.validated_network:
            return
        if self.discovery_thread and self.discovery_thread.isRunning():
            return

        self._set_busy(True)
        self.progress_bar.setRange(0, 0)
        method = self.method_combo.currentText()
        self.status_banner.setText(f"Discovering active hosts in {self.validated_network} ({method})...")

        self.discovery_thread = DiscoveryWorker(
            self.validated_network,
            method,
            self.interface_input.text().strip(),
        )
        self.discovery_thread.results_ready.connect(self._on_discovery_finished)
        self.discovery_thread.error_occurred.connect(self._on_worker_error)
        self.discovery_thread.finished.connect(lambda: self._set_busy(False))
        self.discovery_thread.start()

    def _on_discovery_finished(self, results: list[dict]):
        self.discovery_results = results
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.export_discovery_btn.setEnabled(bool(results))
        self.status_banner.setText(f"Discovery finished: {len(results)} active host(s) found.")
        self._populate_hosts_table(results)

    def start_full_assessment(self):
        if not self.validate_target() or not self.validated_network:
            return
        if self.assessment_thread and self.assessment_thread.isRunning():
            return

        self._set_busy(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(2)

        udp_spec = "udp-common" if self.udp_checkbox.isChecked() else None
        self.assessment_thread = AssessmentWorker(
            target_network=self.validated_network,
            discovery_method=self.method_combo.currentText(),
            tcp_port_spec=self.ports_combo.currentText().strip() or "standard",
            tcp_mode=self.tcp_mode_combo.currentText(),
            udp_port_spec=udp_spec,
            domain=self.dns_input.text().strip() or None,
            interface=self.interface_input.text().strip() or None,
            run_nmap_validation=self.nmap_checkbox.isChecked(),
        )
        self.assessment_thread.progress_updated.connect(self._on_assessment_progress)
        self.assessment_thread.assessment_ready.connect(self._on_assessment_finished)
        self.assessment_thread.error_occurred.connect(self._on_worker_error)
        self.assessment_thread.finished.connect(lambda: self._set_busy(False))
        self.assessment_thread.start()

    def _on_assessment_progress(self, pct: int, stage: str, msg: str):
        self.progress_bar.setValue(pct)
        self.status_banner.setText(f"[{stage}] {msg}")

    def _on_assessment_finished(self, assessment: dict):
        self.current_assessment = assessment
        self.discovery_results = assessment.get("hosts", [])
        self.export_discovery_btn.setEnabled(bool(self.discovery_results))
        self.progress_bar.setValue(100)
        meta = assessment["metadata"]
        self.status_banner.setText(
            f"Assessment {meta['scan_id']} complete in {meta['duration_seconds']}s — "
            f"{assessment['summary']['active_hosts']} host(s), {assessment['summary']['total_open_ports']} open port(s)."
        )
        self._render_assessment(assessment)
        self._refresh_history_table()

    def _on_worker_error(self, message: str):
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.status_banner.setText(f"Error: {message}")
        QMessageBox.warning(self, "NetScope Error", message)

    def _render_assessment(self, assessment: dict):
        hosts = assessment.get("hosts", [])
        self._populate_hosts_table(hosts)

        # Ports & Enumerations
        port_rows = []
        os_lines = []
        for host in hosts:
            enum_by_port = {
                (e["protocol"], e["port"]): e.get("summary", "")
                for e in host.get("enumerations", [])
            }
            for p in host.get("ports", []):
                enum_txt = enum_by_port.get((p.get("protocol"), p.get("port")), "")
                banner_or_enum = enum_txt or (p.get("banner") or "").replace("\n", " ")[:120]
                port_rows.append([
                    host["ip"],
                    str(p["port"]),
                    p["protocol"],
                    p["state"],
                    p.get("service") or "UNKNOWN",
                    p.get("version") or "-",
                    banner_or_enum or "-",
                ])

            os_prof = host.get("os_profile") or {}
            os_lines.append(
                f"=== {host['ip']} ({host.get('hostname') or 'Unknown'}) ===\n"
                f"OS Family: {os_prof.get('os_family')} | Guess: {os_prof.get('os_guess')} ({os_prof.get('confidence')}%)\n"
                f"Role: {os_prof.get('device_role')}\n"
                f"Evidence: {'; '.join(os_prof.get('evidence') or [])}\n"
            )

        self._fill_table(self.ports_table, port_rows)
        self.os_detail_text.setPlainText("\n".join(os_lines) or "No hosts available.")
        self.dns_detail_text.setPlainText(json.dumps(assessment.get("dns", {}), indent=2))

        # Risk & Recommendations
        summary = assessment.get("summary", {})
        sev = summary.get("severity_totals", {})
        self.risk_kpi_label.setText(
            f"Hosts: {summary.get('active_hosts', 0)}  |  Open Ports: {summary.get('total_open_ports', 0)}  |  "
            f"Findings: {summary.get('total_findings', 0)}  |  "
            f"CRITICAL: {sev.get('CRITICAL', 0)}  HIGH: {sev.get('HIGH', 0)}  "
            f"MEDIUM: {sev.get('MEDIUM', 0)}  LOW: {sev.get('LOW', 0)}  |  "
            f"Peak Risk: {summary.get('max_attack_surface_score', 0)}/100"
        )

        risk_summary = assessment.get("risk_summary", {})
        finding_rows = []
        for f in risk_summary.get("prioritized_findings", []):
            finding_rows.append([
                f["severity"],
                str(f["score"]),
                f["ip"],
                f"{f['protocol']}/{f['port']}",
                f["title"],
                f["recommendation"],
            ])
        self._fill_table(self.findings_table, finding_rows, color_col=0)

        recs = risk_summary.get("top_recommendations", [])
        self.recommendations_text.setPlainText(
            "\n".join(f"{i}. {r}" for i, r in enumerate(recs, 1)) or "No critical recommendations."
        )

        # Nmap Comparison Table
        nmap_val = assessment.get("nmap_validation") or {}
        nm_rows = []
        for c in nmap_val.get("comparisons", []):
            nm_rows.append([
                c["ip"],
                str(len(c["netscope_open_tcp"])),
                str(len(c["nmap_open_tcp"])),
                f"{c['tcp_recall_pct']}%",
                f"{c['tcp_precision_pct']}%",
                f"{c['tcp_jaccard_pct']}%",
                str(c.get("netscope_duration_s", "-")),
                str(c.get("nmap_duration_s", "-")),
            ])
        self._fill_table(self.nmap_table, nm_rows)

    def _populate_hosts_table(self, hosts: list[dict]):
        rows = []
        for h in hosts:
            os_prof = h.get("os_profile") or {}
            risk = h.get("risk_assessment") or {}
            rows.append([
                h.get("ip", ""),
                h.get("mac") or "N/A",
                h.get("vendor") or "-",
                h.get("hostname") or "Unknown",
                h.get("method", ""),
                str(h.get("rtt_ms") if h.get("rtt_ms") is not None else "-"),
                str(h.get("ttl") if h.get("ttl") is not None else "-"),
                os_prof.get("os_guess") or "-",
                f"{risk.get('attack_surface_score', 0)} ({risk.get('risk_rating', '-')})" if risk else h.get("status", "UP"),
            ])
        self._fill_table(self.hosts_table, rows)

    @staticmethod
    def _fill_table(table: QTableWidget, rows: list[list[str]], color_col: int | None = None):
        table.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            for c_idx, val in enumerate(row):
                item = QTableWidgetItem(str(val))
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if color_col is not None and c_idx == color_col and val in SEVERITY_COLORS:
                    item.setForeground(QColor(SEVERITY_COLORS[val]))
                table.setItem(r_idx, c_idx, item)

    def start_dns_query(self):
        target = self.dns_input.text().strip()
        if not target:
            return
        self.dns_run_btn.setEnabled(False)
        self.dns_thread = DNSWorker(target, reverse=self.dns_reverse_chk.isChecked())
        self.dns_thread.dns_ready.connect(lambda res: self.dns_detail_text.setPlainText(json.dumps(res, indent=2)))
        self.dns_thread.error_occurred.connect(self._on_worker_error)
        self.dns_thread.finished.connect(lambda: self.dns_run_btn.setEnabled(True))
        self.dns_thread.start()

    def export_discovery_results(self):
        if not self.discovery_results or not self.validated_network:
            return
        path = export_results(self.validated_network, self.discovery_results)
        self.status_banner.setText(f"Discovery exported -> {path}")

    def export_report_format(self, fmt: str):
        if not self.current_assessment:
            QMessageBox.information(self, "NetScope", "Run or load an assessment first before exporting.")
            return
        try:
            fn = {
                "json": self.reporter.export_json,
                "csv": self.reporter.export_csv,
                "md": self.reporter.export_markdown,
                "html": self.reporter.export_html,
                "pdf": self.reporter.export_pdf,
                "docx": self.reporter.export_docx,
            }[fmt]
            out_path = fn(self.current_assessment)
            self.status_banner.setText(f"Exported {fmt.upper()} report -> {out_path}")
            QMessageBox.information(self, "Report Exported", f"Saved {fmt.upper()} report:\n{out_path}")
        except Exception as error:
            QMessageBox.warning(self, "Export Failed", str(error))

    def _refresh_history_table(self):
        scans = self.db.list_scans(limit=20)
        rows = [
            [
                s["scan_id"],
                s["target_network"],
                s["strategy"],
                str(s["total_hosts"]),
                str(s["total_open_ports"]),
                f"{s['max_risk_score']}/100",
                s["started_at"],
            ]
            for s in scans
        ]
        self._fill_table(self.history_table, rows)

    def load_selected_history(self):
        row = self.history_table.currentRow()
        if row < 0:
            return
        scan_id_item = self.history_table.item(row, 0)
        if not scan_id_item:
            return
        assessment = self.db.get_assessment(scan_id_item.text())
        if assessment:
            self.current_assessment = assessment
            self._render_assessment(assessment)
            self.status_banner.setText(f"Loaded scan {scan_id_item.text()} from SQLite history.")
