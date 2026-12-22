"""SQLite persistence layer for NetScope assessment campaigns."""

import json
import sqlite3
from pathlib import Path

from app.config.settings import DB_PATH


class NetScopeDatabase:
    """Manages structured persistence of scans, hosts, ports, findings, and Nmap comparisons."""

    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_network TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    total_hosts INTEGER NOT NULL,
                    total_open_ports INTEGER NOT NULL,
                    max_risk_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    ip TEXT NOT NULL,
                    mac TEXT,
                    vendor TEXT,
                    hostname TEXT,
                    discovery_method TEXT,
                    ttl INTEGER,
                    rtt_ms REAL,
                    os_family TEXT,
                    os_guess TEXT,
                    os_confidence INTEGER,
                    device_role TEXT,
                    attack_surface_score INTEGER,
                    risk_rating TEXT
                );

                CREATE TABLE IF NOT EXISTS ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    state TEXT NOT NULL,
                    service TEXT,
                    version TEXT,
                    banner TEXT
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    ip TEXT NOT NULL,
                    port INTEGER,
                    protocol TEXT,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    title TEXT NOT NULL,
                    recommendation TEXT NOT NULL
                );
                """
            )

    def save_assessment(self, assessment: dict) -> str:
        """Persist a full reconnaissance assessment snapshot and return its scan_id."""
        meta = assessment["metadata"]
        scan_id = meta["scan_id"]
        summary = assessment["summary"]

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, target_network, strategy, started_at, finished_at,
                    duration_seconds, total_hosts, total_open_ports, max_risk_score, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    meta["target_network"],
                    meta["strategy"],
                    meta["started_at"],
                    meta["finished_at"],
                    meta["duration_seconds"],
                    summary["active_hosts"],
                    summary["total_open_ports"],
                    summary["max_attack_surface_score"],
                    json.dumps(assessment, ensure_ascii=False),
                ),
            )

            conn.execute("DELETE FROM hosts WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM ports WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))

            for host in assessment.get("hosts", []):
                os_prof = host.get("os_profile") or {}
                risk = host.get("risk_assessment") or {}
                conn.execute(
                    """
                    INSERT INTO hosts (
                        scan_id, ip, mac, vendor, hostname, discovery_method,
                        ttl, rtt_ms, os_family, os_guess, os_confidence, device_role,
                        attack_surface_score, risk_rating
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        host.get("ip"),
                        host.get("mac"),
                        host.get("vendor"),
                        host.get("hostname"),
                        host.get("method"),
                        host.get("ttl"),
                        host.get("rtt_ms"),
                        os_prof.get("os_family"),
                        os_prof.get("os_guess"),
                        os_prof.get("confidence"),
                        os_prof.get("device_role"),
                        risk.get("attack_surface_score", 0),
                        risk.get("risk_rating", "MINIMAL"),
                    ),
                )

                for port in host.get("ports", []):
                    conn.execute(
                        """
                        INSERT INTO ports (
                            scan_id, ip, port, protocol, state, service, version, banner
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            host.get("ip"),
                            port.get("port"),
                            port.get("protocol"),
                            port.get("state"),
                            port.get("service"),
                            port.get("version"),
                            port.get("banner"),
                        ),
                    )

                for finding in risk.get("findings", []):
                    conn.execute(
                        """
                        INSERT INTO findings (
                            scan_id, ip, port, protocol, severity, score, title, recommendation
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            host.get("ip"),
                            finding.get("port"),
                            finding.get("protocol"),
                            finding.get("severity"),
                            finding.get("score"),
                            finding.get("title"),
                            finding.get("recommendation"),
                        ),
                    )

        return scan_id

    def list_scans(self, limit: int = 25) -> list[dict]:
        """Return recent scan metadata ordered newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, target_network, strategy, started_at, finished_at,
                       duration_seconds, total_hosts, total_open_ports, max_risk_score
                FROM scans
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_assessment(self, scan_id: str) -> dict | None:
        """Load the full assessment dictionary for a given scan_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if not row:
            return None
        return json.loads(row["payload_json"])

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan record and all cascading child rows."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        return cursor.rowcount > 0
