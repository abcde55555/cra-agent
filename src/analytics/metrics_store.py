"""Metrics store — SQLite database for tracking what the agent did.

Stores:
- Scan metrics (per commit)
- Finding metrics (lifecycle tracking)
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.analytics.models import (
    ESTIMATE_HOURS_PER_FIX,
    ESTIMATE_HOURS_PER_TICKET,
    DashboardSummary,
    FindingMetrics,
    ScanMetrics,
    SeverityDistribution,
)
from src.utils.logger import get_logger

logger = get_logger(__name__)


class MetricsStore:
    """SQLite-backed metrics store for agent performance tracking.

    Tracks:
    - Scan operations and results
    - Finding lifecycle (detection → triage → ticket → fix)
    - Agent effectiveness metrics
    """

    def __init__(self, db_path: Path) -> None:
        """Initialize the metrics store.

        Args:
            db_path: Path to the SQLite database file.
        """
        self.db_path = db_path
        self._ensure_db_exists()

    def _ensure_db_exists(self) -> None:
        """Create the database and tables if they don't exist."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            # Scans table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    commit_hash TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    started_at TIMESTAMP NOT NULL,
                    completed_at TIMESTAMP,
                    duration_seconds REAL,
                    files_scanned INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    suppressed_count INTEGER DEFAULT 0,
                    severity_critical INTEGER DEFAULT 0,
                    severity_high INTEGER DEFAULT 0,
                    severity_medium INTEGER DEFAULT 0,
                    severity_low INTEGER DEFAULT 0,
                    severity_info INTEGER DEFAULT 0,
                    scanners_used TEXT,
                    errors TEXT,
                    skip_reason TEXT
                )
            """)

            # Add columns introduced after a database was first created. CREATE
            # TABLE IF NOT EXISTS leaves an existing table alone, so a new column
            # would otherwise be missing on every database already on disk.
            existing = {row[1] for row in conn.execute("PRAGMA table_info(scans)")}
            if "skip_reason" not in existing:
                conn.execute("ALTER TABLE scans ADD COLUMN skip_reason TEXT")

            # Findings table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    vuln_id TEXT,
                    scanner TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    detected_at TIMESTAMP NOT NULL,
                    triaged_at TIMESTAMP,
                    ticket_created_at TIMESTAMP,
                    ticket_key TEXT,
                    fix_started_at TIMESTAMP,
                    fix_completed_at TIMESTAMP,
                    pr_url TEXT,
                    suppressed INTEGER DEFAULT 0,
                    suppression_reason TEXT,
                    time_to_triage_seconds REAL,
                    time_to_ticket_seconds REAL,
                    time_to_fix_seconds REAL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
            """)

            # Commits table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS commits (
                    commit_hash TEXT PRIMARY KEY,
                    branch TEXT NOT NULL,
                    author TEXT,
                    committed_at TIMESTAMP NOT NULL,
                    scanned_at TIMESTAMP,
                    files_changed INTEGER DEFAULT 0,
                    lines_added INTEGER DEFAULT 0,
                    lines_removed INTEGER DEFAULT 0,
                    findings_introduced INTEGER DEFAULT 0,
                    findings_fixed INTEGER DEFAULT 0
                )
            """)

            # Agent metrics snapshots
            conn.execute("""
                CREATE TABLE IF NOT EXISTS agent_metrics_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    period_start TIMESTAMP NOT NULL,
                    period_end TIMESTAMP NOT NULL,
                    metrics_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Create indexes
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_detected ON findings(detected_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_commits_committed ON commits(committed_at)")

            conn.commit()

        logger.info("Metrics store initialized", db_path=str(self.db_path))

    # -------------------------------------------------------------------------
    # Scan Metrics
    # -------------------------------------------------------------------------

    def record_scan(self, metrics: ScanMetrics) -> None:
        """Record a scan operation.

        Args:
            metrics: Scan metrics to record.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, commit_hash, branch, started_at, completed_at, duration_seconds,
                 files_scanned, findings_count, suppressed_count,
                 severity_critical, severity_high, severity_medium, severity_low, severity_info,
                 scanners_used, errors, skip_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    metrics.scan_id,
                    metrics.commit_hash,
                    metrics.branch,
                    metrics.started_at.isoformat(),
                    metrics.completed_at.isoformat() if metrics.completed_at else None,
                    metrics.duration_seconds,
                    metrics.files_scanned,
                    metrics.findings_count,
                    metrics.suppressed_count,
                    metrics.severity_distribution.critical,
                    metrics.severity_distribution.high,
                    metrics.severity_distribution.medium,
                    metrics.severity_distribution.low,
                    metrics.severity_distribution.info,
                    json.dumps(metrics.scanners_used),
                    json.dumps(metrics.errors),
                    metrics.skip_reason,
                ),
            )
            conn.commit()

        logger.debug("Recorded scan", scan_id=metrics.scan_id, findings=metrics.findings_count)

    def get_scans(
        self,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 100,
    ) -> list[ScanMetrics]:
        """Get scan metrics within a date range.

        Args:
            start_date: Start of date range.
            end_date: End of date range.
            limit: Maximum results to return.

        Returns:
            List of scan metrics.
        """
        query = "SELECT * FROM scans WHERE 1=1"
        params: list[Any] = []

        if start_date:
            query += " AND started_at >= ?"
            params.append(start_date.isoformat())
        if end_date:
            query += " AND started_at <= ?"
            params.append(end_date.isoformat())

        query += " ORDER BY started_at DESC LIMIT ?"
        params.append(limit)

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()

        return [self._row_to_scan(row) for row in rows]

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanMetrics:
        """Build a ScanMetrics from a database row.

        Reads by column name rather than position, so adding a column cannot
        silently shift every field.

        Args:
            row: A row from the scans table.

        Returns:
            The scan metrics.
        """

        def json_list(name: str) -> list[str]:
            value = row[name]
            return json.loads(value) if value else []

        return ScanMetrics(
            scan_id=row["scan_id"],
            commit_hash=row["commit_hash"],
            branch=row["branch"],
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            duration_seconds=row["duration_seconds"],
            files_scanned=row["files_scanned"],
            findings_count=row["findings_count"],
            suppressed_count=row["suppressed_count"],
            severity_distribution=SeverityDistribution(
                critical=row["severity_critical"],
                high=row["severity_high"],
                medium=row["severity_medium"],
                low=row["severity_low"],
                info=row["severity_info"],
            ),
            scanners_used=json_list("scanners_used"),
            errors=json_list("errors"),
            skip_reason=row["skip_reason"],
        )

    # -------------------------------------------------------------------------
    # Finding Metrics
    # -------------------------------------------------------------------------

    # Shared by both finding writers so the column list and the value tuple
    # cannot drift apart; the placeholder count is derived from the tuple.
    _FINDING_COLUMNS = (
        "finding_id, scan_id, vuln_id, scanner, severity, file_path, "
        "detected_at, triaged_at, ticket_created_at, ticket_key, "
        "fix_started_at, fix_completed_at, pr_url, "
        "suppressed, suppression_reason, "
        "time_to_triage_seconds, time_to_ticket_seconds, time_to_fix_seconds"
    )

    @staticmethod
    def _finding_values(metrics: FindingMetrics, scan_id: str | None) -> tuple[Any, ...]:
        """Build the INSERT values for one finding."""
        return (
            metrics.finding_id,
            scan_id,
            metrics.vuln_id,
            metrics.scanner,
            metrics.severity,
            metrics.file_path,
            metrics.detected_at.isoformat(),
            metrics.triaged_at.isoformat() if metrics.triaged_at else None,
            metrics.ticket_created_at.isoformat() if metrics.ticket_created_at else None,
            metrics.ticket_key,
            metrics.fix_started_at.isoformat() if metrics.fix_started_at else None,
            metrics.fix_completed_at.isoformat() if metrics.fix_completed_at else None,
            metrics.pr_url,
            1 if metrics.suppressed else 0,
            metrics.suppression_reason,
            metrics.time_to_triage_seconds,
            metrics.time_to_ticket_seconds,
            metrics.time_to_fix_seconds,
        )

    def _write_finding(self, metrics: FindingMetrics, scan_id: str | None, *, replace: bool) -> bool:
        """Insert a finding row, reporting whether it was written.

        Args:
            metrics: Finding metrics to record.
            scan_id: Associated scan ID.
            replace: When True an existing row is overwritten; when False it is
                left alone.

        Returns:
            True when a row was inserted, False when one already existed.
        """
        verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
        values = self._finding_values(metrics, scan_id)
        placeholders = ", ".join("?" * len(values))

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                f"{verb} INTO findings ({self._FINDING_COLUMNS}) VALUES ({placeholders})",
                values,
            )
            inserted = cursor.rowcount > 0
            conn.commit()

        return inserted

    def record_finding(self, metrics: FindingMetrics, scan_id: str | None = None) -> None:
        """Record a finding, overwriting any row with the same id.

        Args:
            metrics: Finding metrics to record.
            scan_id: Associated scan ID.
        """
        self._write_finding(metrics, scan_id, replace=True)
        logger.debug("Recorded finding", finding_id=metrics.finding_id, severity=metrics.severity)

    def record_finding_if_absent(self, metrics: FindingMetrics, scan_id: str | None = None) -> bool:
        """Record a finding only when nothing with its id is stored yet.

        Finding ids are derived from the scanner, vulnerability, file, line and
        commit, so re-scanning a commit yields the ids it yielded before. The
        panel's scan runs without the ticketing and fixing steps, so it uses
        this instead of `record_finding`: overwriting the row would erase the
        ticket key, pull request URL and fix timestamps that a pipeline run had
        recorded for the same finding. A scan contributes what it found and
        leaves the rest of the lifecycle alone.

        Args:
            metrics: Finding metrics to record.
            scan_id: Scan that found it.

        Returns:
            True when the finding was inserted, False when it was already there.
        """
        return self._write_finding(metrics, scan_id, replace=False)

    def update_finding_ticket(self, finding_id: str, ticket_key: str, ticket_created_at: datetime) -> None:
        """Update finding with ticket information.

        Args:
            finding_id: Finding ID.
            ticket_key: Jira ticket key.
            ticket_created_at: When ticket was created.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                UPDATE findings
                SET ticket_key = ?, ticket_created_at = ?,
                    time_to_ticket_seconds = (julianday(?) - julianday(detected_at)) * 86400
                WHERE finding_id = ?
            """,
                (
                    ticket_key,
                    ticket_created_at.isoformat(),
                    ticket_created_at.isoformat(),
                    finding_id,
                ),
            )
            conn.commit()

    def update_finding_fix(
        self,
        finding_id: str,
        fix_started_at: datetime,
        fix_completed_at: datetime | None = None,
        pr_url: str | None = None,
    ) -> None:
        """Update finding with fix information.

        Args:
            finding_id: Finding ID.
            fix_started_at: When fix started.
            fix_completed_at: When fix completed.
            pr_url: Pull request URL.
        """
        with sqlite3.connect(self.db_path) as conn:
            if fix_completed_at:
                conn.execute(
                    """
                    UPDATE findings
                    SET fix_started_at = ?, fix_completed_at = ?, pr_url = ?,
                        time_to_fix_seconds = (julianday(?) - julianday(detected_at)) * 86400
                    WHERE finding_id = ?
                """,
                    (
                        fix_started_at.isoformat(),
                        fix_completed_at.isoformat(),
                        pr_url,
                        fix_completed_at.isoformat(),
                        finding_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE findings
                    SET fix_started_at = ?, pr_url = ?
                    WHERE finding_id = ?
                """,
                    (fix_started_at.isoformat(), pr_url, finding_id),
                )
            conn.commit()

    def suppress_finding(self, finding_id: str, reason: str) -> None:
        """Mark a finding as suppressed.

        Args:
            finding_id: Finding ID.
            reason: Suppression reason.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE findings SET suppressed = 1, suppression_reason = ? WHERE finding_id = ?",
                (reason, finding_id),
            )
            conn.commit()

    def suppress_findings_by_vuln(self, vuln_id: str, reason: str) -> int:
        """Mark every finding with a given vulnerability ID as suppressed.

        Suppression rules are stored per vulnerability, in a separate database
        the scanners consult; this database tracks each finding's state for the
        dashboard. Without this, a rule took effect on future scans while the
        findings already recorded stayed "unsuppressed" — the dashboard's
        suppressed count was permanently zero however many rules existed.

        Args:
            vuln_id: Vulnerability identifier, e.g. CVE-2024-1234.
            reason: Suppression reason.

        Returns:
            How many findings were marked.
        """
        if not vuln_id:
            return 0

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "UPDATE findings SET suppressed = 1, suppression_reason = ? WHERE vuln_id = ?",
                (reason, vuln_id),
            )
            conn.commit()
            return cursor.rowcount or 0

    def unsuppress_finding(self, finding_id: str) -> None:
        """Clear the suppressed mark from one finding.

        Args:
            finding_id: Finding ID.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE findings SET suppressed = 0, suppression_reason = NULL WHERE finding_id = ?",
                (finding_id,),
            )
            conn.commit()

    def unsuppress_findings_by_vuln(self, vuln_id: str) -> int:
        """Clear the suppressed mark from every finding with a vulnerability ID.

        The counterpart to suppress_findings_by_vuln, for when a Jira ticket is
        reopened.

        Args:
            vuln_id: Vulnerability identifier.

        Returns:
            How many findings were cleared.
        """
        if not vuln_id:
            return 0

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "UPDATE findings SET suppressed = 0, suppression_reason = NULL WHERE vuln_id = ?",
                (vuln_id,),
            )
            conn.commit()
            return cursor.rowcount or 0

    def get_finding(self, finding_id: str) -> FindingMetrics | None:
        """Read one finding by ID.

        Args:
            finding_id: Finding ID.

        Returns:
            The finding, or None when it is not recorded.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()

        return self._row_to_finding(row) if row else None

    def get_findings(
        self,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        severity: str | None = None,
        suppressed: bool | None = None,
        limit: int = 100,
    ) -> list[FindingMetrics]:
        """Get findings within criteria.

        Args:
            start_date: Start of date range.
            end_date: End of date range.
            severity: Filter by severity.
            suppressed: Filter by suppression status.
            limit: Maximum results.

        Returns:
            List of finding metrics.
        """
        query = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []

        if start_date:
            query += " AND detected_at >= ?"
            params.append(start_date.isoformat())
        if end_date:
            query += " AND detected_at <= ?"
            params.append(end_date.isoformat())
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if suppressed is not None:
            query += " AND suppressed = ?"
            params.append(1 if suppressed else 0)

        query += " ORDER BY detected_at DESC LIMIT ?"
        params.append(limit)

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()

        return [self._row_to_finding(row) for row in rows]

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> FindingMetrics:
        """Build a FindingMetrics from a database row.

        Reads by column name rather than position, so adding a column to the
        table cannot silently shift every field.

        Args:
            row: A row from the findings table.

        Returns:
            The finding.
        """

        def timestamp(name: str) -> datetime | None:
            value = row[name]
            return datetime.fromisoformat(value) if value else None

        return FindingMetrics(
            finding_id=row["finding_id"],
            vuln_id=row["vuln_id"],
            scanner=row["scanner"],
            severity=row["severity"],
            file_path=row["file_path"],
            detected_at=datetime.fromisoformat(row["detected_at"]),
            triaged_at=timestamp("triaged_at"),
            ticket_created_at=timestamp("ticket_created_at"),
            ticket_key=row["ticket_key"],
            fix_started_at=timestamp("fix_started_at"),
            fix_completed_at=timestamp("fix_completed_at"),
            pr_url=row["pr_url"],
            suppressed=bool(row["suppressed"]),
            suppression_reason=row["suppression_reason"],
            time_to_triage_seconds=row["time_to_triage_seconds"],
            time_to_ticket_seconds=row["time_to_ticket_seconds"],
            time_to_fix_seconds=row["time_to_fix_seconds"],
        )

    # -------------------------------------------------------------------------
    # Aggregate Metrics
    # -------------------------------------------------------------------------

    def get_dashboard_summary(self) -> DashboardSummary:
        """Get summary data for dashboard display.

        Returns:
            Dashboard summary with current status and metrics.
        """
        now = datetime.utcnow()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week_start = today_start - timedelta(days=today_start.weekday())

        with sqlite3.connect(self.db_path) as conn:
            # Last scan
            last_scan = conn.execute("SELECT started_at FROM scans ORDER BY started_at DESC LIMIT 1").fetchone()

            # Today's metrics
            today_scans = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE started_at >= ?",
                (today_start.isoformat(),),
            ).fetchone()[0]

            today_findings = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE detected_at >= ?",
                (today_start.isoformat(),),
            ).fetchone()[0]

            today_tickets = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE ticket_created_at >= ?",
                (today_start.isoformat(),),
            ).fetchone()[0]

            today_fixes = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE fix_completed_at >= ?",
                (today_start.isoformat(),),
            ).fetchone()[0]

            # Week's metrics
            week_scans = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE started_at >= ?",
                (week_start.isoformat(),),
            ).fetchone()[0]

            week_findings = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE detected_at >= ?",
                (week_start.isoformat(),),
            ).fetchone()[0]

            week_tickets = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE ticket_created_at >= ?",
                (week_start.isoformat(),),
            ).fetchone()[0]

            week_fixes = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE fix_completed_at >= ?",
                (week_start.isoformat(),),
            ).fetchone()[0]

            # All-time metrics
            total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            total_tickets = conn.execute("SELECT COUNT(*) FROM findings WHERE ticket_key IS NOT NULL").fetchone()[0]
            total_fixes = conn.execute("SELECT COUNT(*) FROM findings WHERE fix_completed_at IS NOT NULL").fetchone()[0]
            # Findings with a PR URL recorded, which is not the same as merged
            # pull requests — see DashboardSummary.findings_with_pr.
            findings_with_pr = conn.execute("SELECT COUNT(*) FROM findings WHERE pr_url IS NOT NULL").fetchone()[0]

            # Recent findings
            recent_findings_rows = conn.execute(
                """
                SELECT finding_id, vuln_id, severity, file_path, detected_at
                FROM findings
                ORDER BY detected_at DESC
                LIMIT 10
            """
            ).fetchall()

            recent_tickets_rows = conn.execute(
                """
                SELECT finding_id, ticket_key, severity, detected_at, ticket_created_at
                FROM findings
                WHERE ticket_key IS NOT NULL
                ORDER BY ticket_created_at DESC
                LIMIT 10
            """
            ).fetchall()

            recent_fixes_rows = conn.execute(
                """
                SELECT finding_id, pr_url, severity, fix_completed_at
                FROM findings
                WHERE fix_completed_at IS NOT NULL
                ORDER BY fix_completed_at DESC
                LIMIT 10
            """
            ).fetchall()

        # Mean of the ticketed and fixed fractions. A ratio of the store's own
        # counts, which is why the field it lands in is named `estimated_*`.
        effectiveness = 0.0
        if total_findings > 0:
            triage_rate = total_tickets / total_findings
            fix_rate = total_fixes / total_findings
            effectiveness = (triage_rate + fix_rate) / 2

        return DashboardSummary(
            agent_status="running",
            last_scan_at=datetime.fromisoformat(last_scan[0]) if last_scan else None,
            scans_today=today_scans,
            findings_today=today_findings,
            tickets_today=today_tickets,
            fixes_today=today_fixes,
            scans_this_week=week_scans,
            findings_this_week=week_findings,
            tickets_this_week=week_tickets,
            fixes_this_week=week_fixes,
            total_scans=total_scans,
            total_findings=total_findings,
            total_tickets=total_tickets,
            total_fixes=total_fixes,
            findings_with_pr=findings_with_pr,
            estimated_effectiveness=effectiveness,
            # The coefficients are already in hours, so there is no conversion
            # here. The previous version divided by 60 as well and so reported
            # one sixtieth of the estimate its own coefficients describe.
            estimated_time_saved_hours=(
                total_tickets * ESTIMATE_HOURS_PER_TICKET + total_fixes * ESTIMATE_HOURS_PER_FIX
            ),
            recent_findings=[
                {
                    "id": r[0],
                    "vuln_id": r[1],
                    "severity": r[2],
                    "file": r[3],
                    "detected_at": r[4],
                }
                for r in recent_findings_rows
            ],
            recent_tickets=[
                {
                    "finding_id": r[0],
                    "ticket_key": r[1],
                    "severity": r[2],
                    "detected_at": r[3],
                    "created_at": r[4],
                }
                for r in recent_tickets_rows
            ],
            recent_fixes=[
                {
                    "finding_id": r[0],
                    "pr_url": r[1],
                    "severity": r[2],
                    "completed_at": r[3],
                }
                for r in recent_fixes_rows
            ],
        )
