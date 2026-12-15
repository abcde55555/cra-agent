"""SQLite-backed queue for webhook-triggered scans.

The queue lives in the configured metrics database so container restarts do
not lose accepted GitHub deliveries. A delivery id is the idempotency key.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


class ScanJobStore:
    """Persist and lease GitHub scan jobs in SQLite."""

    def __init__(self, db_path: Path, max_attempts: int = 5) -> None:
        """Create the job schema and configure the retry limit."""
        self.db_path = Path(db_path)
        self.max_attempts = max_attempts
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    id TEXT PRIMARY KEY,
                    delivery_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    next_attempt_at TEXT NOT NULL,
                    result TEXT,
                    last_error TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_jobs_ready ON scan_jobs(status, next_attempt_at)")

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    def enqueue(self, delivery_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Insert a delivery once, or return its existing job state."""
        now = self._now()
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT id, status FROM scan_jobs WHERE delivery_id = ?", (delivery_id,)).fetchone()
            if row:
                if row[1] == "failed":
                    conn.execute(
                        "UPDATE scan_jobs SET status='queued', attempts=0, next_attempt_at=?, updated_at=?, "
                        "last_error=NULL WHERE id=?",
                        (now, now, row[0]),
                    )
                conn.commit()
                return {"id": row[0], "status": "queued" if row[1] == "failed" else row[1], "duplicate": True}
            job_id = str(uuid.uuid4())
            conn.execute(
                """INSERT INTO scan_jobs
                   (id, delivery_id, event_type, payload, status, created_at, updated_at, next_attempt_at)
                   VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)""",
                (job_id, delivery_id, event_type, json.dumps(payload), now, now, now),
            )
            conn.commit()
        return {"id": job_id, "status": "queued", "duplicate": False}

    def claim(self) -> dict[str, Any] | None:
        """Claim the next ready job and recover expired worker leases."""
        now = datetime.now(UTC)
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute("BEGIN IMMEDIATE")
            # A worker can disappear between claim and acknowledgement. Requeue
            # those leases after ten minutes; attempts bound repeated failures.
            stale = (now - timedelta(minutes=10)).isoformat()
            conn.execute(
                "UPDATE scan_jobs SET status='queued', updated_at=?, next_attempt_at=? "
                "WHERE status='running' AND updated_at < ? AND attempts < ?",
                (now.isoformat(), now.isoformat(), stale, self.max_attempts),
            )
            conn.execute(
                "UPDATE scan_jobs SET status='failed', "
                "last_error='worker lease expired after final attempt', updated_at=? "
                "WHERE status='running' AND updated_at < ? AND attempts >= ?",
                (now.isoformat(), stale, self.max_attempts),
            )
            row = conn.execute(
                "SELECT id, event_type, payload, attempts FROM scan_jobs "
                "WHERE status='queued' AND next_attempt_at <= ? ORDER BY created_at LIMIT 1",
                (now.isoformat(),),
            ).fetchone()
            if not row:
                conn.commit()
                return None
            attempts = row[3] + 1
            conn.execute(
                "UPDATE scan_jobs SET status='running', attempts=?, updated_at=? WHERE id=?",
                (attempts, now.isoformat(), row[0]),
            )
            conn.commit()
        return {"id": row[0], "event_type": row[1], "payload": json.loads(row[2]), "attempts": attempts}

    def complete(self, job_id: str, result: dict[str, Any]) -> None:
        """Persist the successful or partial result for a job."""
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute(
                "UPDATE scan_jobs SET status='completed', result=?, last_error=NULL, updated_at=? WHERE id=?",
                (json.dumps(result), self._now(), job_id),
            )

    def heartbeat(self, job_id: str) -> None:
        """Extend the running lease during a long scan."""
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute(
                "UPDATE scan_jobs SET updated_at=? WHERE id=? AND status='running'",
                (self._now(), job_id),
            )

    def fail(self, job_id: str, attempts: int, error: str) -> None:
        """Schedule a retry or mark a job terminal after the last attempt."""
        now = datetime.now(UTC)
        terminal = attempts >= self.max_attempts
        next_attempt = now + timedelta(seconds=min(60 * (2 ** max(attempts - 1, 0)), 3600))
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.execute(
                "UPDATE scan_jobs SET status=?, last_error=?, updated_at=?, next_attempt_at=? WHERE id=?",
                ("failed" if terminal else "queued", error[:2000], now.isoformat(), next_attempt.isoformat(), job_id),
            )

    def get(self, job_id: str) -> dict[str, Any] | None:
        """Return one job without its internal delivery id."""
        with sqlite3.connect(self.db_path, timeout=30) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            return None
        result = dict(row)
        result["payload"] = json.loads(result["payload"])
        result["result"] = json.loads(result["result"]) if result["result"] else None
        result.pop("delivery_id", None)
        return result
