"""SQLite audit logger for AgentGate (Milestone 2).

Zero-setup: Python's built-in ``sqlite3``, one file at
``data/audit_logs.db`` (relative to the repository root, created
automatically). Override with the ``AGENTGATE_AUDIT_DB`` environment
variable -- the test suite uses that to avoid touching real logs.

Every /evaluate call is recorded, including BLOCKs: the audit trail
of what an agent *tried* to do is the interesting part. Payloads are
stored as JSON, so treat the DB file as sensitive -- ``data/`` is
gitignored, and the /logs endpoint must not be exposed unauthenticated.

Usage:
    from src.logger import log_decision, get_recent_logs, get_stats
    audit_id = log_decision(agent_id, action, payload, verdict)
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = ROOT / "data" / "audit_logs.db"

# Cap stored payloads so a runaway agent can't bloat the DB with
# megabyte tool calls; the verdict fields are always stored in full.
_MAX_PAYLOAD_CHARS = 10_000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,
    agent_id      TEXT,
    action        TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    decision      TEXT NOT NULL,
    rule_id       TEXT,
    severity      TEXT,
    reason        TEXT,
    evaluation_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_decision ON audit_logs(decision);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);
"""


class AuditLogger:
    """Thread-safe SQLite audit logger (one connection per operation)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(
            db_path or os.environ.get("AGENTGATE_AUDIT_DB", DEFAULT_DB_PATH)
        )
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        # timeout=busy-wait under concurrent writers; WAL lets readers
        # proceed during a write. Callers must close (closing()).
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _prune(self, conn: sqlite3.Connection) -> None:
        days = os.environ.get("AGENTGATE_AUDIT_RETENTION_DAYS")
        if days:
            try:
                cutoff = float(days)
            except ValueError:
                return
            from datetime import timedelta
            stamp = (datetime.now(timezone.utc)
                     - timedelta(days=cutoff)).isoformat().replace("+00:00", "Z")
            conn.execute("DELETE FROM audit_logs WHERE timestamp < ?", (stamp,))

    def log_decision(
        self, agent_id: str, action: str, payload: dict, verdict: dict
    ) -> int:
        """Record one verdict; returns the new audit row ID."""
        payload_json = json.dumps(payload, default=str)
        if os.environ.get("AGENTGATE_REDACT_PAYLOADS") == "1":
            digest = hashlib.sha256(payload_json.encode()).hexdigest()
            payload_json = json.dumps({"redacted_sha256": digest})
        if len(payload_json) > _MAX_PAYLOAD_CHARS:
            payload_json = payload_json[:_MAX_PAYLOAD_CHARS] + "...[truncated]"
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "INSERT INTO audit_logs (timestamp, agent_id, action,"
                " payload_json, decision, rule_id, severity, reason,"
                " evaluation_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    agent_id,
                    action,
                    payload_json,
                    verdict.get("decision"),
                    verdict.get("rule_id"),
                    verdict.get("severity"),
                    verdict.get("reason") or verdict.get("message"),
                    verdict.get("evaluation_ms"),
                ),
            )
            self._prune(conn)
            return int(cursor.lastrowid)

    def get_recent_logs(
        self, limit: int = 50, decision: str | None = None
    ) -> list[dict]:
        """Most recent audit rows first, optionally filtered by decision."""
        limit = max(1, min(int(limit), 500))
        query = "SELECT * FROM audit_logs"
        params: list[Any] = []
        if decision:
            query += " WHERE decision = ?"
            params.append(decision.upper())
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def get_stats(self) -> dict:
        """Summary counts and block rate across all recorded decisions."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT decision, COUNT(*) AS n FROM audit_logs "
                "WHERE action NOT LIKE 'gateway!_%' ESCAPE '!' "
                "GROUP BY decision"
            ).fetchall()
        counts = {row["decision"]: row["n"] for row in rows}
        total = sum(counts.values())
        blocked = counts.get("BLOCK", 0)
        return {
            "total_requests": total,
            "allowed_count": counts.get("ALLOW", 0),
            "blocked_count": blocked,
            "approval_required_count": counts.get("REQUIRE_APPROVAL", 0),
            "block_rate_percent": round(100 * blocked / total, 2) if total else 0.0,
        }

    # Backwards-compatible aliases (pre-Milestone-2 dashboard code).
    def log(self, action: str, payload: dict, verdict: dict) -> int:
        return self.log_decision(
            str(payload.get("agent_id", "unknown-agent")), action, payload, verdict
        )

    def recent(self, limit: int = 100) -> list[dict]:
        return self.get_recent_logs(limit)


_default_logger: AuditLogger | None = None
_default_lock = threading.Lock()


def _logger() -> AuditLogger:
    global _default_logger
    if _default_logger is None:
        with _default_lock:
            if _default_logger is None:
                _default_logger = AuditLogger()
    return _default_logger


def log_decision(agent_id: str, action: str, payload: dict, verdict: dict) -> int:
    """Record one verdict in the default audit DB; returns the row ID."""
    return _logger().log_decision(agent_id, action, payload, verdict)


def get_recent_logs(limit: int = 50, decision: str | None = None) -> list[dict]:
    return _logger().get_recent_logs(limit, decision)


def get_stats() -> dict:
    return _logger().get_stats()
