"""Human-in-the-loop approval queue (Milestone 3).

REQUIRE_APPROVAL verdicts land in the ``pending_approvals`` table of
the same SQLite database as the audit log (``data/audit_logs.db``,
or ``$AGENTGATE_AUDIT_DB`` / ``$AGENTGATE_APPROVAL_DB``). A human
resolves each item APPROVED or REJECTED from the dashboard; the agent
polls ``GET /approvals/{id}`` for the outcome. Resolving twice is a
conflict, never a silent overwrite.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
STATUSES = ("PENDING", "APPROVED", "REJECTED", "EXPIRED")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS pending_approvals (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id      INTEGER,
    created_at    TEXT NOT NULL,
    resolved_at   TEXT,
    agent_id      TEXT,
    action        TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    rule_id       TEXT,
    severity      TEXT,
    reason        TEXT,
    status        TEXT NOT NULL DEFAULT 'PENDING',
    reviewer_note TEXT,
    expires_at    TEXT,
    payload_sha256 TEXT,
    executed_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_status
    ON pending_approvals(status);
"""


class AlreadyResolvedError(Exception):
    """Raised when resolving an approval that is no longer PENDING."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ApprovalStore:
    """SQLite-backed pending_approvals store (one connection per op)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(
            db_path
            or os.environ.get("AGENTGATE_APPROVAL_DB")
            or os.environ.get("AGENTGATE_AUDIT_DB")
            or ROOT / "data" / "audit_logs.db"
        )
        # Fail fast on bad config instead of 500ing at request time.
        for var in ("AGENTGATE_APPROVAL_TTL_SECONDS",
                    "AGENTGATE_APPROVAL_EXECUTION_TTL_SECONDS"):
            raw = os.environ.get(var)
            if raw is not None:
                try:
                    if int(raw) <= 0:
                        raise ValueError
                except ValueError:
                    raise ValueError(f"{var} must be a positive integer")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(pending_approvals)")}
            for col in ("expires_at", "payload_sha256", "executed_at"):
                if col not in cols:
                    conn.execute(
                        f"ALTER TABLE pending_approvals ADD COLUMN {col} TEXT")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @staticmethod
    def _row(row) -> dict:
        item = dict(row)
        try:
            item["payload"] = json.loads(item["payload_json"])
        except (TypeError, ValueError):
            item["payload"] = None
        return item

    def _expire_stale(self, conn) -> None:
        conn.execute(
            "UPDATE pending_approvals SET status='EXPIRED', resolved_at=?"
            " WHERE status='PENDING' AND expires_at IS NOT NULL"
            " AND expires_at < ?", (_now(), _now()))

    def pending_for_agent(self, agent_id: str) -> int:
        with closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            return conn.execute(
                "SELECT COUNT(*) FROM pending_approvals"
                " WHERE status='PENDING' AND agent_id=?",
                (agent_id,)).fetchone()[0]

    def delete_approval(self, approval_id: int) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM pending_approvals WHERE id=?",
                         (approval_id,))

    def set_audit_id(self, approval_id: int, audit_id: int) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE pending_approvals SET audit_id=? WHERE id=?",
                (audit_id, approval_id))

    def create_approval(self, audit_id, agent_id, action, payload,
                        verdict) -> int:
        with self._lock, closing(self._connect()) as conn, conn:
            payload_json = json.dumps(payload, default=str, sort_keys=True)
            if len(payload_json) > 65_536:
                raise ValueError("approval payload exceeds 65536 characters")
            ttl = int(os.environ.get(
                "AGENTGATE_APPROVAL_TTL_SECONDS", "900"))
            expires = (datetime.now(timezone.utc)
                       + timedelta(seconds=ttl)).isoformat().replace(
                           "+00:00", "Z")
            cursor = conn.execute(
                "INSERT INTO pending_approvals (audit_id, created_at,"
                " agent_id, action, payload_json, rule_id, severity,"
                " reason, status, expires_at, payload_sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)",
                (audit_id, _now(), agent_id, action, payload_json,
                 verdict.get("rule_id"), verdict.get("severity"),
                 verdict.get("reason") or verdict.get("message"),
                 expires,
                 hashlib.sha256(payload_json.encode()).hexdigest()),
            )
            return int(cursor.lastrowid)

    def list_approvals(self, status: str | None = None,
                       limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        query = "SELECT * FROM pending_approvals"
        params: list[Any] = []
        if status:
            status = status.upper()
            if status not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}")
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            rows = conn.execute(query, params).fetchall()
        return [self._row(row) for row in rows]

    def get_approval(self, approval_id: int) -> dict | None:
        with closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
        return self._row(row) if row else None

    def resolve_approval(self, approval_id: int, decision: str,
                         reviewer_note: str | None = None) -> dict | None:
        decision = str(decision).upper()
        if decision not in ("APPROVED", "REJECTED"):
            raise ValueError("decision must be 'APPROVED' or 'REJECTED'")
        with self._lock, closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            cursor = conn.execute(
                "UPDATE pending_approvals SET status = ?, resolved_at = ?,"
                " reviewer_note = ? WHERE id = ? AND status = 'PENDING'",
                (decision, _now(), reviewer_note, approval_id),
            )
            if cursor.rowcount == 0:
                row = conn.execute(
                    "SELECT * FROM pending_approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    return None
                raise AlreadyResolvedError(
                    f"approval {approval_id} already {row['status']}")
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            return self._row(row)

    def claim_execution(self, approval_id: int) -> dict | None:
        """Atomically claim an APPROVED approval for one execution
        (Milestone 6 gateway). Returns the approval row, or None if
        it does not exist. Raises AlreadyResolvedError if it is not
        APPROVED or was already executed -- an approval can never be
        replayed to run the same write twice."""
        with self._lock, closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            # An approval is not a blank cheque forever: it must be
            # executed within the execution TTL of being approved.
            exec_ttl = int(os.environ.get(
                "AGENTGATE_APPROVAL_EXECUTION_TTL_SECONDS", "900"))
            deadline = (datetime.now(timezone.utc)
                        - timedelta(seconds=exec_ttl)).isoformat().replace(
                            "+00:00", "Z")
            cursor = conn.execute(
                "UPDATE pending_approvals SET executed_at = ?"
                " WHERE id = ? AND status = 'APPROVED'"
                " AND executed_at IS NULL AND resolved_at >= ?",
                (_now(), approval_id, deadline))
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE id = ?",
                (approval_id,)).fetchone()
            if row is None:
                return None
            if cursor.rowcount == 0:
                state = ("already executed" if row["executed_at"]
                         else "approval execution window expired"
                         if row["status"] == "APPROVED"
                         else row["status"])
                raise AlreadyResolvedError(
                    f"approval {approval_id} cannot execute: {state}")
            return self._row(row)

    def pending_count(self) -> int:
        with closing(self._connect()) as conn, conn:
            self._expire_stale(conn)
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM pending_approvals "
                "WHERE status = 'PENDING'"
            ).fetchone()
        return int(row["n"])


_default_store: ApprovalStore | None = None
_default_lock = threading.Lock()


def _store() -> ApprovalStore:
    global _default_store
    if _default_store is None:
        with _default_lock:
            if _default_store is None:
                _default_store = ApprovalStore()
    return _default_store


def create_approval(audit_id, agent_id, action, payload, verdict) -> int:
    return _store().create_approval(audit_id, agent_id, action, payload, verdict)


def list_approvals(status: str | None = None, limit: int = 50) -> list[dict]:
    return _store().list_approvals(status=status, limit=limit)


def get_approval(approval_id: int) -> dict | None:
    return _store().get_approval(approval_id)


def resolve_approval(approval_id: int, decision: str,
                     reviewer_note: str | None = None) -> dict | None:
    return _store().resolve_approval(approval_id, decision, reviewer_note)


# --- Backwards-compatible wrapper (pre-Milestone-3 API) -----------------

@dataclass
class Approval:
    id: int
    action: str
    payload: dict
    rule_id: str | None
    message: str
    status: str = "pending"
    created_at: str = field(default_factory=_now)
    decided_at: str | None = None
    decided_by: str | None = None


def _to_approval(row: dict) -> Approval:
    return Approval(
        id=row["id"], action=row["action"],
        payload=json.loads(row["payload_json"]),
        rule_id=row["rule_id"], message=row["reason"] or "",
        status=row["status"].lower(), created_at=row["created_at"],
        decided_at=row["resolved_at"], decided_by=row["reviewer_note"],
    )


class ApprovalQueue:
    """Legacy facade over ApprovalStore (lowercase statuses)."""

    def __init__(self, ttl_seconds: int = 900,
                 db_path: str | Path | None = None) -> None:
        self.ttl = ttl_seconds  # retained for signature compatibility
        self.store = ApprovalStore(db_path)

    def create(self, action, payload, rule_id, message) -> Approval:
        approval_id = self.store.create_approval(
            None, "unknown-agent", action, payload,
            {"rule_id": rule_id, "reason": message})
        return _to_approval(self.store.get_approval(approval_id))

    def get(self, approval_id) -> Approval | None:
        try:
            row = self.store.get_approval(int(approval_id))
        except (TypeError, ValueError):
            return None
        return _to_approval(row) if row else None

    def list(self, status: str | None = None) -> list[Approval]:
        rows = self.store.list_approvals(
            status=status.upper() if status else None, limit=500)
        return [_to_approval(r) for r in reversed(rows)]

    def decide(self, approval_id, approve: bool,
               decided_by: str = "operator") -> Approval | None:
        try:
            row = self.store.resolve_approval(
                int(approval_id),
                "APPROVED" if approve else "REJECTED", decided_by)
        except AlreadyResolvedError:
            return self.get(approval_id)
        except (TypeError, ValueError):
            return None
        return _to_approval(row) if row else None
