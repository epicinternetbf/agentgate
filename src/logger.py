"""SQLite audit log: every intercepted action and its verdict."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path


class AuditLogger:
    def __init__(self, db_path: str | Path = "agentgate_audit.db"):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS audit_log (
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       ts REAL NOT NULL, action TEXT NOT NULL,
                       payload TEXT NOT NULL, decision TEXT NOT NULL,
                       rule_id TEXT, severity TEXT, message TEXT,
                       latency_ms REAL)"""
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def log(self, action: str, payload: dict, verdict: dict) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts, action, payload, decision,"
                " rule_id, severity, message, latency_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(),
                    action,
                    json.dumps(payload, default=str)[:4000],
                    verdict.get("decision"),
                    verdict.get("rule_id"),
                    verdict.get("severity"),
                    verdict.get("reason") or verdict.get("message"),
                    verdict.get("evaluation_ms", verdict.get("latency_ms")),
                ),
            )

    def recent(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(limit, 1000))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]
