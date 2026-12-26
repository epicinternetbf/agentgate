"""Execution gateway (Milestone 6): AgentGate sits between the
agent/human and the database, and is the only component that holds
database credentials.

    agent / human --SQL--> AgentGate --evaluate--> ALLOW / approved
                                |                      |
                                |                      v
                                +-- BLOCK / pending    execute --> DB

The caller never gets a connection string and never executes SQL
itself, so a BLOCK verdict cannot be ignored. ``/evaluate`` remains
verdict-only for embedded use; the gateway endpoints in ``main.py``
(``POST /tools/run_sql``, ``GET /tools/schema``) and the MCP server
(``src/mcp_server.py``) execute through here.

Configuration (environment only -- credentials never come from the
agent, and are never returned by any endpoint):

    AGENTGATE_DATABASE_URL   sqlite:///data/app.db
                             mysql://user:pass@host:3306/dbname
                             postgresql://user:pass@host:5432/dbname
                             (unset: seeded demo SQLite DB, so the
                             gateway works out of the box)
    AGENTGATE_MAX_ROWS       row cap per query (default 500)
    AGENTGATE_QUERY_TIMEOUT_SECONDS  per-query timeout (default 10)
    AGENTGATE_GATEWAY_READONLY=1     refuse writes even if approved

SQLite uses the standard library. MySQL needs the optional ``pymysql``
driver and PostgreSQL the optional ``psycopg`` driver -- install only
the one you use; neither is a core dependency. Use a least-privilege
database user (no DROP/GRANT) and, in production, let the database
accept connections only from the AgentGate host.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent

_SCHEME_DIALECT = {
    "sqlite": "sqlite",
    "mysql": "mysql",
    "mariadb": "mysql",
    "postgres": "postgres",
    "postgresql": "postgres",
}

_DEMO_SEED = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, name TEXT, email TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT,
    amount REAL, status TEXT);
INSERT OR IGNORE INTO users VALUES
    (1, 'Asha', 'asha@example.com', 'admin'),
    (2, 'Ravi', 'ravi@example.com', 'user'),
    (3, 'Mei', 'mei@example.com', 'user');
INSERT OR IGNORE INTO orders VALUES
    (1, 2, 'keyboard', 2499.0, 'shipped'),
    (2, 3, 'monitor', 12999.0, 'pending'),
    (3, 2, 'mouse', 999.0, 'delivered');
"""


class GatewayError(Exception):
    """Execution refused or failed; message is safe to show the agent."""


def _json_safe(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return value


class DatabaseGateway:
    """Executes single, already-approved SQL statements on one DB."""

    def __init__(self, url: str | None = None) -> None:
        self.url = url or os.environ.get("AGENTGATE_DATABASE_URL") or ""
        self.demo = not self.url
        if self.demo and os.environ.get(
                "AGENTGATE_REQUIRE_DATABASE_URL", "").lower() in (
                "1", "true", "yes"):
            raise GatewayError(
                "AGENTGATE_DATABASE_URL is required "
                "(AGENTGATE_REQUIRE_DATABASE_URL=1) but not set; "
                "refusing to serve the demo database.")
        if self.demo:
            print("WARNING: AGENTGATE_DATABASE_URL is not set -- "
                  "serving the seeded DEMO database. Set it to guard "
                  "a real database.")
        if self.demo:
            demo_path = os.environ.get("AGENTGATE_DEMO_DB") or str(
                ROOT / "data" / "demo.db")
            self.url = f"sqlite:///{demo_path}"
        parsed = urlparse(self.url)
        scheme = parsed.scheme.lower()
        if scheme not in _SCHEME_DIALECT:
            raise GatewayError(
                f"Unsupported AGENTGATE_DATABASE_URL scheme {scheme!r}; "
                f"use one of {sorted(_SCHEME_DIALECT)}.")
        self.scheme = scheme
        self.dialect = _SCHEME_DIALECT[scheme]
        self._parsed = parsed
        # Database name only -- never host/user/password -- for /health.
        self.database = Path(unquote(parsed.path)).name or "database"
        self.max_rows = max(1, int(os.environ.get("AGENTGATE_MAX_ROWS", "500")))
        try:
            self.timeout = float(os.environ.get(
                "AGENTGATE_QUERY_TIMEOUT_SECONDS", "10"))
            if self.timeout <= 0:
                raise ValueError
        except ValueError:
            raise GatewayError(
                "AGENTGATE_QUERY_TIMEOUT_SECONDS must be positive")
        self.readonly = os.environ.get(
            "AGENTGATE_GATEWAY_READONLY", "").lower() in ("1", "true", "yes")
        if self.demo:
            self._seed_demo()

    def status(self) -> dict:
        # No database name/host/user: /health is public.
        return {"enabled": True, "dialect": self.dialect,
                "demo": self.demo,
                "readonly": self.readonly, "max_rows": self.max_rows}

    # -- connections ---------------------------------------------------

    def _sqlite_path(self) -> Path:
        raw = unquote(self._parsed.path)
        # sqlite:///relative.db -> /relative.db in urlparse terms;
        # sqlite:////abs/path.db -> //abs/path.db. Normalise both.
        if raw.startswith("//"):
            path = Path(raw[1:])
        elif self._parsed.netloc:
            path = Path(self._parsed.netloc) / raw.lstrip("/")
        else:
            path = Path(raw.lstrip("/"))
        if not path.is_absolute():
            path = ROOT / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _connect(self):
        if self.dialect == "sqlite":
            conn = sqlite3.connect(self._sqlite_path(), timeout=self.timeout)
            deadline = time.monotonic() + self.timeout
            # Abort long-running queries (e.g. recursive CTEs).
            conn.set_progress_handler(
                lambda: 1 if time.monotonic() > deadline else 0, 1000)
            return conn
        parsed = self._parsed
        kwargs = dict(
            host=parsed.hostname or "127.0.0.1",
            port=parsed.port or (3306 if self.dialect == "mysql" else 5432),
            user=unquote(parsed.username or ""),
            password=unquote(parsed.password or ""),
            database=unquote(parsed.path.lstrip("/")),
        )
        if self.dialect == "mysql":
            try:
                import pymysql
            except ImportError as exc:
                raise GatewayError(
                    "MySQL gateway needs the optional driver: "
                    "pip install pymysql") from exc
            return pymysql.connect(
                connect_timeout=int(self.timeout),
                read_timeout=int(self.timeout),
                write_timeout=int(self.timeout), **kwargs)
        try:
            import psycopg
        except ImportError as exc:
            raise GatewayError(
                "PostgreSQL gateway needs the optional driver: "
                "pip install 'psycopg[binary]'") from exc
        kwargs["dbname"] = kwargs.pop("database")
        return psycopg.connect(
            connect_timeout=int(self.timeout),
            options=f"-c statement_timeout={int(self.timeout * 1000)}",
            **kwargs)

    def _seed_demo(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(_DEMO_SEED)

    # -- execution -------------------------------------------------------

    def execute(self, sql: str, params: list | None = None,
                max_rows: int | None = None) -> dict:
        """Execute one statement. Caller must have a policy verdict
        of ALLOW, or a human APPROVED approval, before calling this."""
        import sqlglot

        try:
            statements = [n for n in sqlglot.parse(
                sql, read=self.dialect,
                error_level=sqlglot.ErrorLevel.RAISE) if n is not None]
        except Exception as exc:
            raise GatewayError(f"SQL parse error: {exc}") from exc
        if len(statements) != 1:
            raise GatewayError(
                "Gateway executes exactly one statement per call; "
                f"got {len(statements)}.")
        # Callers serving agents cap max_rows at self.max_rows first;
        # internal schema listing may ask for more.
        cap = max(1, max_rows or self.max_rows)
        started = time.perf_counter()
        try:
            with closing(self._connect()) as conn:
                cursor = conn.cursor()
                try:
                    cursor.execute(sql, params or [])
                    if cursor.description:
                        columns = [d[0] for d in cursor.description]
                        fetched = cursor.fetchmany(cap + 1)
                        truncated = len(fetched) > cap
                        rows = [
                            {col: _json_safe(val)
                             for col, val in zip(columns, row)}
                            for row in fetched[:cap]
                        ]
                        result = {"columns": columns, "rows": rows,
                                  "row_count": len(rows),
                                  "truncated": truncated}
                    else:
                        result = {"columns": [], "rows": [],
                                  "row_count": max(cursor.rowcount, 0),
                                  "truncated": False}
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    cursor.close()
        except GatewayError:
            raise
        except Exception as exc:
            # Driver errors can embed host/user details; keep the
            # agent-facing message to the error text's first line.
            raise GatewayError(
                f"Database error: {str(exc).splitlines()[0][:300]}") from exc
        result["execution_ms"] = round(
            (time.perf_counter() - started) * 1000, 3)
        result["dialect"] = self.dialect
        return result

    def schema(self) -> dict:
        """Table/column listing so agents can write informed SQL
        without ever connecting to the database themselves."""
        if self.dialect == "sqlite":
            tables = self.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")["rows"]
            result = {}
            for table in tables:
                name = table["name"]
                quoted = '"' + str(name).replace('"', '""') + '"'
                cols = self.execute(
                    f"PRAGMA table_info({quoted})")["rows"]
                result[name] = [
                    {"column": c["name"], "type": c["type"]} for c in cols]
            return {"dialect": self.dialect, "tables": result}
        rows = self.execute(
            "SELECT table_name, column_name, data_type "
            "FROM information_schema.columns "
            "WHERE table_schema = %s ORDER BY table_name, ordinal_position"
            if self.dialect == "mysql" else
            "SELECT table_name, column_name, data_type "
            "FROM information_schema.columns "
            "WHERE table_schema = 'public' "
            "ORDER BY table_name, ordinal_position",
            params=[self.database] if self.dialect == "mysql" else None,
            max_rows=5000)["rows"]
        result: dict[str, list] = {}
        for row in rows:
            result.setdefault(row["table_name"], []).append(
                {"column": row["column_name"], "type": row["data_type"]})
        return {"dialect": self.dialect, "tables": result}
