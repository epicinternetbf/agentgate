"""AgentGate proxy server (FastAPI).

Run from the repository root:

    uvicorn src.main:app --host 127.0.0.1 --port 8000

Endpoints
---------
    GET  /health                        status + loaded policy count
    GET  /policies                      currently loaded YAML policies
    POST /evaluate                      verdict for a proposed tool call
                                        (logged to SQLite; returns audit_id)
    GET  /logs?limit=50&decision=BLOCK  recent audit log entries
    GET  /stats                         decision counts + block rate
    GET  /approvals?status=PENDING      human approval queue
    GET  /approvals/{id}                poll one approval's status
    POST /approvals/{id}/resolve        APPROVED / REJECTED + note
    POST /tools/run_sql                 execution gateway (Milestone 6):
                                        evaluate, then execute on the
                                        configured DB only if ALLOW or
                                        human-approved; returns rows
    GET  /tools/schema                  tables/columns of the gateway DB
    POST /approvals/{id}/execute        execute an APPROVED run_sql
                                        approval exactly once, as stored
    GET  /audit                         alias of /logs (dashboard)
    GET  /dashboard                     live dashboard UI (also at /)

IMPORTANT: /evaluate only returns a verdict -- it never executes SQL
or shell commands, so a caller holding its own credentials could
ignore a BLOCK. The execution gateway (/tools/run_sql, also exposed
over MCP by src/mcp_server.py) closes that hole: AgentGate is the
only component with database credentials (AGENTGATE_DATABASE_URL,
see src/gateway.py), the agent/human only ever sees this API, and
SQL runs only on ALLOW or after human approval. Shell commands are
still never executed by AgentGate. Auth is optional and off by default for
zero-config localhost use: set $AGENTGATE_API_TOKEN to require
`Authorization: Bearer <token>` on every endpoint except /health
and the static dashboard page (which holds no data; its API calls
still need the token). /logs contains the payloads agents proposed,
so enable the token -- and TLS via a reverse proxy -- before
exposing this beyond localhost.
"""
from __future__ import annotations

import os
import secrets
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .approval import AlreadyResolvedError, ApprovalStore
from .engine import ALLOW, BLOCK, REQUIRE_APPROVAL, PolicyEngine
from .gateway import DatabaseGateway, GatewayError
from .logger import AuditLogger

ROOT = Path(__file__).resolve().parent.parent

engine = PolicyEngine()
approvals = ApprovalStore()
audit = AuditLogger()  # data/audit_logs.db, or $AGENTGATE_AUDIT_DB
gateway = DatabaseGateway()  # $AGENTGATE_DATABASE_URL, else demo SQLite

app = FastAPI(title="AgentGate", version="0.4.0")
if not os.environ.get("AGENTGATE_API_TOKEN"):
    print("WARNING: auth is OFF (zero-config localhost mode). Set "
          "AGENTGATE_API_TOKEN and AGENTGATE_REVIEWER_TOKEN before "
          "exposing AgentGate beyond localhost.")
# DNS-rebinding guard: only local Host headers by default.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[h.strip() for h in os.environ.get(
        "AGENTGATE_ALLOWED_HOSTS",
        "127.0.0.1,localhost,testserver").split(",") if h.strip()],
)

# Paths reachable without a token: liveness, and the static dashboard
# shell (no data in it; every API call it makes is still checked).
PUBLIC_PATHS = frozenset({"/health", "/", "/dashboard"})


def is_authorized(authorization: str | None, token: str | None) -> bool:
    """True when no token is configured, or the Bearer token matches.

    Comparison is constant-time; the scheme match is case-insensitive
    per RFC 7235, the token itself is case-sensitive.
    """
    if not token:
        return True
    if not authorization:
        return False
    scheme, _, presented = authorization.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        return False
    return secrets.compare_digest(presented, token)


@app.middleware("http")
async def require_token(request: Request, call_next):
    # Read per-request so the token can be rotated / tests can toggle it.
    token = os.environ.get("AGENTGATE_API_TOKEN")
    reviewer_token = os.environ.get("AGENTGATE_REVIEWER_TOKEN")
    if (reviewer_token and request.method == "POST"
            and request.url.path.startswith("/approvals/")
            and request.url.path.rsplit("/", 1)[-1]
            in ("resolve", "approve", "reject")
            and not is_authorized(
                request.headers.get("authorization"), reviewer_token)):
        return JSONResponse(
            {"detail": "reviewer authorization required"},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )
    if request.url.path not in PUBLIC_PATHS and not is_authorized(
        request.headers.get("authorization"), token
    ):
        return JSONResponse(
            {"detail": "unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return await call_next(request)


class EvaluateRequest(BaseModel):
    model_config = {"extra": "forbid"}

    agent_id: str = Field(default="unknown-agent", max_length=128)
    action: str = Field(max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "policy_count": engine.policy_count,
        "rule_count": engine.rule_count,
        "gateway": gateway.status(),
    }


@app.get("/policies")
def policies() -> dict:
    return {
        "policy_count": engine.policy_count,
        "rule_count": engine.rule_count,
        "policies": engine.policies,
    }


def _evaluate_and_log(agent_id: str, action: str, payload: dict) -> dict:
    """Evaluate + approval queue + audit, shared by /evaluate and
    the execution gateway so both paths enforce identically."""
    req = EvaluateRequest(agent_id=agent_id, action=action, payload=payload)
    verdict = engine.evaluate(req.action, req.payload)
    approval_id = None
    if verdict["decision"] == REQUIRE_APPROVAL:
        cap = int(os.environ.get("AGENTGATE_MAX_PENDING_PER_AGENT", "20"))
        if approvals.pending_for_agent(req.agent_id) >= cap:
            raise HTTPException(
                status_code=429,
                detail="too many pending approvals for this agent")
        try:
            # Approval first: if it fails, no orphaned audit row and no
            # REQUIRE_APPROVAL verdict the agent cannot poll.
            approval_id = approvals.create_approval(
                None, req.agent_id, req.action, req.payload, verdict)
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="approval queue unavailable; action not approved",
            ) from exc
    try:
        audit_id = audit.log_decision(
            req.agent_id, req.action, req.payload, verdict)
    except Exception as exc:
        if approval_id is not None:
            approvals.delete_approval(approval_id)
        raise HTTPException(
            status_code=503, detail="audit log unavailable") from exc
    if approval_id is not None:
        approvals.set_audit_id(approval_id, audit_id)
    result = {"agent_id": req.agent_id, "audit_id": audit_id, **verdict}
    if approval_id is not None:
        result["approval_id"] = approval_id
        result["approval_status"] = "PENDING"
        result["status"] = "PENDING"
    return result


@app.post("/evaluate")
def evaluate(req: EvaluateRequest) -> dict:
    return _evaluate_and_log(req.agent_id, req.action, req.payload)


# --- Execution gateway (Milestone 6) ----------------------------------
# The agent/human proposes SQL; AgentGate evaluates it and is the
# only component that ever touches the database. BLOCK never runs,
# REQUIRE_APPROVAL runs only after a human approves (exactly once,
# exactly as stored), ALLOW runs immediately. Every step is audited.


class RunSqlRequest(BaseModel):
    model_config = {"extra": "forbid"}

    agent_id: str = Field(default="unknown-agent", max_length=128)
    sql: str = Field(max_length=20_000)
    params: list[Any] | None = None
    max_rows: int | None = Field(default=None, ge=1, le=10_000)
    # >0: wait up to this many seconds for a human decision, then
    # execute automatically if approved (handy for agents and MCP).
    wait_seconds: float = Field(default=0, ge=0, le=300)


class ExecuteApprovalRequest(BaseModel):
    model_config = {"extra": "forbid"}

    agent_id: str = Field(default="unknown-agent", max_length=128)
    max_rows: int | None = Field(default=None, ge=1, le=10_000)


def _execute(agent_id: str, sql: str, params: list | None,
             max_rows: int | None, verdict: dict) -> dict:
    """Execute via the gateway and audit the outcome."""
    cap = min(gateway.max_rows, max_rows) if max_rows else gateway.max_rows
    try:
        result = gateway.execute(sql, params=params, max_rows=cap)
    except GatewayError as exc:
        audit.log_decision(agent_id, "gateway_execute",
                           {"sql": sql, "dialect": gateway.dialect},
                           {"decision": BLOCK, "rule_id": "gateway-error",
                            "severity": "high", "reason": str(exc)})
        return {"executed": False, "error": str(exc)}
    audit.log_decision(agent_id, "gateway_execute",
                       {"sql": sql, "dialect": gateway.dialect},
                       {"decision": ALLOW, "rule_id": "gateway-executed",
                        "severity": "low",
                        "reason": f"Executed; {result['row_count']} row(s).",
                        "evaluation_ms": result["execution_ms"]})
    return {"executed": True, **result}


def _execute_approval(agent_id: str, approval_id: int,
                      max_rows: int | None) -> dict:
    """Claim + execute an APPROVED run_sql approval, exactly once."""
    try:
        item = approvals.claim_execution(approval_id)
    except AlreadyResolvedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="approval not found")
    payload = item.get("payload") or {}
    if item["action"] != "run_sql" or not isinstance(
            payload.get("sql"), str):
        raise HTTPException(
            status_code=400,
            detail="only run_sql approvals can be executed by the gateway")
    # Re-check policy at execution time: a rule added since approval
    # that now BLOCKs this SQL wins over the earlier approval.
    verdict = engine.evaluate("run_sql", {
        "sql": payload["sql"], "dialect": gateway.dialect})
    if verdict["decision"] == BLOCK:
        audit.log_decision(agent_id, "gateway_execute", payload, verdict)
        return {"executed": False, "approval_id": approval_id,
                "approval_status": "APPROVED", **verdict}
    outcome = _execute(agent_id, payload["sql"], payload.get("params"),
                       max_rows, verdict)
    return {"approval_id": approval_id, "approval_status": "APPROVED",
            **verdict, **outcome}


@app.post("/tools/run_sql")
def run_sql_tool(req: RunSqlRequest) -> dict:
    payload = {"sql": req.sql, "params": req.params,
               "dialect": gateway.dialect, "via": "gateway"}
    verdict = _evaluate_and_log(req.agent_id, "run_sql", payload)
    if verdict["decision"] == BLOCK:
        return {"executed": False, **verdict}
    if gateway.readonly and set(verdict.get("statement_types") or []) \
            - {"SELECT"}:
        return {"executed": False, **verdict, "decision": BLOCK,
                "rule_id": "gateway-readonly",
                "reason": "Gateway is read-only "
                          "(AGENTGATE_GATEWAY_READONLY=1)."}
    if verdict["decision"] == ALLOW:
        return {**verdict, **_execute(req.agent_id, req.sql, req.params,
                                       req.max_rows, verdict)}
    # REQUIRE_APPROVAL: optionally wait for the human, then execute.
    approval_id = verdict["approval_id"]
    deadline = time.monotonic() + req.wait_seconds
    while True:
        item = approvals.get_approval(approval_id)
        status = item["status"] if item else "EXPIRED"
        if status == "APPROVED":
            return {**verdict, **_execute_approval(
                req.agent_id, approval_id, req.max_rows)}
        if status in ("REJECTED", "EXPIRED") or \
                time.monotonic() >= deadline:
            return {"executed": False, **verdict,
                    "approval_status": status, "status": status,
                    "hint": "Poll GET /approvals/{id}; after approval, "
                            "POST /approvals/{id}/execute runs it once."}
        time.sleep(0.5)


@app.post("/approvals/{approval_id}/execute")
def execute_approval_endpoint(approval_id: int,
                              req: ExecuteApprovalRequest) -> dict:
    return _execute_approval(req.agent_id, approval_id, req.max_rows)


@app.get("/tools/schema")
def schema_tool() -> dict:
    try:
        return gateway.schema()
    except GatewayError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/logs")
def logs(
    limit: int = Query(50, ge=1, le=500),
    decision: Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"] | None = None,
) -> list[dict]:
    return audit.get_recent_logs(limit=limit, decision=decision)


@app.get("/stats")
def stats() -> dict:
    return {**audit.get_stats(),
            "pending_approvals": approvals.pending_count()}


class ResolveRequest(BaseModel):
    model_config = {"extra": "forbid"}

    decision: Literal["APPROVED", "REJECTED"]
    reviewer_note: str | None = Field(default=None, max_length=1000)


@app.get("/approvals")
def list_approvals_endpoint(
    status: Literal["PENDING", "APPROVED", "REJECTED", "EXPIRED"] | None = None,
    limit: int = Query(50, ge=1, le=500),
) -> list[dict]:
    return approvals.list_approvals(status=status, limit=limit)


@app.get("/approvals/{approval_id}")
def get_approval_endpoint(approval_id: int) -> dict:
    item = approvals.get_approval(approval_id)
    if item is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return item


@app.post("/approvals/{approval_id}/resolve")
def resolve_approval_endpoint(approval_id: int, req: ResolveRequest) -> dict:
    try:
        item = approvals.resolve_approval(
            approval_id, req.decision, req.reviewer_note)
    except AlreadyResolvedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return item


# Legacy approve/reject shortcuts (pre-Milestone-3 dashboard).
@app.post("/approvals/{approval_id}/approve")
def approve(approval_id: int) -> dict:
    return resolve_approval_endpoint(
        approval_id, ResolveRequest(decision="APPROVED"))


@app.post("/approvals/{approval_id}/reject")
def reject(approval_id: int) -> dict:
    return resolve_approval_endpoint(
        approval_id, ResolveRequest(decision="REJECTED"))


@app.get("/audit")
def audit_log(limit: int = Query(100, ge=1, le=500)) -> list[dict]:
    return audit.get_recent_logs(limit=limit)


@app.get("/dashboard", response_class=FileResponse)
def dashboard() -> FileResponse:
    return FileResponse(ROOT / "demo" / "dashboard.html",
                        media_type="text/html")


@app.get("/", response_class=HTMLResponse)
def dashboard_root() -> str:
    return (ROOT / "demo" / "dashboard.html").read_text(encoding="utf-8")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8787)
