"""AgentGate proxy server (FastAPI).

Run from the repository root:

    uvicorn src.main:app --host 127.0.0.1 --port 8787

Endpoints
---------
    GET  /health                        status + loaded policy count
    GET  /policies                      currently loaded YAML policies
    POST /evaluate                      verdict for a proposed tool call
                                        (logged to SQLite; returns audit_id)
    GET  /logs?limit=50&decision=BLOCK  recent audit log entries
    GET  /stats                         decision counts + block rate
    GET  /approvals                     pending human approvals
    POST /approvals/{id}/approve|reject decide a pending approval
    GET  /audit                         alias of /logs (dashboard)
    GET  /                              dashboard

IMPORTANT: /evaluate only returns a verdict -- it never executes SQL
or shell commands. Your tool layer must enforce the verdict: execute
only on ALLOW, or on REQUIRE_APPROVAL after a human approves, and
always inside a sandbox. Auth is optional and off by default for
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
from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .approval import ApprovalQueue
from .engine import REQUIRE_APPROVAL, PolicyEngine
from .logger import AuditLogger

ROOT = Path(__file__).resolve().parent.parent

engine = PolicyEngine()
approvals = ApprovalQueue()
audit = AuditLogger()  # data/audit_logs.db, or $AGENTGATE_AUDIT_DB

app = FastAPI(title="AgentGate", version="0.2.0")

# Paths reachable without a token: liveness, and the static dashboard
# shell (no data in it; every API call it makes is still checked).
PUBLIC_PATHS = frozenset({"/health", "/"})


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
    }


@app.get("/policies")
def policies() -> dict:
    return {
        "policy_count": engine.policy_count,
        "rule_count": engine.rule_count,
        "policies": engine.policies,
    }


@app.post("/evaluate")
def evaluate(req: EvaluateRequest) -> dict:
    verdict = engine.evaluate(req.action, req.payload)
    audit_id = audit.log_decision(req.agent_id, req.action, req.payload, verdict)

    result = {"agent_id": req.agent_id, "audit_id": audit_id, **verdict}
    if verdict["decision"] == REQUIRE_APPROVAL:
        item = approvals.create(
            req.action, req.payload, verdict["rule_id"], verdict["reason"]
        )
        result["approval_id"] = item.id
    return result


@app.get("/logs")
def logs(
    limit: int = Query(50, ge=1, le=500),
    decision: Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"] | None = None,
) -> list[dict]:
    return audit.get_recent_logs(limit=limit, decision=decision)


@app.get("/stats")
def stats() -> dict:
    return audit.get_stats()


@app.get("/approvals")
def list_approvals() -> list[dict]:
    return [asdict(item) for item in approvals.list("pending")]


@app.post("/approvals/{approval_id}/approve")
def approve(approval_id: str) -> dict:
    item = approvals.decide(approval_id, True)
    if item is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return asdict(item)


@app.post("/approvals/{approval_id}/reject")
def reject(approval_id: str) -> dict:
    item = approvals.decide(approval_id, False)
    if item is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return asdict(item)


@app.get("/audit")
def audit_log(limit: int = Query(100, ge=1, le=500)) -> list[dict]:
    return audit.get_recent_logs(limit=limit)


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return (ROOT / "demo" / "dashboard.html").read_text(encoding="utf-8")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8787)
