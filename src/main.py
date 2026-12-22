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
always inside a sandbox. Bind to localhost (or put real auth in
front) before exposing this anywhere; there is no auth yet, and
/logs contains the payloads agents proposed.
"""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .approval import ApprovalQueue
from .engine import REQUIRE_APPROVAL, PolicyEngine
from .logger import AuditLogger

ROOT = Path(__file__).resolve().parent.parent

engine = PolicyEngine()
approvals = ApprovalQueue()
audit = AuditLogger()  # data/audit_logs.db, or $AGENTGATE_AUDIT_DB

app = FastAPI(title="AgentGate", version="0.2.0")


class EvaluateRequest(BaseModel):
    agent_id: str = "unknown-agent"
    action: str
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
