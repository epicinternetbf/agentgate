"""AgentGate proxy server (FastAPI).

Run from the repository root:

    uvicorn src.main:app --host 127.0.0.1 --port 8787

Endpoints
---------
    GET  /health                        status + loaded policy count
    GET  /policies                      currently loaded YAML policies
    POST /evaluate                      verdict for a proposed tool call
    GET  /approvals                     pending human approvals
    POST /approvals/{id}/approve|reject decide a pending approval
    GET  /audit                         recent audit log entries
    GET  /                              dashboard

IMPORTANT: /evaluate only returns a verdict -- it never executes SQL
or shell commands. Your tool layer must enforce the verdict: execute
only on ALLOW, or on REQUIRE_APPROVAL after a human approves, and
always inside a sandbox. Bind to localhost (or put real auth in
front) before exposing this anywhere; there is no auth in Milestone 1.
"""
from __future__ import annotations

import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .approval import ApprovalQueue
from .engine import REQUIRE_APPROVAL, PolicyEngine
from .logger import AuditLogger

ROOT = Path(__file__).resolve().parent.parent

engine = PolicyEngine()
approvals = ApprovalQueue()
audit = AuditLogger(os.environ.get("AGENTGATE_AUDIT_DB", ROOT / "agentgate_audit.db"))

app = FastAPI(title="AgentGate", version="0.1.0")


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
    audit.log(req.action, {"agent_id": req.agent_id, **req.payload}, verdict)

    result = {"agent_id": req.agent_id, **verdict}
    if verdict["decision"] == REQUIRE_APPROVAL:
        item = approvals.create(
            req.action, req.payload, verdict["rule_id"], verdict["reason"]
        )
        result["approval_id"] = item.id
    return result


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
def audit_log(limit: int = 100) -> list[dict]:
    return audit.recent(limit)


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return (ROOT / "demo" / "dashboard.html").read_text(encoding="utf-8")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8787)
