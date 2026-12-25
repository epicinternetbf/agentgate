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
    GET  /approvals?status=PENDING      human approval queue
    GET  /approvals/{id}                poll one approval's status
    POST /approvals/{id}/resolve        APPROVED / REJECTED + note
    GET  /audit                         alias of /logs (dashboard)
    GET  /dashboard                     live dashboard UI (also at /)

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
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .approval import AlreadyResolvedError, ApprovalStore
from .engine import REQUIRE_APPROVAL, PolicyEngine
from .logger import AuditLogger

ROOT = Path(__file__).resolve().parent.parent

engine = PolicyEngine()
approvals = ApprovalStore()
audit = AuditLogger()  # data/audit_logs.db, or $AGENTGATE_AUDIT_DB

app = FastAPI(title="AgentGate", version="0.3.1")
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
