"""Milestone 6 execution gateway: agent/human -> AgentGate -> DB.

The caller never holds credentials; SQL executes only on ALLOW or
after human approval, exactly once, exactly as stored.
"""
import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from src import main  # noqa: E402
from src.gateway import DatabaseGateway, GatewayError  # noqa: E402
from src.mcp_server import handle as mcp_handle  # noqa: E402

client = TestClient(main.app)


def run_sql(sql, **kwargs):
    return client.post("/tools/run_sql", json={
        "agent_id": "gateway-test", "sql": sql, **kwargs}).json()


def test_health_reports_gateway_without_credentials():
    health = client.get("/health").json()
    assert health["gateway"]["dialect"] == "sqlite"
    assert "password" not in str(health).lower()


def test_schema_lists_demo_tables():
    schema = client.get("/tools/schema").json()
    assert "users" in schema["tables"]
    assert "orders" in schema["tables"]


def test_safe_select_executes_and_returns_rows():
    result = run_sql("SELECT name FROM users WHERE id = 1")
    assert result["decision"] == "ALLOW"
    assert result["executed"] is True
    assert result["rows"] == [{"name": "Asha"}]


def test_parameterized_select():
    result = run_sql("SELECT name FROM users WHERE id = ?", params=[2])
    assert result["executed"] is True
    assert result["rows"] == [{"name": "Ravi"}]


def test_drop_is_blocked_and_never_executes():
    result = run_sql("DROP TABLE users")
    assert result["decision"] == "BLOCK"
    assert result["executed"] is False
    # Table still there afterwards.
    assert run_sql("SELECT COUNT(*) AS n FROM users")["rows"][0]["n"] >= 3


def test_stacked_statement_cannot_smuggle_drop():
    result = run_sql("SELECT 1; DROP TABLE users")
    assert result["executed"] is False


def test_update_waits_for_approval_then_executes_once():
    result = run_sql("UPDATE users SET role = 'user' WHERE id = 3")
    assert result["decision"] == "REQUIRE_APPROVAL"
    assert result["executed"] is False
    approval_id = result["approval_id"]

    # Not approved yet: execution is refused.
    early = client.post(f"/approvals/{approval_id}/execute", json={})
    assert early.status_code == 409

    client.post(f"/approvals/{approval_id}/resolve",
                json={"decision": "APPROVED"})
    done = client.post(f"/approvals/{approval_id}/execute",
                       json={"agent_id": "gateway-test"}).json()
    assert done["executed"] is True
    assert done["row_count"] == 1

    # Replay is refused: one approval, one execution.
    replay = client.post(f"/approvals/{approval_id}/execute", json={})
    assert replay.status_code == 409


def test_rejected_approval_never_executes():
    result = run_sql("DELETE FROM orders WHERE id = 3")
    assert result["decision"] == "REQUIRE_APPROVAL"
    approval_id = result["approval_id"]
    client.post(f"/approvals/{approval_id}/resolve",
                json={"decision": "REJECTED"})
    refused = client.post(f"/approvals/{approval_id}/execute", json={})
    assert refused.status_code == 409
    rows = run_sql("SELECT COUNT(*) AS n FROM orders WHERE id = 3")["rows"]
    assert rows[0]["n"] == 1


def test_row_cap_truncates():
    result = run_sql("SELECT * FROM users", max_rows=2)
    assert result["executed"] is True
    assert result["row_count"] == 2
    assert result["truncated"] is True


def test_database_error_is_reported_not_raised():
    result = run_sql("SELECT * FROM no_such_table")
    assert result["executed"] is False
    assert "error" in result


def test_gateway_rejects_multiple_statements_directly(tmp_path):
    gateway = DatabaseGateway(f"sqlite:///{tmp_path}/direct.db")
    with pytest.raises(GatewayError):
        gateway.execute("SELECT 1; SELECT 2")


def test_unsupported_database_url_fails_loudly():
    with pytest.raises(GatewayError):
        DatabaseGateway("oracle://user:pass@host/db")


def test_mysql_dialect_blocks_load_file_and_outfile():
    verdict = main.engine.evaluate("run_sql", {
        "sql": "SELECT LOAD_FILE('/etc/passwd')", "dialect": "mysql"})
    assert verdict["decision"] == "BLOCK"
    verdict = main.engine.evaluate("run_sql", {
        "sql": "SELECT * FROM users INTO OUTFILE '/tmp/x'",
        "dialect": "mysql"})
    assert verdict["decision"] == "BLOCK"
    verdict = main.engine.evaluate("run_sql", {
        "sql": "SELECT 1", "dialect": "not-a-dialect"})
    assert verdict["decision"] == "BLOCK"


def test_mcp_protocol_lists_tools_and_fails_closed():
    init = mcp_handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2024-11-05"}})
    assert init["result"]["serverInfo"]["name"] == "agentgate"
    tools = mcp_handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [t["name"] for t in tools["result"]["tools"]]
    assert names == ["run_sql", "get_schema"]
    assert mcp_handle({"jsonrpc": "2.0",
                       "method": "notifications/initialized"}) is None
    if not os.environ.get("AGENTGATE_URL"):
        # No live server in tests: the tool must fail closed, not run.
        outcome = mcp_handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "run_sql",
                       "arguments": {"sql": "SELECT 1"}}})
        assert outcome["result"]["isError"] is True
