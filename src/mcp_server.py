"""AgentGate MCP server (Milestone 6): put AgentGate between an MCP
agent (Claude, Cursor, VS Code, ...) and the database.

The agent gets two tools -- ``run_sql`` and ``get_schema`` -- and
nothing else: no connection string, no database credentials, no
direct network path to the DB. Every query goes through the running
AgentGate server's execution gateway, so policy, human approval,
and the audit log all apply. A ``REQUIRE_APPROVAL`` query waits
(default 120s) for a human to approve it in the dashboard, then
executes and returns the rows.

Run the AgentGate server first, then point your MCP client at:

    python -m src.mcp_server

Example MCP client config:

    {
      "mcpServers": {
        "agentgate": {
          "command": "python",
          "args": ["-m", "src.mcp_server"],
          "cwd": "/path/to/agentgate",
          "env": {"AGENTGATE_URL": "http://127.0.0.1:8000"}
        }
      }
    }

Environment:
    AGENTGATE_URL        AgentGate server (default http://127.0.0.1:8000)
    AGENTGATE_API_TOKEN  bearer token, if the server requires one
    AGENTGATE_AGENT_ID   identity recorded in the audit log
    AGENTGATE_MCP_WAIT_SECONDS  approval wait per query (default 120)

Implemented directly on stdio JSON-RPC with the standard library --
no extra dependency, in keeping with zero-cost/local-first.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

BASE_URL = os.environ.get("AGENTGATE_URL", "http://127.0.0.1:8000").rstrip("/")
AGENT_ID = os.environ.get("AGENTGATE_AGENT_ID", "mcp-agent")
WAIT_SECONDS = float(os.environ.get("AGENTGATE_MCP_WAIT_SECONDS", "120"))

TOOLS = [
    {
        "name": "run_sql",
        "description": (
            "Run one SQL statement against the database through "
            "AgentGate's policy firewall. Safe reads execute "
            "immediately; writes/deletes wait for human approval; "
            "destructive SQL is blocked. Returns rows as JSON, or "
            "the block/approval reason. You have no direct database "
            "access -- this tool is the only path."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string",
                        "description": "One SQL statement."},
                "params": {"type": "array",
                           "description": "Optional bound parameters."},
                "max_rows": {"type": "integer",
                             "description": "Row cap for results."},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "get_schema",
        "description": ("List database tables and columns so you can "
                        "write informed SQL."),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_agentgate(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        BASE_URL + path, data=data, method=method,
        headers={"Content-Type": "application/json"})
    token = os.environ.get("AGENTGATE_API_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(
                request, timeout=WAIT_SECONDS + 30) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:500]
        return {"executed": False,
                "error": f"AgentGate HTTP {exc.code}: {detail}"}
    except OSError as exc:
        return {"executed": False,
                "error": f"AgentGate unreachable at {BASE_URL}: {exc}. "
                         "Is the server running? Queries fail closed."}


def call_tool(name: str, arguments: dict) -> dict:
    if name == "get_schema":
        return _call_agentgate("GET", "/tools/schema")
    if name == "run_sql":
        return _call_agentgate("POST", "/tools/run_sql", {
            "agent_id": AGENT_ID,
            "sql": arguments.get("sql", ""),
            "params": arguments.get("params"),
            "max_rows": arguments.get("max_rows"),
            "wait_seconds": WAIT_SECONDS,
        })
    return {"error": f"Unknown tool {name!r}"}


def handle(message: dict) -> dict | None:
    """One JSON-RPC message in, one response (or None) out."""
    method = message.get("method", "")
    msg_id = message.get("id")
    if method == "initialize":
        _params = message.get("params")
        result = {
            "protocolVersion": (_params if isinstance(_params, dict)
                                else {}).get(
                "protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "agentgate", "version": "0.4.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            params = {}
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        outcome = call_tool(params.get("name", ""), arguments)
        result = {
            "content": [{"type": "text",
                         "text": json.dumps(outcome, indent=2)}],
            "isError": bool(outcome.get("error")),
        }
    elif method == "ping":
        result = {}
    elif msg_id is None:
        return None  # notification, e.g. notifications/initialized
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601,
                          "message": f"Method not found: {method}"}}
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        response = handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
