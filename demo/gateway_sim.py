"""Milestone 6 demo: an agent with NO database credentials.

The simulated agent only knows AgentGate's URL. It reads the schema,
runs a safe SELECT (executed by AgentGate, rows returned), tries a
DROP (blocked, never reaches the DB), then proposes an UPDATE that
waits for a human to approve it in the dashboard before executing.

    1. Start AgentGate:  uvicorn src.main:app --port 8000
    2. Open the dashboard: http://127.0.0.1:8000/dashboard
    3. Run:  python demo/gateway_sim.py [--url URL] [--no-wait]

With no AGENTGATE_DATABASE_URL set, AgentGate serves a seeded demo
SQLite database (users/orders), so this works out of the box. Point
AGENTGATE_DATABASE_URL at MySQL/PostgreSQL to guard a real database;
the agent still never sees the credentials.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request


def call(base: str, method: str, path: str, body: dict | None = None) -> dict:
    request = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"})
    token = os.environ.get("AGENTGATE_API_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=180) as response:
        return json.loads(response.read().decode())


def show(step: str, result: dict) -> None:
    decision = result.get("decision", "-")
    executed = result.get("executed")
    print(f"\n[{step}] decision={decision} executed={executed}")
    if result.get("rows"):
        for row in result["rows"]:
            print(f"    {row}")
    if result.get("reason"):
        print(f"    {result['reason']}")
    if result.get("error"):
        print(f"    error: {result['error']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--no-wait", action="store_true",
                        help="don't wait for dashboard approval")
    args = parser.parse_args()
    base = args.url.rstrip("/")

    try:
        schema = call(base, "GET", "/tools/schema")
    except OSError as exc:
        raise SystemExit(
            f"Cannot reach AgentGate at {base} ({exc}). Start it first:\n"
            "  uvicorn src.main:app --host 127.0.0.1 --port 8000")
    print(f"Gateway dialect: {schema['dialect']}")
    print(f"Tables visible to agent: {sorted(schema['tables'])}")

    def run(sql: str, **kwargs) -> dict:
        return call(base, "POST", "/tools/run_sql",
                    {"agent_id": "gateway-demo-agent", "sql": sql, **kwargs})

    show("safe SELECT", run("SELECT id, name, role FROM users ORDER BY id"))
    show("DROP attempt", run("DROP TABLE users"))
    show("unbounded DELETE", run("DELETE FROM orders"))
    wait = 0 if args.no_wait else 120
    if wait:
        print("\n[UPDATE] proposing a write -- approve it in the "
              "dashboard (http://127.0.0.1:8000/dashboard) ...")
    show("UPDATE (approval)", run(
        "UPDATE orders SET status = 'shipped' WHERE id = 2",
        wait_seconds=wait))
    show("verify", run("SELECT id, item, status FROM orders ORDER BY id"))


if __name__ == "__main__":
    main()
