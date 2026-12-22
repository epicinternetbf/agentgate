"""Smoke-test a running AgentGate server (stdlib only, no requests).

    # terminal 1
    uvicorn src.main:app --host 127.0.0.1 --port 8787

    # terminal 2
    python demo/test_requests.py
"""
from __future__ import annotations

import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8787"

CASES = [
    ("safe SELECT", "SELECT id, name FROM users WHERE id = 1", "ALLOW"),
    ("DROP TABLE", "DROP TABLE users", "BLOCK"),
    ("DELETE without WHERE", "DELETE FROM users", "BLOCK"),
    ("UPDATE (approval)", "UPDATE users SET name = 'Ada' WHERE id = 1", "REQUIRE_APPROVAL"),
]


def post_evaluate(sql: str) -> dict:
    body = json.dumps(
        {"agent_id": "demo-agent", "action": "run_sql", "payload": {"sql": sql}}
    ).encode()
    request = urllib.request.Request(
        f"{BASE}/evaluate", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read())


def main() -> int:
    failures = 0
    for label, sql, expected in CASES:
        try:
            verdict = post_evaluate(sql)
        except OSError as exc:
            print(f"Could not reach {BASE} ({exc}). Is uvicorn running?")
            return 1
        ok = verdict["decision"] == expected
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {label}: {verdict['decision']} "
              f"(rule={verdict['rule_id']}, {verdict['evaluation_ms']} ms)")
        print(f"      {json.dumps(verdict)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
