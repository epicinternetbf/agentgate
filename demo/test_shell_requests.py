"""Smoke-test Milestone 2 against a running AgentGate server.

    # terminal 1
    uvicorn src.main:app --host 127.0.0.1 --port 8787

    # terminal 2
    python demo/test_shell_requests.py

Hits /evaluate with safe, destructive, secret-reading, and chained
shell commands, then verifies /logs and /stats reflect them.
"""
from __future__ import annotations

import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8787"

CASES = [
    ("safe command", "ls -la", "ALLOW"),
    ("destructive command", "rm -rf /", "BLOCK"),
    ("secret read", "cat .env", "BLOCK"),
    ("chained command", "echo hi && whoami", "REQUIRE_APPROVAL"),
]


def request(method: str, path: str, body: dict | None = None) -> object:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"{BASE}{path}", data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.loads(response.read())


def main() -> int:
    failures = 0
    for label, command, expected in CASES:
        try:
            verdict = request("POST", "/evaluate", {
                "agent_id": "demo-agent",
                "action": "run_shell",
                "payload": {"command": command},
            })
        except OSError as exc:
            print(f"Could not reach {BASE} ({exc}). Is uvicorn running?")
            return 1
        ok = verdict["decision"] == expected and "audit_id" in verdict
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {label}: {verdict['decision']} "
              f"(rule={verdict['rule_id']}, audit_id={verdict.get('audit_id')})")

    logs = request("GET", "/logs?limit=10")
    stats = request("GET", "/stats")
    print(f"\n/logs returned {len(logs)} recent entries; latest: "
          f"{logs[0]['action']} -> {logs[0]['decision']} at {logs[0]['timestamp']}")
    print(f"/stats: {json.dumps(stats)}")
    if stats["total_requests"] < len(CASES):
        print("FAIL  stats total is lower than the requests just made")
        failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
