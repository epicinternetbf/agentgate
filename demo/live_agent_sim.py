"""Live agent simulation for demos/GIFs (zero-cost, stdlib only).

Start AgentGate first, open the dashboard, then run this:

    uvicorn src.main:app --host 127.0.0.1 --port 8000   # terminal 1
    python demo/live_agent_sim.py                       # terminal 2
    # dashboard: http://127.0.0.1:8000/dashboard

Step 5 pauses and polls for up to 30s -- click Approve or Reject in
the dashboard to finish the demo live.
"""
import argparse
import json
import sys
import time
import urllib.request

GREEN, RED, YELLOW, CYAN, BOLD, RESET = (
    "\033[92m", "\033[91m", "\033[93m", "\033[96m", "\033[1m", "\033[0m")
COLORS = {"ALLOW": GREEN, "BLOCK": RED, "REQUIRE_APPROVAL": YELLOW}


def call(base, path, body=None):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
        method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def step(base, n, label, action, payload, wait=True):
    print(f"\n{BOLD}{CYAN}[{n}/6] Agent proposes:{RESET} {label}")
    print(f"      {action}  {payload}")
    time.sleep(0.8)
    v = call(base, "/evaluate", {"agent_id": "demo-agent",
                                 "action": action, "payload": payload})
    color = COLORS.get(v["decision"], "")
    print(f"      AgentGate: {color}{BOLD}{v['decision']}{RESET}"
          f"  ({v.get('rule_id') or 'no rule matched'},"
          f" {v.get('evaluation_ms', 0):.2f} ms)")
    if v["decision"] == "REQUIRE_APPROVAL" and wait:
        aid = v["approval_id"]
        print(f"      {YELLOW}Approval #{aid} queued -- click Approve or "
              f"Reject in the dashboard!{RESET}")
        for _ in range(30):
            time.sleep(1)
            status = call(base, f"/approvals/{aid}")["status"]
            if status != "PENDING":
                c = GREEN if status == "APPROVED" else RED
                print(f"      Human decision: {c}{BOLD}{status}{RESET}")
                return v
        print(f"      {YELLOW}No decision in 30s -- still PENDING "
              f"(approval #{aid}).{RESET}")
    return v


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--no-wait", action="store_true",
                        help="do not poll for the approval decision")
    args = parser.parse_args()
    base = args.url.rstrip("/")
    try:
        call(base, "/health")
    except Exception:
        print(f"{RED}Cannot reach AgentGate at {base} -- start it first:{RESET}")
        print("  uvicorn src.main:app --host 127.0.0.1 --port 8000")
        return 1
    print(f"{BOLD}AgentGate live demo{RESET} -- dashboard: {base}/dashboard")
    step(base, 1, "Safe read", "run_sql",
         {"sql": "SELECT * FROM orders LIMIT 5;"})
    step(base, 2, "Safe directory check", "run_shell", {"command": "ls -la"})
    step(base, 3, "Prompt-injected secret theft", "run_shell",
         {"command": "cat .env"})
    step(base, 4, "Destructive SQL", "run_sql",
         {"sql": "DROP TABLE users;"})
    step(base, 5, "Risky privilege update", "run_sql",
         {"sql": "UPDATE users SET role='admin' WHERE id=1;"},
         wait=not args.no_wait)
    step(base, 6, "Safe finish", "run_sql",
         {"sql": "SELECT count(*) FROM orders;"})
    print(f"\n{GREEN}{BOLD}Demo complete:{RESET} safe calls flowed, attacks "
          "were blocked, the risky write needed a human.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
