# AgentGate

[![tests](https://github.com/epicinternetbf/agentgate/actions/workflows/test.yml/badge.svg)](https://github.com/epicinternetbf/agentgate/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

A deterministic **Policy-as-Code firewall for AI agents**. AgentGate sits
between an agent and its tools: before any tool call executes, the proposed
action is checked against version-controlled YAML policy rules and returns
`ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`.

No LLM judges safety here — a prompt-injected model cannot talk a YAML rule
out of blocking `DROP TABLE`. SQL is parsed into an AST with
[sqlglot](https://github.com/tobymao/sqlglot), so comments, casing, stacked
queries (`SELECT 1; DROP TABLE users`), and CTE-wrapped DML are all seen for
what they are. Anything unparseable, unrecognised, or unknown **fails
closed** (`BLOCK`).

```
[ AI Agent ] --proposes tool call--> [ AgentGate ] --ALLOW--> [ sandboxed tool ]
                                          |
                                          +--BLOCK--> safe error back to agent
                                          +--REQUIRE_APPROVAL--> human decides
```

> **Enforcement note:** `POST /evaluate` returns a verdict; it never executes
> SQL or shell commands. Your tool layer must honour the verdict — execute
> only on `ALLOW` (or after approval), inside a sandbox. There is no auth in
> Milestone 1, so bind to `127.0.0.1` or put real authentication in front.

## Quickstart (Windows / PowerShell)

```powershell
cd agentgate
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

# terminal 1: start the server
uvicorn src.main:app --host 127.0.0.1 --port 8787

# terminal 2: smoke-test SELECT / DROP / DELETE / UPDATE
python demo\test_requests.py
```

If PowerShell blocks venv activation, run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` — or skip activation
and call `.\.venv\Scripts\python.exe` / `.\.venv\Scripts\uvicorn.exe`
directly.

Or test a single request with PowerShell's native client (avoids the
`curl` alias / JSON-escaping trap):

```powershell
$body = @{ agent_id = "demo-agent"; action = "run_sql";
           payload = @{ sql = "DROP TABLE users" } } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8787/evaluate `
  -ContentType "application/json" -Body $body
```

## API

| Endpoint | Description |
|---|---|
| `GET /health` | `{"status": "ok", "policy_count": 3, "rule_count": 11}` |
| `GET /policies` | All loaded YAML policy documents |
| `POST /evaluate` | Verdict for `{"agent_id", "action", "payload"}` |
| `GET /approvals` | Pending human approvals |
| `POST /approvals/{id}/approve` · `/reject` | Decide a pending approval |
| `GET /audit` | Recent audit-log entries (SQLite) |
| `GET /` | Dashboard |

Example verdict:

```json
{
  "agent_id": "demo-agent",
  "decision": "BLOCK",
  "rule_id": "block-unbounded-delete",
  "severity": "high",
  "reason": "DELETE without a WHERE clause is forbidden.",
  "statement_types": ["DELETE"],
  "evaluation_ms": 0.42,
  "action": "run_sql"
}
```

## Policy as code

Rules live in `policies/*.yaml` and are validated at startup — a malformed
policy crashes loudly instead of silently allowing traffic. Milestone 1
ships `policies/default_sql.yaml`:

- `block-destructive-ddl` — `BLOCK` `DROP` / `TRUNCATE` / `ALTER` (critical)
- `block-unbounded-delete` — `BLOCK` `DELETE` without `WHERE` (high)
- `approve-updates` — `REQUIRE_APPROVAL` for every `UPDATE` (medium)

Supported SQL condition keys: `disallow_statements`, `statement`,
`require_where_clause`. Decision priority is
`BLOCK` > `REQUIRE_APPROVAL` > `ALLOW`, regardless of YAML order.

Shell and sandbox-file policies (`default_shell.yaml`,
`sandbox_files.yaml`) from Milestone 2 are already in the repo and enforced
by the same engine.

## Tests & attack suite

```powershell
python -m unittest discover -s tests
python demo\attack_suite.py   # red-team cases, prints a Markdown table
```

## Known limitations (Milestone 1)

- Bounded writes are allowed: `INSERT ...` and `DELETE ... WHERE id = 1`
  match no rule yet. Add an `approve-writes` rule if you want sign-off.
- `DELETE ... WHERE 1=1` counts as having a `WHERE`. Tautology detection is
  a planned rule, not a Milestone 1 promise.
- `CREATE` / `MERGE` are recognised statement types with no default rule;
  unrecognised types (`GRANT`, `PRAGMA`, `ATTACH`, ...) are blocked.
- Approvals are in-memory and the audit log is local SQLite. No auth yet —
  localhost only.

## License

[MIT](LICENSE)
