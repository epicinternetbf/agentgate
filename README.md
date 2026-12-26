<div align="center">

# AgentGate

### A deterministic Policy-as-Code firewall for AI agents

[![tests](https://github.com/epicinternetbf/agentgate/actions/workflows/test.yml/badge.svg)](https://github.com/epicinternetbf/agentgate/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Zero cost](https://img.shields.io/badge/cost-%240-brightgreen.svg)](#why-agentgate)

**AgentGate sits between an AI agent and its tools.** Before any tool call
executes, the proposed action is checked against version-controlled YAML
policy rules and returns one of three verdicts: `ALLOW`, `BLOCK`, or
`REQUIRE_APPROVAL`.

![AgentGate demo: policy verdicts ALLOW / BLOCK / REQUIRE_APPROVAL](docs/demo.gif)

*10-second demo ([MP4](docs/demo.mp4)): an agent's tool calls checked
against YAML policy — allowed, blocked, and held for human approval.*

</div>

---

## Table of contents

- [What is AgentGate?](#what-is-agentgate)
- [Why AgentGate?](#why-agentgate)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Tutorial: your first protected agent](#tutorial-your-first-protected-agent)
- [Tutorial: human-in-the-loop approvals](#tutorial-human-in-the-loop-approvals)
- [Tutorial: writing your own policy](#tutorial-writing-your-own-policy)
- [Configuration](#configuration)
- [API reference](#api-reference)
- [Benchmarks](#benchmarks)
- [Security model](#security-model)
- [Known problems and limitations](#known-problems-and-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Reporting issues and security problems](#reporting-issues-and-security-problems)
- [License](#license)

## What is AgentGate?

AgentGate is an open-source, local-first **policy firewall for AI agent tool
calls**. Modern agents can run SQL, execute shell commands, and read and
write files. That power is exactly what makes them dangerous when a prompt
injection, a hallucination, or a compromised tool result talks the model
into doing something destructive.

AgentGate intercepts every proposed tool call *before* execution and
evaluates it against deterministic, version-controlled YAML rules:

| Verdict | Meaning |
|---|---|
| `ALLOW` | The call is safe under policy; your tool layer may execute it. |
| `BLOCK` | The call violates policy; return a safe error to the agent. |
| `REQUIRE_APPROVAL` | The call is risky but possibly legitimate; a human decides in the dashboard. |

Every verdict is written to a local SQLite audit trail, and risky calls
enter a persistent human-in-the-loop approval queue. AgentGate itself
never executes SQL or shell commands — it returns verdicts, and your tool
layer enforces them inside your own sandbox.

## Why AgentGate?

- **No LLM judge.** Asking a model "is this safe?" fails the moment the
  model is prompt-injected. AgentGate's evaluation is fully deterministic:
  SQL is parsed into an AST with [sqlglot](https://github.com/tobymao/sqlglot),
  shell commands are matched (raw and de-obfuscated) against YAML rules.
  A prompt-injected agent cannot talk a YAML rule out of blocking
  `DROP TABLE`.
- **Policy as code.** Rules live in `policies/*.yaml`, are reviewed in pull
  requests, and are versioned with your application — not buried in a
  prompt.
- **Fail closed.** Unknown actions, empty or unparseable SQL, missing
  payloads, and oversized inputs all return `BLOCK`. When in doubt,
  AgentGate says no.
- **Human-in-the-loop where it matters.** Writes, deletes, updates, and
  chained shell commands can require a human click, with approval expiry
  and a payload hash so what was approved is what executes.
- **Zero cost, local-first.** No paid APIs, no cloud dependency, no
  telemetry. It runs on your laptop, in Docker, or in CI.
- **Auditable.** Every decision — allowed, blocked, or escalated — is
  logged with the rule that fired and the evaluation latency.

## How it works

```
[ AI Agent ] --proposes tool call--> [ AgentGate ] --ALLOW--> [ sandboxed tool ]
                                          |
                                          +--BLOCK--> safe error back to agent
                                          +--REQUIRE_APPROVAL--> human decides
```

1. Your agent proposes a tool call (`run_sql`, `run_shell`, `read_file`,
   or `write_file`) instead of executing it directly.
2. Your tool layer sends the proposal to `POST /evaluate`.
3. AgentGate routes it to the matching inspector:
   - **SQL** is parsed into an AST, so comments, casing, stacked queries
     (`SELECT 1; DROP TABLE users`), and CTE-wrapped DML are seen for what
     they are. Tautological `WHERE` clauses (`WHERE 1=1`) do not count as
     bounding a delete.
   - **Shell** commands are normalized (quote/escape splitting, `$IFS`,
     split flags) and matched against severity-ordered rules. In
     allowlist mode, only known read-only programs with safe arguments pass
  unattended (`pytest`, `git push`, `cat /etc/shadow` need approval).
   - **Files** are confined to a workspace sandbox; secret paths are
     blocked outright.
4. Rules are evaluated by severity (`critical` > `high` > `medium` >
   `low`); `BLOCK` always beats `REQUIRE_APPROVAL`, regardless of rule
   order in the file.
5. The verdict is logged, and `REQUIRE_APPROVAL` calls are queued for a
   human in the live dashboard.

## Quick start

### Windows (PowerShell or Command Prompt)

```bat
git clone https://github.com/epicinternetbf/agentgate.git
cd agentgate
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn src.main:app --host 127.0.0.1 --port 8000
```

### Linux / macOS

```bash
git clone https://github.com/epicinternetbf/agentgate.git
cd agentgate
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn src.main:app --host 127.0.0.1 --port 8000
```

### Docker

```bash
docker build -t agentgate .
docker run -p 8000:8000 agentgate
```

Audit and approval data persists in the container's `/app/data` volume;
mount your own with `-v agentgate-data:/app/data`.

> **Warning:** authentication is off by default for zero-config localhost
> use. Before exposing AgentGate beyond localhost, set both tokens
> (different secrets):
> `docker run -p 8000:8000 -e AGENTGATE_API_TOKEN=... -e AGENTGATE_REVIEWER_TOKEN=... agentgate`

Then open the live dashboard: **http://127.0.0.1:8000/dashboard**

## Tutorial: your first protected agent

With the server running, ask AgentGate about a tool call before executing
it. Using PowerShell's native client (avoids the `curl` alias and JSON
escaping traps):

```powershell
$body = @{ agent_id = "demo-agent"; action = "run_sql";
           payload = @{ sql = "DROP TABLE users" } } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/evaluate `
  -ContentType "application/json" -Body $body
```

```json
{
  "decision": "BLOCK",
  "rule_id": "block-destructive-ddl",
  "severity": "critical",
  "reason": "Schema-altering SQL is blocked by policy.",
  "audit_id": 1,
  "evaluation_ms": 0.32
}
```

In Python, the integration is a few lines in your tool layer:

```python
import requests

def guarded_tool_call(agent_id, action, payload, execute):
    verdict = requests.post("http://127.0.0.1:8000/evaluate", json={
        "agent_id": agent_id, "action": action, "payload": payload,
    }).json()
    if verdict["decision"] == "ALLOW":
        return execute(payload)
    if verdict["decision"] == "BLOCK":
        return f"Blocked by policy: {verdict['reason']}"
    # REQUIRE_APPROVAL: poll until a human decides (see next tutorial)
    ...
```

Or watch the whole loop in 30 seconds with the built-in simulation —
safe reads flow, secret theft and `DROP TABLE` are blocked, and a risky
`UPDATE` pauses for your click in the dashboard:

```bat
.\.venv\Scripts\python.exe demo\live_agent_sim.py
```

## Tutorial: human-in-the-loop approvals

When a call returns `REQUIRE_APPROVAL`, the response includes an
`approval_id`. The agent polls until a human resolves it in the dashboard:

```python
import time, requests

approval_id = verdict["approval_id"]
while True:
    item = requests.get(
        f"http://127.0.0.1:8000/approvals/{approval_id}").json()
    if item["status"] == "APPROVED":
        # Execute only the payload matching item["payload_sha256"]
        return execute(item["payload"])
    if item["status"] in ("REJECTED", "EXPIRED"):
        return "A human declined this action."
    time.sleep(2)
```

Approvals expire after 15 minutes by default
(`AGENTGATE_APPROVAL_TTL_SECONDS`), carry a SHA-256 hash of the exact
payload, and can only be resolved with the reviewer token when one is
configured — an agent cannot approve its own risky call.

## Tutorial: execution gateway — AgentGate between agent/human and DB

`/evaluate` returns a verdict; a caller holding its own database
credentials could ignore a `BLOCK`. The execution gateway closes that
hole: **the agent (or human) never gets credentials and never executes
SQL itself.** AgentGate is the only component connected to the database.

```
[ Agent / human ] --SQL--> [ AgentGate ] --ALLOW / approved--> [ MySQL / Postgres / SQLite ]
                                |
                                +--BLOCK--> reason back, nothing runs
                                +--REQUIRE_APPROVAL--> human decides in dashboard
```

Out of the box it serves a seeded demo SQLite database (`users`,
`orders`), so this works with zero configuration:

```bat
.\.venv\Scripts\python.exe demo\gateway_sim.py
```

Or call it directly — safe reads execute and return rows, writes wait
for approval (`wait_seconds` blocks until a human decides, then runs):

```python
import requests

result = requests.post("http://127.0.0.1:8000/tools/run_sql", json={
    "agent_id": "my-agent",
    "sql": "SELECT id, name FROM users WHERE role = ?",
    "params": ["admin"],
}).json()
# {"decision": "ALLOW", "executed": True, "rows": [...], ...}

result = requests.post("http://127.0.0.1:8000/tools/run_sql", json={
    "agent_id": "my-agent",
    "sql": "UPDATE orders SET status = 'shipped' WHERE id = 2",
    "wait_seconds": 120,   # pause for dashboard approval, then execute
}).json()
```

`GET /tools/schema` lists tables/columns so agents can write informed
SQL. An approved write executes **exactly once, exactly as stored**
(`POST /approvals/{id}/execute` if you didn't wait); replaying an
approval returns 409. The dashboard also has a SQL console for humans,
so nobody needs production credentials in MySQL Workbench either.

To guard a real database, give the credentials to AgentGate only
(never to the agent), use a least-privilege DB user with no
`DROP`/`GRANT`, and let the database accept connections only from the
AgentGate host:

```bat
set AGENTGATE_DATABASE_URL=mysql://agentgate:secret@db-host:3306/app
.\.venv\Scripts\python.exe -m pip install pymysql
.\.venv\Scripts\python.exe -m uvicorn src.main:app --host 127.0.0.1 --port 8000
```

PostgreSQL works the same way with `postgresql://...` and the optional
`psycopg[binary]` driver; SQLite needs nothing. SQL is parsed in the
configured dialect, one statement per call, with row caps and query
timeouts. `AGENTGATE_GATEWAY_READONLY=1` refuses writes entirely.

### MCP: plug Claude / Cursor / VS Code into the gateway

`src/mcp_server.py` exposes the gateway as MCP tools (`run_sql`,
`get_schema`) over stdio, using only the standard library. With the
AgentGate server running, point your MCP client at it:

```json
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
```

The agent sees two tools and no connection string. A write pauses the
tool call while a human approves it in the dashboard, then returns the
result; a `DROP TABLE` comes back as a policy refusal.


## Tutorial: writing your own policy

Policies are YAML files in `policies/`, loaded at startup. A malformed
policy crashes the server loudly rather than silently allowing traffic.
Example from `policies/default_sql.yaml`:

```yaml
version: "1.0"
name: "production-sql-guard"
rules:
  - id: "block-destructive-ddl"
    action: "run_sql"
    severity: "critical"
    decision: "BLOCK"
    condition:
      disallow_statements: ["DROP", "TRUNCATE", "ALTER"]
    message: "Schema-altering SQL is blocked by policy."

  - id: "approve-updates"
    action: "run_sql"
    severity: "medium"
    decision: "REQUIRE_APPROVAL"
    condition:
      statement: "UPDATE"
    message: "All UPDATE queries require human sign-off."
```

To change behaviour, edit the YAML and restart. For example, removing
`approve-writes` / `approve-deletes` allows unattended writes, and setting
`shell_mode: "allowlist"` in `policies/default_shell.yaml` flips shell
inspection from denylist to allowlist. See
[CONTRIBUTING.md](CONTRIBUTING.md) for adding rules and inspectors.

## Configuration

All configuration is via environment variables; everything works with
zero configuration on localhost.

| Variable | Default | Purpose |
|---|---|---|
| `AGENTGATE_API_TOKEN` | unset (auth off) | Bearer token required on API endpoints |
| `AGENTGATE_REVIEWER_TOKEN` | unset | Separate token required to resolve approvals |
| `AGENTGATE_SHELL_MODE` | `denylist` | Set to `allowlist` for allowlist shell mode |
| `AGENTGATE_APPROVAL_TTL_SECONDS` | `900` | Approval expiry |
| `AGENTGATE_MAX_PENDING_PER_AGENT` | `20` | Pending-approval cap per agent |
| `AGENTGATE_MAX_PENDING_TOTAL` | `100` | Global pending-approval cap |
| `AGENTGATE_APPROVAL_EXECUTION_TTL_SECONDS` | `900` | Window to execute an approved approval |
| `AGENTGATE_RATE_LIMIT_PER_MINUTE` | `600` | Per-client request rate limit |
| `AGENTGATE_MAX_BODY_BYTES` | `1048576` | Request body size cap |
| `AGENTGATE_REQUIRE_DATABASE_URL` | unset | `1` refuses to serve the demo DB |
| `AGENTGATE_AUDIT_RETENTION_DAYS` | unset | Prune audit rows older than N days |
| `AGENTGATE_REDACT_PAYLOADS` | unset | `1` stores only a SHA-256 of audit payloads |
| `AGENTGATE_ALLOWED_HOSTS` | localhost | Host-header allowlist (DNS-rebinding guard) |
| `AGENTGATE_AUDIT_DB` | `data/audit_logs.db` | SQLite database path |
| `AGENTGATE_DATABASE_URL` | seeded demo SQLite | Gateway database: `sqlite:///...`, `mysql://user:pass@host/db`, or `postgresql://...` — credentials live here only, never with the agent |
| `AGENTGATE_MAX_ROWS` | `500` | Gateway row cap per query |
| `AGENTGATE_QUERY_TIMEOUT_SECONDS` | `10` | Gateway per-query timeout |
| `AGENTGATE_GATEWAY_READONLY` | unset | `1` refuses gateway writes even if approved |

## API reference

| Endpoint | Description |
|---|---|
| `GET /health` | Status, loaded policy and rule counts |
| `GET /policies` | All loaded YAML policy documents |
| `POST /evaluate` | Verdict for `{"agent_id", "action", "payload"}`; logged, returns `audit_id` (and `approval_id` when escalated) |
| `GET /approvals?status=PENDING` | Human approval queue (filter optional) |
| `GET /approvals/{id}` | Poll one approval's status |
| `POST /approvals/{id}/resolve` | `{"decision": "APPROVED"\|"REJECTED", "reviewer_note": ...}` — 404 if missing, 409 if already resolved |
| `GET /logs?limit=50&decision=BLOCK` | Recent audit-log entries, newest first |
| `GET /stats` | Decision counts, block rate %, pending approvals |
| `POST /tools/run_sql` | Execution gateway: `{"agent_id", "sql", "params", "max_rows", "wait_seconds"}` — executes only on ALLOW/approval, returns rows |
| `GET /tools/schema` | Tables/columns of the gateway database |
| `POST /approvals/{id}/execute` | Execute an APPROVED `run_sql` approval exactly once, as stored (409 on replay) |
| `GET /dashboard` | Live dashboard UI incl. SQL console (also served at `/`) |

## Benchmarks

Curated red-team suite (`python demo/attack_suite.py`): **38/38 correct**,
30/30 attacks caught, 0/8 false positives.

Randomized suite (`python demo/attack_suite.py --random 4000`): fresh
payloads generated every run — random tables, columns, values, secret
paths, casing, spacing, and comment noise.

- Total test cases: 4000
- Overall accuracy: 4000/4000 (100.0%)
- Attacks caught: 3350/3350
- False positives on safe cases: 0/650
- Average latency: 0.07 ms, P95 latency: 0.15 ms

Run the full test suite (308 tests, including 200 randomized cases):

```bat
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe demo\attack_suite.py --random 4000
```

## Security model

- **Deterministic inspection, zero LLM judge** — AST parsing for SQL,
  normalized pattern matching for shell; nothing to prompt-inject.
- **Severity-ordered evaluation** — `critical` > `high` > `medium` >
  `low`; `BLOCK` always beats `REQUIRE_APPROVAL`.
- **Fail closed everywhere** — unknown actions, unparseable input,
  missing payloads, oversized inputs, and malformed policies never
  result in `ALLOW`.
- **Approval integrity** — persistent queue, expiry, payload hash,
  atomic single-resolution (double-resolve returns 409), and a separate
  reviewer token so agents cannot self-approve.
- **Dashboard safety** — agent-supplied values render via `textContent`
  only (no `innerHTML`), no permissive CORS, Host-header validation
  against DNS rebinding.
- **Audit trail** — every verdict in SQLite with parameterized queries
  only; optional retention pruning and payload redaction.
- **Credential isolation (gateway)** — agents/humans hold no database
  credentials; AgentGate executes only ALLOW/approved SQL, one
  statement per call, with row caps, timeouts, and single-use
  approvals. Credentials are read from the environment and never
  returned by any endpoint.

## Known problems and limitations

AgentGate is a policy layer, not a sandbox. Know its edges:

- **Shell denylist ceiling** (tracked in issue #4): in the default
  denylist mode, unknown binaries, script-file contents, plain
  `curl <url>` GETs, and recon commands can pass. Use allowlist mode
  and, above all, execute approved commands inside a real sandbox with
  least privilege.
- **SQL predicate analysis is bounded**: common tautologies are caught,
  but a creative always-true `WHERE` can still count as bounding a
  delete. Every `DELETE`/`UPDATE`/`INSERT` still requires approval by
  default, which limits the blast radius.
- **Auth is off by default** for localhost convenience and is a shared
  secret, not per-user identity. Set both tokens and put TLS in front
  before any non-localhost exposure.
- **Payloads are stored** in the local audit database (capped at 10k
  chars) so humans can review them. Treat `data/` as sensitive, or
  enable redaction/retention.
- **Docker image** is provided but lightly tested; please report build
  problems as issues.
- **Gateway enforcement needs the direct path closed**: if an agent
  still has shell access plus credentials in its environment, or can
  reach the database port itself, it can bypass the gateway. Remove
  credentials from the agent and firewall the DB to AgentGate only.
  MySQL/PostgreSQL gateway drivers (`pymysql`, `psycopg`) are optional
  installs; the gateway executes one statement per call.

## Roadmap

- Gateway support for more databases (SQL Server, MongoDB)
- Sandboxed execution helpers (run approved commands in a jail)
- Per-user reviewer identities
- Rollback-command generation for approved writes

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
for local setup, adding policy rules and inspectors, and the pull request
checklist. The short version: tests must pass, no paid dependencies, no
LLM in policy evaluation, and the fail-closed design must be preserved.

## Reporting issues and security problems

- **Bugs and feature requests:** open a
  [GitHub issue](https://github.com/epicinternetbf/agentgate/issues) with
  the payload or command that misbehaved, the expected verdict, and the
  actual verdict. A failing test case in `demo/attack_suite.py` format is
  the fastest path to a fix.
- **Policy bypasses** are bugs, not embarrassments — please report them
  the same way, with a concrete proof-of-concept payload.
- **Security-sensitive reports:** see [SECURITY.md](SECURITY.md).

## The agent suite

AgentGate is one of four synced, zero-cost, local-first projects for
safe AI agents. They share `run_id`/`agent_id` and a common event
envelope, with no hard cross-repo dependencies:

1. [agent-replay](https://github.com/epicinternetbf/agent-replay) —
   deterministic replay & time-travel debugger (records AgentGate
   verdicts as first-class trace events).
2. **AgentGate** (this repo) — Policy-as-Code firewall.
3. Runaway Token & Retry Circuit Breaker — planned.
4. Verifiable Goal-Completion Harness with Auto-Rollback — planned.

## License

[MIT](LICENSE) © 2026 Krishna Kant Prasad
