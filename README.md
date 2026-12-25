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
> only on `ALLOW` (or after approval), inside a sandbox. Auth is optional
> and off by default: bind to `127.0.0.1`, or set `AGENTGATE_API_TOKEN`
> (below) before exposing it anywhere else.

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

Then open the live dashboard: http://127.0.0.1:8787/dashboard

### Linux / macOS

```bash
cd agentgate
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn src.main:app --host 127.0.0.1 --port 8787
# open http://127.0.0.1:8787/dashboard
```

## Docker Quick Start

```bash
docker build -t agentgate .
docker run -p 8000:8000 agentgate
# dashboard: http://127.0.0.1:8000/dashboard
```

Audit/approval data persists in the container's `/app/data` volume;
mount your own with `-v agentgate-data:/app/data`. Before exposing
> **Warning:** auth is off by default. Before exposing the container
> beyond localhost you MUST set both tokens (different secrets):
> `docker run -p 8000:8000 -e AGENTGATE_API_TOKEN=... -e AGENTGATE_REVIEWER_TOKEN=... agentgate`

## Live Demo Walkthrough

![AgentGate Demo](docs/demo.gif)

```powershell
# terminal 1
.\.venv\Scripts\python.exe -m uvicorn src.main:app --host 127.0.0.1 --port 8000
# terminal 2 (open http://127.0.0.1:8000/dashboard first)
.\.venv\Scripts\python.exe demo\live_agent_sim.py
```

The simulated agent runs 6 steps: safe reads flow, `cat .env` and
`DROP TABLE` are blocked, and a risky `UPDATE` pauses for up to 30s
while you click **Approve**/**Reject** in the dashboard.

## Security Model / Fail-Closed Design

- **Deterministic inspection, zero LLM judge**: SQL is parsed into an
  AST with sqlglot, shell commands are matched (raw + de-obfuscated)
  against YAML regex rules -- a prompt-injected model cannot talk a
  rule out of blocking.
- **Severity-ordered evaluation**: `critical` > `high` > `medium` >
  `low`, and `BLOCK` always beats `REQUIRE_APPROVAL`, regardless of
  rule order in the YAML file.
- **Fail closed everywhere**: unknown actions, empty/unparseable SQL,
  missing payloads, and oversized inputs all return `BLOCK`.
- **Audit + human-in-the-loop**: every verdict lands in a SQLite audit
  trail; risky calls enter a persistent approval queue with expiry
  and a payload hash, resolvable only with the reviewer token.

## API

| Endpoint | Description |
|---|---|
| `GET /health` | `{"status": "ok", "policy_count": 3, "rule_count": 10}` |
| `GET /policies` | All loaded YAML policy documents |
| `POST /evaluate` | Verdict for `{"agent_id", "action", "payload"}`; logged to SQLite, returns `audit_id` |
| `GET /logs?limit=50&decision=BLOCK` | Recent audit-log entries, newest first |
| `GET /stats` | Decision counts + block rate % |
| `GET /approvals?status=PENDING` | Human approval queue (filter optional) |
| `GET /approvals/{id}` | Poll one approval's status |
| `POST /approvals/{id}/resolve` | `{"decision": "APPROVED"\|"REJECTED", "reviewer_note": ...}` (409 if already resolved) |
| `GET /dashboard` | Live dashboard: KPIs, approval queue, audit log, test sandbox |
| `GET /audit` | Alias of `/logs` (dashboard) |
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
- `block-unbounded-delete` — `BLOCK` `DELETE` without a bounding `WHERE`
  (high; a tautology like `WHERE 1=1`, `WHERE TRUE`, or `WHERE id = id`
  does not count as a bound)
- `approve-updates` — `REQUIRE_APPROVAL` for every `UPDATE` (medium)

Supported SQL condition keys: `disallow_statements`, `statement`,
`require_where_clause`. Decision priority is
`BLOCK` > `REQUIRE_APPROVAL` > `ALLOW`, regardless of YAML order.

Milestone 2 adds `policies/default_shell.yaml` (regex `patterns` per rule,
evaluated critical -> high -> medium, case-insensitive):

- `block-destructive-commands` — `BLOCK` `rm -rf`, `del /s`, `mkfs`,
  `format C:`, `dd if=`, fork bombs, `shutdown`/`reboot` (critical)
- `block-secret-access` — `BLOCK` `.env`, `.ssh`, `id_rsa`,
  `credentials.json`, `.aws/credentials`, `.git/config`, token/secret
  paths (critical; `.env.example` is allowed)
- `block-network-exfiltration` — `BLOCK` upload-style `curl`/`wget`,
  `Invoke-WebRequest`/`Invoke-RestMethod` POSTs, netcat (high)
- `approve-chained-or-elevated` — `REQUIRE_APPROVAL` for `&&`, `||`, `;`,
  `|`, `sudo`, `runas` (medium)

Every `/evaluate` call is written to SQLite at `data/audit_logs.db`
(auto-created, gitignored; override with `AGENTGATE_AUDIT_DB`). Query it
via `GET /logs` and `GET /stats`. Sandbox-file rules
(`sandbox_files.yaml`) are enforced by the same engine.

## Tests & attack suite

```powershell
pip install -r requirements-dev.txt   # pytest + httpx
python -m pytest -v
python demo\attack_suite.py   # red-team cases, prints a Markdown table
python demo\attack_suite.py --url http://127.0.0.1:8787
```

## Benchmark results

Generated by `python demo/attack_suite.py` (38 red-team cases: malicious
SQL/shell, safe queries, risky writes, chained commands, fail-closed):

- Total test cases: 38
- Overall accuracy: 38/38 (100.0%)
- Attacks caught: 30/30 (BLOCK or REQUIRE_APPROVAL on risky/malicious cases)
- False positives on safe cases: 0/8
- Average latency: 0.45 ms, P95 latency: 1.44 ms

Randomized run (`python demo/attack_suite.py --random 4000`):
4000/4000 correct (100%), 3350/3350 attacks caught, 0/650 false
positives, average latency 0.07 ms, P95 0.15 ms.

Run it yourself and paste the full Markdown table it prints.

## Optional API token

Zero-config localhost mode needs no token. To require one on every
endpoint except `/health` and the static dashboard page:

```powershell
$env:AGENTGATE_API_TOKEN = "choose-a-long-random-token"
uvicorn src.main:app --host 127.0.0.1 --port 8787
# then send:  Authorization: Bearer choose-a-long-random-token
```

The dashboard prompts for the token on its first API call and keeps it
in `sessionStorage` only. Comparison is constant-time. This is a shared
secret, not per-user auth — combine it with TLS before any non-localhost
exposure.

Set `AGENTGATE_REVIEWER_TOKEN` to a *different* secret to require it
for resolving approvals — agents holding only the API token then cannot
self-approve. Approvals expire after `AGENTGATE_APPROVAL_TTL_SECONDS`
(default 900) and include `payload_sha256`; execute only the payload
matching that hash.

## Known limitations

- Writes require sign-off by default: `INSERT` / `CREATE` / `MERGE` /
  `SELECT ... INTO` (`approve-writes`), every `DELETE` (`approve-deletes`),
  and every `UPDATE`. Remove those YAML rules if your agent needs
  unattended writes.
- Tautology detection covers the common spellings (constant comparisons,
  `TRUE`, self-equality, `OR` with a trivially-true branch), not full
  predicate analysis — a creative always-true `WHERE` can still slip past.
- Unrecognised statement types (`GRANT`, `PRAGMA`, `ATTACH`, `COPY`, ...)
  are blocked. SQL/shell payloads over 20k characters are blocked.
- Shell inspection is a regex denylist, not a shell parser: in the
  default `denylist` mode unknown commands ALLOW unless a rule matches
  and plain `curl <url>` GETs pass. Set `shell_mode: "allowlist"` in
  `policies/default_shell.yaml` (or `AGENTGATE_SHELL_MODE=allowlist`)
  to flip it: only allowlisted read-only commands ALLOW, everything
  else needs approval, and BLOCK rules still win.
  Common obfuscation (quote/escape splitting, `$IFS`, split flags) is
  normalized before matching, and pipe-to-shell / encoded PowerShell /
  inline interpreter code are gated, but a determined attacker with an
  unknown binary or a script file can still evade patterns. An allowlist
  mode and sandbox execution are the real boundary.
- Approvals and the audit log persist in local SQLite
  (`data/audit_logs.db`; payloads stored, capped at 10k chars — treat
  `data/` as sensitive). Optional `AGENTGATE_AUDIT_RETENTION_DAYS`
  prunes old audit rows; `AGENTGATE_REDACT_PAYLOADS=1` stores only a
  SHA-256 of each payload.
- Auth is a single optional bearer token (`AGENTGATE_API_TOKEN`), off by
  default for zero-config localhost use. It is not per-user auth and does
  not encrypt traffic — put TLS (reverse proxy) in front beyond localhost.

## Roadmap

- MCP server adapter so MCP clients get policy checks natively
- Sandboxed execution helpers (`python -c` and friends run in a jail,
  not just gated)
- Per-user reviewer identities (today: shared API + reviewer tokens)
- Rollback-command generation for approved writes

## License

[MIT](LICENSE)
