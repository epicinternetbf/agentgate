# Security

AgentGate is a policy firewall between agents/humans and their tools.
`/evaluate` returns verdicts (`ALLOW` / `BLOCK` / `REQUIRE_APPROVAL`)
and never executes anything. The execution gateway
(`POST /tools/run_sql`, MCP via `src/mcp_server.py`) is the exception
for SQL: AgentGate holds the database credentials
(`AGENTGATE_DATABASE_URL`, environment only, never returned by any
endpoint) and executes only ALLOW or human-approved statements, so
the agent never needs — and must never be given — direct database
access. Shell commands are still never executed by AgentGate; run
approved shell actions inside a sandbox.

## Safe deployment

- Authentication is an **optional shared bearer token**, off by
  default. Set `AGENTGATE_API_TOKEN` to require
  `Authorization: Bearer <token>` on every endpoint except `/health`
  and the static dashboard page. Still bind to `127.0.0.1` (the README
  default) or put TLS in front: the token does not encrypt traffic,
  and audit entries contain the payloads agents proposed, which may
  include sensitive data.
- Keep secrets out of the repo: `.env` files, keys, credentials, and
  local audit databases are covered by `.gitignore`. If a secret is
  ever committed, rotate it — deleting the file does not unpublish it.
- Review policy files like code. A permissive rule is a security
  decision, not a configuration detail.

## Reporting a vulnerability

Please open a GitHub issue describing the problem, or use GitHub's
private vulnerability reporting if enabled on this repository.
Do not include real credentials, tokens, or personal data in reports;
a minimal synthetic payload that reproduces the issue is ideal.

## Gateway deployment

- Give AgentGate a **least-privilege database user** (no `DROP`,
  `GRANT`, or file privileges) and firewall the database so only the
  AgentGate host can connect. If the agent retains credentials or a
  network path to the DB, it can bypass the gateway.
- Approved writes execute exactly once, exactly as stored; replay
  returns 409. Policy is re-checked at execution time.
- `AGENTGATE_GATEWAY_READONLY=1` refuses writes entirely. Row caps
  (`AGENTGATE_MAX_ROWS`) and query timeouts
  (`AGENTGATE_QUERY_TIMEOUT_SECONDS`) bound result size and runtime.

## Approval workflow hardening
- Set `AGENTGATE_REVIEWER_TOKEN` (distinct from `AGENTGATE_API_TOKEN`):
  only it can resolve approvals, so an agent cannot self-approve.
- Approvals expire after `AGENTGATE_APPROVAL_TTL_SECONDS` (default 900)
  and carry `payload_sha256`; execute only the payload matching that hash.
- Host headers are restricted (`AGENTGATE_ALLOWED_HOSTS`, default
  localhost) against DNS rebinding.
- Note: approval payloads are stored raw for human review even when
  `AGENTGATE_REDACT_PAYLOADS=1` hashes audit payloads; protect the DB file.
