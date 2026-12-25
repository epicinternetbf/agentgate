# Security

AgentGate is a policy-evaluation service. It returns verdicts
(`ALLOW` / `BLOCK` / `REQUIRE_APPROVAL`); it does not execute SQL or
shell commands itself. Your tool layer must enforce the verdict and
run approved actions inside a sandbox.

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

## Approval workflow hardening
- Set `AGENTGATE_REVIEWER_TOKEN` (distinct from `AGENTGATE_API_TOKEN`):
  only it can resolve approvals, so an agent cannot self-approve.
- Approvals expire after `AGENTGATE_APPROVAL_TTL_SECONDS` (default 900)
  and carry `payload_sha256`; execute only the payload matching that hash.
- Host headers are restricted (`AGENTGATE_ALLOWED_HOSTS`, default
  localhost) against DNS rebinding.
- Note: approval payloads are stored raw for human review even when
  `AGENTGATE_REDACT_PAYLOADS=1` hashes audit payloads; protect the DB file.
