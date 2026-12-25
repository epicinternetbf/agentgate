# Contributing to AgentGate

Thanks for helping make AI agents safer. AgentGate is zero-cost and
local-first: **no paid APIs, and no LLM in policy evaluation** -- ever.
Deterministic rules are the whole point.

## Local setup

```powershell
# Windows / PowerShell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe demo\attack_suite.py
```

```bash
# Linux / macOS
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -v
.venv/bin/python demo/attack_suite.py
```

## Adding a policy rule

Rules live in `policies/*.yaml` and are loaded at startup (a malformed
policy crashes loudly -- fail closed). Add a rule with a unique `id`,
`action` (`run_sql`, `run_shell`, `read_file`, `write_file`),
`decision` (`ALLOW` / `BLOCK` / `REQUIRE_APPROVAL`), `severity`
(`critical` > `high` > `medium` > `low`; severity wins over file
order), a human-readable `reason`, and the inspector condition for
that action. Then add a test case in `tests/test_engine.py` and, for
attacks, a case in `demo/attack_suite.py`.

## Adding an inspector

Inspectors live in `src/inspectors/` and turn a payload into a verdict
dict: `decision`, `rule_id`, `severity`, `reason`, `message`,
`matched_pattern`, `evaluation_ms`. Rules:

- **Fail closed**: empty, missing, non-string, oversized, or
  unparseable input returns `BLOCK`, never an exception or `ALLOW`.
- Parse structure, don't guess: SQL goes through the sqlglot AST;
  shell patterns match raw + de-obfuscated text.
- No network calls, no LLM calls, no paid dependencies.
- Wire the action in `src/engine.py`, add a policy file in
  `policies/`, and cover ALLOW / BLOCK / REQUIRE_APPROVAL in tests.

## Pull request checklist

- [ ] `pytest -v` passes and `python demo/attack_suite.py` is 100%
- [ ] New behaviour has tests, including a fail-closed case
- [ ] No paid dependencies; no LLM in policy evaluation
- [ ] Fail-closed design preserved (unknown/unparseable = `BLOCK`)
- [ ] No secrets, personal data, or runtime DBs in the diff
- [ ] README/docs updated if behaviour or endpoints changed
