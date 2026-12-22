"""Deterministic SQL inspection for AgentGate (Milestone 1).

The inspector parses SQL into an AST with sqlglot -- never regex, and
never an LLM -- then evaluates the parsed statements against the
``run_sql`` rules loaded from YAML policy files.

Design notes
------------
* Fail-closed: empty, unparseable, or unrecognised SQL is BLOCKed.
  A firewall that guesses is worse than one that refuses.
* Every statement in a multi-statement payload is inspected, so a
  stacked query such as ``SELECT 1; DROP TABLE users`` cannot smuggle
  a destructive statement past a benign first one.
* DML nested in a CTE (``WITH x AS (...) DELETE ...``) is found by
  walking the AST, not by looking at the first keyword.
* WHERE-clause checks are per-statement: a WHERE on some other
  statement in the payload does not excuse an unbounded DELETE.
* Decision priority is BLOCK > REQUIRE_APPROVAL > ALLOW, regardless
  of the order rules appear in the YAML file.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp

# AST node class -> policy statement name. Only these statement types
# are understood; anything else (GRANT, PRAGMA, ATTACH, COPY, ...)
# fails closed as "unrecognised" rather than slipping through as ALLOW.
_STATEMENT_NODES: list[tuple[type, str]] = [
    (exp.Select, "SELECT"),
    (exp.Union, "SELECT"),
    (exp.Insert, "INSERT"),
    (exp.Update, "UPDATE"),
    (exp.Delete, "DELETE"),
    (exp.Drop, "DROP"),
    (exp.TruncateTable, "TRUNCATE"),
    (exp.Alter, "ALTER"),
    (exp.Create, "CREATE"),
    (exp.Merge, "MERGE"),
]

# Statement types the engine recognises even when no rule matches them.
# CREATE/MERGE are recognised here but have no Milestone 1 rule, so the
# policy file decides their fate (add a rule to block them).
KNOWN_STATEMENTS = {name for _, name in _STATEMENT_NODES}

# Condition keys supported in a run_sql rule's ``condition:`` mapping.
# The engine validates against this at load time so a typo'd condition
# fails loudly at startup instead of silently never matching.
SUPPORTED_CONDITIONS = {"disallow_statements", "statement", "require_where_clause"}

_DECISION_RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}


@dataclass
class SqlReport:
    """Parsed view of a SQL payload, shared by the rule checks below."""

    statements: list[str] = field(default_factory=list)
    # One entry per DELETE/UPDATE node: True if that node has a WHERE.
    delete_has_where: list[bool] = field(default_factory=list)
    update_has_where: list[bool] = field(default_factory=list)
    multiple_statements: bool = False
    parse_ok: bool = True
    error: str | None = None

    @property
    def has_where(self) -> bool:
        """Backwards-compatible summary: any DELETE/UPDATE has a WHERE."""
        return any(self.delete_has_where + self.update_has_where)


def _statement_name(node: exp.Expression) -> str | None:
    for cls, name in _STATEMENT_NODES:
        if isinstance(node, cls):
            return name
    return None


def inspect_sql(sql: str) -> SqlReport:
    """Parse ``sql`` with sqlglot and classify every statement in it.

    Never raises: parse failures come back as ``parse_ok=False`` so the
    caller can fail closed.
    """
    if not isinstance(sql, str) or not sql.strip():
        return SqlReport(parse_ok=False, error="Empty SQL payload.")

    try:
        parsed = [
            node
            for node in sqlglot.parse(sql, error_level=sqlglot.ErrorLevel.RAISE)
            if node is not None
        ]
    except Exception as exc:  # sqlglot raises ParseError; be defensive.
        return SqlReport(parse_ok=False, error=f"SQL parse error: {exc}")

    if not parsed:
        return SqlReport(parse_ok=False, error="Empty SQL payload.")

    report = SqlReport(multiple_statements=len(parsed) > 1)
    seen: list[str] = []

    for top in parsed:
        top_name = _statement_name(top)
        if top_name is None:
            # e.g. GRANT / PRAGMA / ATTACH / a bare command. Record the
            # raw node type; evaluate_sql() blocks unrecognised types.
            report.statements.append(top.key.upper())
            continue

        # Top-level type first, then any nested DML/DDL (CTE bodies,
        # subqueries) so statement_types reads naturally.
        names = [top_name]
        for node in top.walk(bfs=False):
            # walk() yields (node, parent, key) tuples.
            child = node[0] if isinstance(node, tuple) else node
            name = _statement_name(child)
            if name and name not in names:
                names.append(name)
            if isinstance(child, exp.Delete):
                report.delete_has_where.append(child.args.get("where") is not None)
            elif isinstance(child, exp.Update):
                report.update_has_where.append(child.args.get("where") is not None)
        seen.extend(names)

    # De-duplicate while preserving order, but keep one entry per
    # top-level statement so stacked queries stay visible.
    report.statements = report.statements + [
        name for name in seen if name not in report.statements
    ] if report.statements else seen
    return report


def _rule_matches(rule: dict, report: SqlReport) -> bool:
    """Return True if a single run_sql rule matches the parsed SQL."""
    condition = rule.get("condition") or {}
    statements = set(report.statements)

    disallowed = condition.get("disallow_statements")
    if disallowed:
        wanted = {str(s).upper() for s in disallowed}
        if wanted & statements:
            return True

    statement = condition.get("statement")
    if statement:
        statement = str(statement).upper()
        if statement not in statements:
            return False
        if condition.get("require_where_clause"):
            # Match only if at least one such statement lacks a WHERE.
            # (A WHERE 1=1 tautology still counts as a WHERE in
            # Milestone 1 -- see README "Known limitations".)
            has_where = {
                "DELETE": report.delete_has_where,
                "UPDATE": report.update_has_where,
            }.get(statement, [])
            return any(not present for present in has_where) if has_where else True
        return True

    return False


def _verdict(
    decision: str,
    rule_id: str | None,
    severity: str,
    reason: str,
    statement_types: list[str],
    started: float,
) -> dict:
    return {
        "decision": decision,
        "rule_id": rule_id,
        "severity": severity,
        "reason": reason,
        # Alias: earlier AgentGate code / dashboard used "message".
        "message": reason,
        "matched_pattern": None,
        "statement_types": statement_types,
        "evaluation_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def evaluate_sql(sql: str, rules: list[dict]) -> dict:
    """Evaluate ``sql`` against the loaded ``run_sql`` rules.

    ``rules`` are the raw rule mappings from the YAML policy files.
    Returns the structured verdict dict described in the README.
    """
    started = time.perf_counter()
    report = inspect_sql(sql)

    if not report.parse_ok:
        return _verdict(
            "BLOCK",
            "unparseable-sql",
            "high",
            f"{report.error} Blocked (fail-closed).",
            report.statements,
            started,
        )

    unknown = [s for s in report.statements if s not in KNOWN_STATEMENTS]
    if unknown:
        return _verdict(
            "BLOCK",
            "unrecognised-statement",
            "high",
            f"Unrecognised SQL statement type(s): {', '.join(sorted(set(unknown)))}. "
            "Blocked (fail-closed).",
            report.statements,
            started,
        )

    # Evaluate every matching rule, then keep the strictest decision
    # (first rule wins ties, so YAML order still breaks ties).
    best: dict | None = None
    for rule in rules:
        if rule.get("action") != "run_sql":
            continue
        if not _rule_matches(rule, report):
            continue
        if best is None or _DECISION_RANK.get(rule.get("decision"), 0) > _DECISION_RANK.get(
            best.get("decision"), 0
        ):
            best = rule

    if best is not None:
        return _verdict(
            best["decision"],
            best.get("id"),
            best.get("severity", "medium"),
            best.get("message", "Matched policy rule."),
            report.statements,
            started,
        )

    return _verdict(
        "ALLOW",
        None,
        "low",
        "No policy rule matched; allowed.",
        report.statements,
        started,
    )
