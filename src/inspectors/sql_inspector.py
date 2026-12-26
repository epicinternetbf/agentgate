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
  A trivially-true WHERE (``1=1``, ``TRUE``, ``id = id``,
  ``id = 1 OR 1=1``) is not a bound and counts as no WHERE.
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
    (exp.Show, "SELECT"),       # SHOW TABLES / SHOW CREATE TABLE ...
    (exp.Describe, "SELECT"),   # DESCRIBE users
]

# Statement types the engine recognises even when no rule matches them.
# CREATE/MERGE are recognised here but have no Milestone 1 rule, so the
# policy file decides their fate (add a rule to block them).
KNOWN_STATEMENTS = {name for _, name in _STATEMENT_NODES}

# Condition keys supported in a run_sql rule's ``condition:`` mapping.
# The engine validates against this at load time so a typo'd condition
# fails loudly at startup instead of silently never matching.
SUPPORTED_CONDITIONS = {"disallow_statements", "statement", "require_where_clause", "disallow_functions"}
MAX_SQL_CHARS = 20_000
MAX_STATEMENTS = 50

_DECISION_RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}


@dataclass
class SqlReport:
    """Parsed view of a SQL payload, shared by the rule checks below."""

    statements: list[str] = field(default_factory=list)
    # One entry per DELETE/UPDATE node: True only if that node has a
    # WHERE that actually bounds it (a tautology such as WHERE 1=1
    # records False, exactly like a missing WHERE).
    delete_has_where: list[bool] = field(default_factory=list)
    update_has_where: list[bool] = field(default_factory=list)
    multiple_statements: bool = False
    functions: list[str] = field(default_factory=list)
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


_UNKNOWN = object()  # sentinel: not a compile-time constant


def _constant_value(node: exp.Expression):
    """Value of a literal node, or _UNKNOWN if it is not a constant.

    Numbers come back as float (1 and 1.0 compare equal, as in SQL),
    strings as str, booleans as bool, NULL as None.
    """
    if isinstance(node, exp.Paren):
        return _constant_value(node.this)
    if isinstance(node, exp.Boolean):
        return bool(node.this)
    if isinstance(node, exp.Null):
        return None
    if isinstance(node, exp.Neg):
        value = _constant_value(node.this)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return -value
        return _UNKNOWN
    if isinstance(node, exp.Literal):
        if node.is_string:
            return node.this
        try:
            return float(node.this)
        except (TypeError, ValueError):
            return _UNKNOWN
    return _UNKNOWN


_COMPARISONS = {
    exp.EQ: lambda a, b: a == b,
    exp.NEQ: lambda a, b: a != b,
    exp.LT: lambda a, b: a < b,
    exp.LTE: lambda a, b: a <= b,
    exp.GT: lambda a, b: a > b,
    exp.GTE: lambda a, b: a >= b,
}


def _constant_truth(node: exp.Expression) -> bool | None:
    """True/False if the predicate is trivially constant, else None.

    Covers the common tautology spellings -- constant comparisons
    (``1=1``, ``1<2``, ``'a'='a'``), ``TRUE``, ``NOT FALSE``,
    self-equality (``id = id``), constant ``IN`` lists, and boolean
    combinations (``id = 1 OR 1=1`` is always true; ``1=1 AND id = 1``
    is not, because the second conjunct still bounds the statement).
    Anything it cannot prove constant returns None, so a real bound
    is never mistaken for a tautology. This is deliberately not full
    predicate analysis.
    """
    if isinstance(node, exp.Paren):
        return _constant_truth(node.this)
    if isinstance(node, exp.Not):
        inner = _constant_truth(node.this)
        return None if inner is None else not inner
    if isinstance(node, exp.And):
        left, right = _constant_truth(node.this), _constant_truth(node.expression)
        if left is False or right is False:
            return False
        return True if left is True and right is True else None
    if isinstance(node, exp.Or):
        left, right = _constant_truth(node.this), _constant_truth(node.expression)
        if left is True or right is True:
            return True
        return False if left is False and right is False else None
    if isinstance(node, exp.Is):
        left, right = _constant_value(node.this), _constant_value(node.expression)
        if left is not _UNKNOWN and right is not _UNKNOWN:
            return left is right if right is None or isinstance(right, bool) else left == right
        return None
    if isinstance(node, exp.Exists):
        inner = node.this
        # EXISTS (SELECT 1) is always true; EXISTS over a table is not.
        if isinstance(inner, exp.Select) and not inner.args.get("from_") \
                and not inner.args.get("where"):
            return True
        return None
    if isinstance(node, exp.In):
        value = _constant_value(node.this)
        options = [_constant_value(item) for item in node.expressions]
        if value is not _UNKNOWN and options and all(o is not _UNKNOWN for o in options):
            return value in options
        return None
    for cls, compare in _COMPARISONS.items():
        if isinstance(node, cls):
            # Self-comparison of the same column: id = id / id >= id
            # match every non-NULL row, so they do not bound anything.
            if (
                isinstance(node.this, exp.Column)
                and isinstance(node.expression, exp.Column)
                and node.this.sql().lower() == node.expression.sql().lower()
                and cls in (exp.EQ, exp.LTE, exp.GTE)
            ):
                return True
            left, right = _constant_value(node.this), _constant_value(node.expression)
            if left is _UNKNOWN or right is _UNKNOWN or left is None or right is None:
                return None  # comparison with NULL is never true, just unknown
            if isinstance(left, bool) != isinstance(right, bool):
                return None
            try:
                return bool(compare(left, right))
            except TypeError:
                return None  # e.g. 'a' < 1: dialect-dependent, do not guess
    value = _constant_value(node)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return None


def _has_bounding_where(node: exp.Expression) -> bool:
    """True if the DELETE/UPDATE has a WHERE that is not a tautology."""
    where = node.args.get("where")
    if where is None:
        return False
    return _constant_truth(where.this) is not True


# Dialects sqlglot can parse; anything else fails closed in the engine.
SUPPORTED_DIALECTS = {
    "mysql", "postgres", "sqlite", "duckdb", "tsql", "oracle",
    "snowflake", "bigquery", "spark", "hive", "redshift", "clickhouse",
}
_DIALECT_ALIASES = {"postgresql": "postgres", "mssql": "tsql",
                    "sqlserver": "tsql", "mariadb": "mysql"}


def normalize_dialect(dialect: object) -> str | None:
    """Canonical sqlglot dialect name, or None if unsupported."""
    if dialect is None:
        return None
    if not isinstance(dialect, str):
        return ""
    name = dialect.strip().lower()
    name = _DIALECT_ALIASES.get(name, name)
    return name if name in SUPPORTED_DIALECTS else ""


def inspect_sql(sql: str, dialect: str | None = None) -> SqlReport:
    """Parse ``sql`` with sqlglot and classify every statement in it.

    Never raises: parse failures come back as ``parse_ok=False`` so the
    caller can fail closed.
    """
    if not isinstance(sql, str) or not sql.strip():
        return SqlReport(parse_ok=False, error="Empty SQL payload.")
    if len(sql) > MAX_SQL_CHARS:
        return SqlReport(parse_ok=False,
                         error=f"SQL exceeds {MAX_SQL_CHARS} characters.")

    try:
        parsed = [
            node
            for node in sqlglot.parse(sql, read=dialect or None,
                                      error_level=sqlglot.ErrorLevel.RAISE)
            if node is not None
        ]
    except Exception as exc:  # sqlglot raises ParseError; be defensive.
        return SqlReport(parse_ok=False, error=f"SQL parse error: {exc}")

    if not parsed:
        return SqlReport(parse_ok=False, error="Empty SQL payload.")

    if len(parsed) > MAX_STATEMENTS:
        return SqlReport(parse_ok=False,
                         error=f"More than {MAX_STATEMENTS} statements.")
    report = SqlReport(multiple_statements=len(parsed) > 1)
    seen: list[str] = []

    for top in parsed:
        # SHOW ... INTO OUTFILE writes a file: never a plain read.
        if isinstance(top, exp.Show) and top.args.get("into_outfile"):
            report.statements.append("CREATE")
            continue
        # EXPLAIN <select> is a read; EXPLAIN ANALYZE executes, so
        # only the plain form over a SELECT is recognised.
        if isinstance(top, exp.Command) and \
                str(top.this).upper() == "EXPLAIN":
            inner = str(top.args.get("expression") or "")
            inner = inner.strip().strip("'")
            if inner.upper().startswith("SELECT") and \
                    "ANALYZE" not in inner.upper().split("SELECT")[0]:
                report.statements.append("SELECT")
                continue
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
            if isinstance(child, exp.Select) and child.args.get("into"):
                if "CREATE" not in names:  # SELECT ... INTO creates a table
                    names.append("CREATE")
            if isinstance(child, exp.Dot) and isinstance(
                    child.expression, exp.Func):
                # Schema-qualified call, e.g. UTL_HTTP.REQUEST(...):
                # the qualifier is the dangerous part, not REQUEST.
                qualifier = child.this.name.lower() if hasattr(
                    child.this, "name") else ""
                if qualifier and qualifier not in report.functions:
                    report.functions.append(qualifier)
            if isinstance(child, exp.Func):
                fname = child.sql(dialect="").split("(", 1)[0].strip().lower()
                # Anonymous nodes carry the raw name; named funcs use key.
                fname = (child.name or fname).lower() if hasattr(child, "name") else fname
                if fname and fname not in report.functions:
                    report.functions.append(fname)
            if isinstance(child, exp.Delete):
                report.delete_has_where.append(_has_bounding_where(child))
            elif isinstance(child, exp.Update):
                report.update_has_where.append(_has_bounding_where(child))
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

    bad_funcs = condition.get("disallow_functions")
    if bad_funcs:
        wanted = {str(f).lower() for f in bad_funcs}
        if wanted & set(report.functions):
            return True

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
            # Match only if at least one such statement lacks a
            # bounding WHERE (missing, or a tautology like 1=1).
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


def evaluate_sql(sql: str, rules: list[dict],
                 dialect: str | None = None) -> dict:
    """Evaluate ``sql`` against the loaded ``run_sql`` rules.

    ``rules`` are the raw rule mappings from the YAML policy files.
    Returns the structured verdict dict described in the README.
    """
    started = time.perf_counter()
    report = inspect_sql(sql, dialect=dialect)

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
