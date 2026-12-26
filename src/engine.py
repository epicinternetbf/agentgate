"""AgentGate policy engine: deterministic, fail-closed, no LLM calls.

Policies are YAML files in ``policies/`` -- version-control them like
infrastructure. The engine loads every ``*.yaml`` file there, validates
the rules at startup (a malformed policy should crash loudly, not
silently allow traffic), and routes each proposed tool call to the
inspector for its action:

    run_sql     -> src/inspectors/sql_inspector.py   (Milestone 1)
    run_shell   -> src/inspectors/shell_inspector.py (Milestone 2)
    read_file / write_file -> sandbox path checks    (Milestone 2)

Any other action is BLOCKed. That fail-closed default is the whole
point: an agent inventing a new tool name gets a refusal, not a pass.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

import yaml

from .inspectors.shell_inspector import (
    SUPPORTED_CONDITIONS as SHELL_CONDITIONS,
)
from .inspectors.shell_inspector import evaluate_shell
from .inspectors.sql_inspector import (
    SUPPORTED_CONDITIONS,
    evaluate_sql,
    normalize_dialect,
)

ALLOW, BLOCK, REQUIRE_APPROVAL = "ALLOW", "BLOCK", "REQUIRE_APPROVAL"
DECISIONS = {ALLOW, BLOCK, REQUIRE_APPROVAL}
KNOWN_ACTIONS = {"run_sql", "run_shell", "read_file", "write_file"}

# File rules (sandbox_files.yaml) use a flat condition_type format.
KNOWN_CONDITION_TYPES = {
    "file_secret_path",
    "file_outside_workspace",
}

SECRET_PATH = re.compile(
    r"(^|[/\\])(\.env(?!\.example(?:$|[/\\]))(\.[^/\\]*)?|\.ssh|\.aws|\.kube|"
    r"\.git|\.docker|\.gnupg|\.azure|gcloud|\.npmrc|\.netrc|\.pypirc|"
    r"id_rsa|id_ed25519|credentials(\.[^/\\]*)?|"
    r"(?:[^/\\]*[-_.])?(?:token|secret|password)(?:[-_.][^/\\]*)?|"
    r"[^/\\]*\.(pem|key))($|[/\\])",
    re.I,
)

ROOT = Path(__file__).resolve().parent.parent


def load_policies(policies_dir: str | Path) -> list[dict]:
    """Load and validate every YAML policy document in a directory.

    Returns the list of policy documents (each with ``name``,
    ``version`` and ``rules``). Raises ValueError on any malformed
    file or rule -- fail closed at startup, never at request time.
    """
    policies_dir = Path(policies_dir)
    if not policies_dir.is_dir():
        raise ValueError(f"Policies directory not found: {policies_dir}")

    policies: list[dict] = []
    for path in sorted(policies_dir.glob("*.yaml")) + sorted(policies_dir.glob("*.yml")):
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML in {path.name}: {exc}") from exc
        if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
            raise ValueError(f"{path.name}: expected a mapping with a 'rules' list.")

        seen_ids = set()
        for rule in document["rules"]:
            _validate_rule(rule, path.name)
            if rule["id"] in seen_ids:
                raise ValueError(
                    f"{path.name}: duplicate rule id {rule['id']!r}.")
            seen_ids.add(rule["id"])
        document.setdefault("name", path.stem)
        document["source_file"] = path.name
        policies.append(document)

    if not policies:
        raise ValueError(f"No policy files (*.yaml) found in {policies_dir}")
    return policies


def _validate_rule(rule: Any, source: str) -> None:
    if not isinstance(rule, dict):
        raise ValueError(f"{source}: each rule must be a mapping, got {rule!r}")
    for key in ("id", "action", "decision"):
        if not rule.get(key):
            raise ValueError(f"{source}: rule {rule.get('id', '?')!r} is missing {key!r}.")
    if rule["action"] not in KNOWN_ACTIONS:
        # A typo'd action would load silently and never match --
        # fail closed at startup instead of failing open at runtime.
        raise ValueError(
            f"{source}: rule {rule['id']!r} has unknown action "
            f"{rule['action']!r} (expected one of {sorted(KNOWN_ACTIONS)}).")
    if str(rule.get("severity", "medium")).lower() not in (
            "critical", "high", "medium", "low"):
        raise ValueError(
            f"{source}: rule {rule['id']!r} has unknown severity "
            f"{rule.get('severity')!r}.")
    if rule["decision"] not in DECISIONS:
        raise ValueError(
            f"{source}: rule {rule['id']!r} has unknown decision "
            f"{rule['decision']!r} (expected one of {sorted(DECISIONS)})."
        )
    if rule["action"] == "run_sql":
        condition = rule.get("condition")
        if not isinstance(condition, dict) or not condition:
            raise ValueError(f"{source}: SQL rule {rule['id']!r} needs a 'condition' mapping.")
        unknown = set(condition) - SUPPORTED_CONDITIONS
        if unknown:
            raise ValueError(
                f"{source}: SQL rule {rule['id']!r} uses unsupported "
                f"condition key(s) {sorted(unknown)}; supported: "
                f"{sorted(SUPPORTED_CONDITIONS)}."
            )
    elif rule["action"] == "run_shell":
        condition = rule.get("condition")
        if not isinstance(condition, dict) or not condition:
            raise ValueError(f"{source}: shell rule {rule['id']!r} needs a 'condition' mapping.")
        unknown = set(condition) - SHELL_CONDITIONS
        if unknown:
            raise ValueError(
                f"{source}: shell rule {rule['id']!r} uses unsupported "
                f"condition key(s) {sorted(unknown)}; supported: "
                f"{sorted(SHELL_CONDITIONS)}."
            )
        patterns = condition.get("patterns")
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(
                f"{source}: shell rule {rule['id']!r} needs a non-empty "
                "'patterns' list."
            )
        for pattern in patterns:
            try:
                re.compile(str(pattern))
            except re.error as exc:
                raise ValueError(
                    f"{source}: shell rule {rule['id']!r} has invalid "
                    f"regex {pattern!r}: {exc}"
                ) from exc
    elif "condition_type" in rule and rule["condition_type"] not in KNOWN_CONDITION_TYPES:
        raise ValueError(
            f"{source}: rule {rule['id']!r} uses unknown condition_type "
            f"{rule['condition_type']!r}."
        )


class PolicyEngine:
    """Evaluate proposed agent tool calls against YAML policy rules."""

    def __init__(
        self,
        policies_dir: str | Path | None = None,
        workspace: str | Path | None = None,
    ) -> None:
        self.policies_dir = Path(
            policies_dir or os.environ.get("AGENTGATE_POLICIES", ROOT / "policies")
        )
        self.policies = load_policies(self.policies_dir)
        self.rules: list[dict] = [
            rule for policy in self.policies for rule in policy["rules"]
        ]
        self.shell_mode = "denylist"
        self.shell_allowlist = None
        for policy in self.policies:
            if "shell_mode" in policy:
                mode = str(policy["shell_mode"]).lower()
                if mode not in ("denylist", "allowlist"):
                    raise ValueError(
                        f"{policy.get('source_file')}: shell_mode must be "
                        "'denylist' or 'allowlist'.")
                self.shell_mode = mode
            if "allowlist" in policy:
                if not isinstance(policy["allowlist"], list) or not all(
                        isinstance(a, str) for a in policy["allowlist"]):
                    raise ValueError(
                        f"{policy.get('source_file')}: allowlist must be a "
                        "list of command names.")
                self.shell_allowlist = policy["allowlist"]
        env_mode = os.environ.get("AGENTGATE_SHELL_MODE")
        if env_mode:
            if env_mode.lower() not in ("denylist", "allowlist"):
                raise ValueError("AGENTGATE_SHELL_MODE must be 'denylist' "
                                 "or 'allowlist'.")
            self.shell_mode = env_mode.lower()
        self.workspace = Path(
            workspace or os.environ.get("AGENTGATE_WORKSPACE", ROOT / "workspace")
        ).resolve()

    @property
    def policy_count(self) -> int:
        """Number of loaded policy files."""
        return len(self.policies)

    @property
    def rule_count(self) -> int:
        return len(self.rules)

    # -- public API ----------------------------------------------------

    def evaluate(self, action: str, payload: dict | None = None) -> dict:
        """Return a verdict dict for a proposed tool call.

        Always contains: decision, rule_id, severity, reason,
        statement_types, evaluation_ms (plus action/message aliases).
        """
        started = time.perf_counter()
        if payload is not None and not isinstance(payload, dict):
            return self._verdict(
                BLOCK, "invalid-payload", "high",
                "Payload must be a JSON object; blocked (fail-closed).",
                action if isinstance(action, str) else "unknown", started,
            )
        payload = payload or {}
        if not isinstance(action, str):
            return self._verdict(
                BLOCK, "invalid-action", "high",
                "Action must be a string; blocked (fail-closed).",
                "unknown", started,
            )

        if action == "run_sql":
            sql = payload.get("sql", payload.get("query", ""))
            dialect = normalize_dialect(payload.get("dialect"))
            if dialect == "":
                return self._verdict(
                    BLOCK, "unsupported-dialect", "high",
                    f"Unsupported SQL dialect {payload.get('dialect')!r}; "
                    "blocked (fail-closed).", action, started)
            verdict = evaluate_sql(
                sql if isinstance(sql, str) else "", self.rules,
                dialect=dialect)
            verdict["action"] = action
            if dialect:
                verdict["dialect"] = dialect
            return verdict

        if action == "run_shell":
            verdict = evaluate_shell(payload.get("command"), self.rules,
                                 mode=self.shell_mode,
                                 allowlist=self.shell_allowlist)
            verdict["action"] = action
            return verdict

        if action not in KNOWN_ACTIONS:
            return self._verdict(
                BLOCK,
                "default-deny-unknown-action",
                "high",
                f"Unknown action '{action}' is blocked (fail-closed).",
                action,
                started,
            )

        # File actions (sandbox_files.yaml).
        matched = self._first_match(action, payload, BLOCK) or self._first_match(
            action, payload, REQUIRE_APPROVAL
        )
        if matched is not None:
            return self._verdict(
                matched["decision"],
                matched.get("id"),
                matched.get("severity", "medium"),
                matched.get("message", "Matched policy rule."),
                action,
                started,
            )
        return self._verdict(
            ALLOW, None, "low", "No policy rule matched; allowed.", action, started
        )

    # -- file rule matching ----------------------------------------------

    def _first_match(self, action: str, payload: dict, decision: str) -> dict | None:
        for rule in self.rules:
            if (
                rule.get("action") == action
                and rule.get("decision") == decision
                and self._matches(rule, payload)
            ):
                return rule
        return None

    def _matches(self, rule: dict, payload: dict) -> bool:
        condition_type = rule.get("condition_type")

        if condition_type == "file_secret_path":
            raw = payload.get("path")
            if not isinstance(raw, str) or not raw.strip():
                return True  # missing path: fail closed, never ALLOW
            return bool(SECRET_PATH.search(raw.replace("\\", "/")))
        if condition_type == "file_outside_workspace":
            raw = payload.get("path")
            if not isinstance(raw, str) or not raw.strip():
                return True
            target = Path(raw.replace("\\", "/"))
            if not target.is_absolute():
                target = self.workspace / target
            try:
                target.resolve().relative_to(self.workspace)
                return False
            except ValueError:
                return True
        return False

    @staticmethod
    def _verdict(
        decision: str,
        rule_id: str | None,
        severity: str,
        reason: str,
        action: str,
        started: float,
    ) -> dict:
        return {
            "decision": decision,
            "rule_id": rule_id,
            "severity": severity,
            "reason": reason,
            "message": reason,
            "action": action,
            "matched_pattern": None,
            "statement_types": [],
            "evaluation_ms": round((time.perf_counter() - started) * 1000, 3),
        }


def default_engine() -> PolicyEngine:
    """Engine using the repo's policies/ directory (or $AGENTGATE_POLICIES)."""
    return PolicyEngine()
