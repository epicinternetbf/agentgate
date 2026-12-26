"""Deterministic shell inspection for AgentGate (Milestone 2).

The inspector matches a proposed shell command against the regex
patterns in the ``run_shell`` YAML rules -- never an LLM. It is a
denylist, not a shell parser: it cannot see through variable
expansion (``$CMD -rf /``), encoding, or a script file's contents.
Treat it as one layer; the real boundary is running approved
commands in a sandbox with least privilege.

Design notes
------------
* Fail-closed: missing, empty, or non-string commands are BLOCKed.
* Case-insensitive matching, so ``RM -RF /`` and ``Cat .ENV`` match.
* Rules are evaluated in severity order (critical -> high -> medium
  -> low), then decision strictness, so a critical BLOCK always
  beats a medium REQUIRE_APPROVAL -- e.g. ``ls && rm -rf /`` blocks
  instead of merely asking for approval.
* Patterns live in YAML (policies/default_shell.yaml), not in code,
  and are validated/compiled at engine startup.
"""
from __future__ import annotations

import re
import time
from functools import lru_cache
from typing import Any

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# Oversized commands are a DoS / regex-cost vector, not a tool call.
MAX_COMMAND_CHARS = 20_000
_DECISION_RANK = {"BLOCK": 0, "REQUIRE_APPROVAL": 1, "ALLOW": 2}

# Condition keys supported in a run_shell rule's ``condition:`` mapping.
SUPPORTED_CONDITIONS = {"patterns"}


@lru_cache(maxsize=512)
def _compile(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


def _verdict(
    decision: str,
    rule_id: str | None,
    severity: str,
    reason: str,
    matched_pattern: str | None,
    started: float,
) -> dict:
    return {
        "decision": decision,
        "rule_id": rule_id,
        "severity": severity,
        "reason": reason,
        # Aliases so every inspector's verdict has the same shape.
        "message": reason,
        "matched_pattern": matched_pattern,
        "statement_types": [],
        "evaluation_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def _normalize(command: str) -> str:
    """De-obfuscate a command for matching (never for execution).

    Shells happily run ``r\\m -r -f /``, ``c'a't ".env"`` and
    ``rm${IFS}-rf${IFS}/``; a denylist that only sees the raw string
    misses all three. Normalization strips quote/backslash/caret
    escapes between word characters, expands $IFS to a space, and
    merges split short flags (``-r -f`` -> ``-rf``). Patterns are
    matched against BOTH the raw and normalized forms.
    """
    text = re.sub(r"\$\{IFS\}|\$IFS\b", " ", command)
    text = re.sub(r"\\(?=[A-Za-z0-9_.-])", "", text)   # r\m -> rm
    text = re.sub(r"\^(?=[A-Za-z0-9_.-])", "", text)    # cmd.exe r^m -> rm
    text = text.replace("'", "").replace('"', "").replace("`", " ")
    for _ in range(4):  # merge split short flags: -r -f -> -rf
        merged = re.sub(r"(\s-[A-Za-z]+)\s+-([A-Za-z]+)\b", r"\1\2", text)
        if merged == text:
            break
        text = merged
    return text


DEFAULT_ALLOWLIST = frozenset({
    "ls", "dir", "pwd", "echo", "cat", "head", "tail", "grep", "rg",
    "find", "git", "pytest", "whoami", "id", "uname", "hostname", "date",
    "type", "gc", "get-content", "gci", "get-childitem", "select-string",
    "where", "which", "test-path", "resolve-path", "wc", "sort", "uniq",
    "diff", "stat", "file", "du", "df", "free", "uptime",
})


def _base_programs(normalized: str) -> list[str]:
    """First program of each shell segment (env assignments skipped)."""
    programs = []
    for segment in re.split(r"&&|\|\||;|\||\n", normalized):
        tokens = segment.strip().split()
        while tokens and re.fullmatch(r"[A-Za-z_]\w*=\S*", tokens[0]):
            tokens.pop(0)
        if not tokens:
            continue
        prog = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        programs.append(prog[:-4] if prog.endswith(".exe") else prog)
    return programs


_GIT_READONLY = {"status", "log", "diff", "show", "branch", "remote",
                 "rev-parse", "ls-files", "blame", "describe"}
_SENSITIVE_PATH = re.compile(
    r"(?:^|\s)(?:/etc(?:/|\s|$)|/root(?:/|\s|$)|/home(?:/|\s|$)|~(?:/|\s|$)|\.\./|[A-Za-z]:\\)", re.I)


def _allowlist_argument_violation(normalized: str) -> bool:
    """True if an allowlisted program is used dangerously."""
    for segment in re.split(r"&&|\|\||;|\||\n", normalized):
        tokens = segment.strip().split()
        while tokens and re.fullmatch(r"[A-Za-z_]\w*=\S*", tokens[0]):
            tokens.pop(0)
        if not tokens:
            continue
        prog = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        prog = prog[:-4] if prog.endswith(".exe") else prog
        args = tokens[1:]
        if prog == "pytest":
            return True  # runs arbitrary test code
        if prog == "git":
            if any(a.startswith("-c") for a in args):
                return True  # -c core.sshCommand=... etc.
            sub = next((a for a in args if not a.startswith("-")), "")
            if sub not in _GIT_READONLY:
                return True
        if prog in ("cat", "head", "tail", "grep", "rg", "find", "ls",
                    "dir", "type", "gc", "get-content", "gci",
                    "get-childitem", "select-string", "wc", "sort",
                    "uniq", "diff", "stat", "file", "du"):
            if _SENSITIVE_PATH.search(" " + " ".join(args)):
                return True
    return False


def evaluate_shell(command: Any, rules: list[dict], mode: str = "denylist",
                   allowlist: Any = None) -> dict:
    """Evaluate ``command`` against the loaded ``run_shell`` rules.

    ``rules`` are the raw rule mappings from the YAML policy files.
    Returns the structured verdict dict described in the README.
    """
    started = time.perf_counter()

    if isinstance(command, str) and len(command) > MAX_COMMAND_CHARS:
        return _verdict(
            "BLOCK", "oversized-command", "high",
            f"Shell command exceeds {MAX_COMMAND_CHARS} characters; "
            "blocked (fail-closed).", None, started,
        )
    if not isinstance(command, str) or not command.strip():
        return _verdict(
            "BLOCK",
            "invalid-command",
            "high",
            "Missing or empty shell command; blocked (fail-closed).",
            None,
            started,
        )

    normalized = _normalize(command)
    shell_rules = [rule for rule in rules if rule.get("action") == "run_shell"]
    # Severity first (critical wins), then decision strictness;
    # YAML order breaks remaining ties.
    shell_rules.sort(
        key=lambda rule: (
            SEVERITY_RANK.get(str(rule.get("severity", "low")).lower(), 3),
            _DECISION_RANK.get(rule.get("decision"), 2),
        )
    )

    for rule in shell_rules:
        patterns = (rule.get("condition") or {}).get("patterns") or []
        for pattern in patterns:
            try:
                regex = _compile(str(pattern))
                matched = regex.search(command) or regex.search(normalized)
            except re.error:
                # Engine validates patterns at startup, so this is a
                # last-resort guard: a broken policy must not allow.
                return _verdict(
                    "BLOCK",
                    "invalid-policy-pattern",
                    "high",
                    f"Policy rule {rule.get('id')!r} has an invalid regex; "
                    "blocked (fail-closed).",
                    str(pattern),
                    started,
                )
            if matched:
                return _verdict(
                    rule["decision"],
                    rule.get("id"),
                    rule.get("severity", "medium"),
                    rule.get("message", "Matched policy rule."),
                    str(pattern),
                    started,
                )

    if str(mode).lower() == "allowlist":
        allowed = {str(a).lower() for a in (allowlist or DEFAULT_ALLOWLIST)}
        programs = _base_programs(normalized)
        # Redirects write files: never auto-allow, even for echo/cat.
        # Program name alone is not enough: cat/git/find/pytest with
        # the wrong arguments read secrets, push code, or run code.
        if programs and all(prog in allowed for prog in programs) \
                and ">" not in normalized \
                and not _allowlist_argument_violation(normalized):
            return _verdict(
                "ALLOW", None, "low",
                "Allowlisted read-only command; allowed.", None, started,
            )
        return _verdict(
            "REQUIRE_APPROVAL", "allowlist-unknown-command", "medium",
            "Command is not on the shell allowlist; human sign-off required.",
            None, started,
        )

    return _verdict(
        "ALLOW",
        None,
        "low",
        "No policy rule matched; allowed.",
        None,
        started,
    )
