"""Deterministic shell inspection for POSIX and Windows commands."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

PATTERNS: dict[str, list[str]] = {
    "destructive": [
        r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b",
        r"\brm\s+-rf\b", r"\bmkfs\b", r"\bdd\s+.*\bof=/dev/",
        r":\(\)\s*\{\s*:\|:&\s*\};:", r"\bshutdown\b", r"\breboot\b",
        r"\bformat\s+[a-z]:", r"\bdel\s+/[sq]\b",
        r"remove-item\b.*-recurse", r"\brmdir\s+/s\b",
        r"\bchmod\s+-R\s+777\b", r"\bchown\s+-R\b",
        r">\s*/dev/(?:sd|nvme|hd)", r"\bwipefs\b",
    ],
    "secret_access": [
        r"(?:^|[\s/\\'\"])\.env(?:\b|$)", r"~/\.ssh\b", r"\.ssh[/\\]",
        r"id_rsa\b", r"id_ed25519\b", r"\.aws[/\\]credentials",
        r"\.kube[/\\]config", r"/etc/shadow\b", r"\bprintenv\b",
        r"\benv\s*$", r"get-childitem\s+env:", r"\$env:[a-z_]*key",
        r"credentials\.json\b", r"\.pem\b", r"\.key\b",
    ],
    "exfiltration": [
        r"\bcurl\b.*(?:-d|--data|-F|--form|-T|--upload-file)",
        r"\bwget\b.*--post", r"\bnc\s+.*\s\d{2,5}\b", r"\bnetcat\b",
        r"invoke-webrequest\b.*-method\s+post",
        r"invoke-restmethod\b.*-method\s+post",
        r"\bscp\b.*@", r"\brsync\b.*@",
    ],
    "chaining": [
        r"&&", r"\|\|", r";", r"\|", r"`[^`]+`", r"\$\([^)]+\)",
        r">>", r"(?<![<])>(?![>&])",
    ],
}

# Read-only commands allowed without approval (no chaining, no secrets).
ALLOWLIST = {
    "ls", "pwd", "echo", "cat", "head", "tail", "wc", "date",
    "whoami", "dir", "type", "get-childitem", "get-location",
    "git",  # further restricted below
}
GIT_READONLY = {"status", "log", "diff", "show", "branch"}


@dataclass
class ShellReport:
    categories: list[str] = field(default_factory=list)
    allowlisted: bool = False
    command: str = ""


def inspect_shell(command: str) -> ShellReport:
    if not isinstance(command, str) or not command.strip():
        return ShellReport(categories=["destructive"])
    text = command.strip()
    lower = text.lower()
    categories = [
        name for name, pats in PATTERNS.items()
        if any(re.search(p, lower) for p in pats)
    ]
    # Plain `>` redirect to a normal file is chaining-category by design:
    # agents should use write_file (sandbox-checked) instead of shell.
    first = re.split(r"\s+", lower)[0].strip("\"'")
    first = first.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    allowlisted = first in ALLOWLIST and not categories
    if first == "git":
        parts = lower.split()
        allowlisted = len(parts) > 1 and parts[1] in GIT_READONLY and not categories
    if first == "cat" and "secret_access" in categories:
        allowlisted = False
    return ShellReport(categories=categories, allowlisted=allowlisted,
                       command=first)
