"""Randomized realistic policy tests: fresh cases every run, seeded
parametrization keeps failures reproducible."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from demo.case_generator import generate  # noqa: E402
from src.engine import PolicyEngine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
engine = PolicyEngine(ROOT / "policies", ROOT / "workspace")

# 5 seeds x 40 cases = 200 randomized realistic cases per run.
CASES = [case for seed in range(5) for case in generate(seed=seed, count=40)]


@pytest.mark.parametrize(
    "category,label,action,payload,expected", CASES,
    ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)])
def test_randomized_policy(category, label, action, payload, expected):
    verdict = engine.evaluate(action, payload)
    assert verdict["decision"] == expected, (
        f"{label}: {payload} expected {expected}, "
        f"got {verdict['decision']} ({verdict['rule_id']})")
