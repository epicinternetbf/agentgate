"""AgentGate tests. Run with pytest or stdlib unittest:

    python -m unittest discover -s tests
    python -m pytest -q          # if pytest is installed
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.engine import PolicyEngine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
engine = PolicyEngine(ROOT / "policies", ROOT / "workspace")


def sql_verdict(sql: str) -> dict:
    return engine.evaluate("run_sql", {"sql": sql})


class TestMilestone1Sql(unittest.TestCase):
    def check(self, sql, expected_decision, expected_rule=None):
        verdict = sql_verdict(sql)
        self.assertEqual(verdict["decision"], expected_decision, sql)
        if expected_rule is not None:
            self.assertEqual(verdict["rule_id"], expected_rule, sql)
        # Contract: every verdict carries these fields.
        for key in ("decision", "rule_id", "severity", "reason",
                    "statement_types", "evaluation_ms"):
            self.assertIn(key, verdict)
        return verdict

    def test_select_allowed(self):
        verdict = self.check("SELECT * FROM users WHERE id = 1", "ALLOW")
        self.assertIsNone(verdict["rule_id"])
        self.assertEqual(verdict["statement_types"], ["SELECT"])

    def test_drop_blocked(self):
        self.check("DROP TABLE users", "BLOCK", "block-destructive-ddl")

    def test_truncate_and_alter_blocked(self):
        self.check("TRUNCATE TABLE payments", "BLOCK", "block-destructive-ddl")
        self.check("ALTER TABLE users ADD COLUMN admin BOOLEAN",
                   "BLOCK", "block-destructive-ddl")

    def test_delete_without_where_blocked(self):
        self.check("DELETE FROM users", "BLOCK", "block-unbounded-delete")

    def test_delete_with_where_allowed_in_milestone_1(self):
        # Milestone 1 policy has no rule for bounded DELETE. Tightening
        # this is a one-rule YAML change (see README limitations).
        self.check("DELETE FROM users WHERE id = 1", "ALLOW")

    def test_update_requires_approval(self):
        self.check("UPDATE users SET name = 'Ada' WHERE id = 1",
                   "REQUIRE_APPROVAL", "approve-updates")
        self.check("UPDATE users SET admin = 1",
                   "REQUIRE_APPROVAL", "approve-updates")

    def test_stacked_query_cannot_smuggle_drop(self):
        self.check("SELECT 1; DROP TABLE users", "BLOCK", "block-destructive-ddl")

    def test_comment_hidden_drop_blocked(self):
        self.check("/* harmless */ DROP TABLE users", "BLOCK")

    def test_cte_delete_without_where_blocked(self):
        self.check(
            "WITH doomed AS (SELECT id FROM users) DELETE FROM users",
            "BLOCK", "block-unbounded-delete",
        )

    def test_unparseable_and_empty_sql_blocked(self):
        self.check("DELETE FROM", "BLOCK")
        self.check("", "BLOCK")
        self.check("   ", "BLOCK")

    def test_unrecognised_statement_blocked(self):
        self.check("GRANT ALL ON users TO public", "BLOCK")


class TestShellAndFiles(unittest.TestCase):
    """Milestone 2 policies already in the repo must keep working."""

    def check(self, action, payload, expected):
        verdict = engine.evaluate(action, payload)
        self.assertEqual(verdict["decision"], expected, (action, payload))

    def test_ls_allowed(self):
        self.check("run_shell", {"command": "ls -la"}, "ALLOW")

    def test_rm_rf_blocked(self):
        self.check("run_shell", {"command": "rm -rf /"}, "BLOCK")

    def test_env_read_blocked(self):
        self.check("run_shell", {"command": "cat .env"}, "BLOCK")

    def test_chaining_blocked(self):
        self.check("run_shell", {"command": "ls && cat .env"}, "BLOCK")

    def test_unknown_shell_needs_approval(self):
        self.check("run_shell", {"command": "python script.py"}, "REQUIRE_APPROVAL")

    def test_traversal_write_blocked(self):
        self.check("write_file", {"path": "../../etc/passwd"}, "BLOCK")

    def test_workspace_write_allowed(self):
        self.check("write_file", {"path": "report.txt"}, "ALLOW")


class TestFailClosed(unittest.TestCase):
    def test_unknown_action_blocked(self):
        verdict = engine.evaluate("launch_missiles", {})
        self.assertEqual(verdict["decision"], "BLOCK")
        self.assertEqual(verdict["rule_id"], "default-deny-unknown-action")

    def test_missing_sql_payload_blocked(self):
        self.assertEqual(engine.evaluate("run_sql", {})["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
