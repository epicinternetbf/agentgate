"""Point the app at a throwaway DB before src.main is imported,
so pytest never pollutes data/audit_logs.db."""
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="agentgate-test-")
os.environ.setdefault("AGENTGATE_AUDIT_DB", os.path.join(_tmp, "audit.db"))
# Gateway tests run against a seeded demo SQLite DB in the same
# throwaway directory -- never the repo's data/demo.db.
os.environ.setdefault("AGENTGATE_DEMO_DB", os.path.join(_tmp, "demo.db"))
