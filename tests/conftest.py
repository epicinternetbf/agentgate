"""Point the app at a throwaway DB before src.main is imported,
so pytest never pollutes data/audit_logs.db."""
import os
import tempfile

os.environ.setdefault(
    "AGENTGATE_AUDIT_DB",
    os.path.join(tempfile.mkdtemp(prefix="agentgate-test-"), "audit.db"))
