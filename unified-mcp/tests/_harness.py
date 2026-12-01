"""Shared helpers for the unified-mcp test suites.

Every suite gets its OWN temp directory (tempfile.mkdtemp), so suites never
share state. Before this, the handshake / mcp_impl / envelope suites all wrote
to one fixed /tmp directory and the envelope suite relied on a scope.txt that an
earlier suite happened to leave behind -- a order-dependent flake.

Environment:
  VERDICT_TEST_BASE  parent directory for run dirs (default: system temp dir)
  VERDICT_TEST_KEEP  set to 1 to keep run dirs after the suite (debugging)
  VERDICT_GENERATOR  explicit path to report/generate_report.py (optional)

Repo root is located relative to this file, so a copied tree works as long as
the directory layout (unified-mcp/tests/ next to unified-mcp/) is kept.
"""
import atexit
import os
import shutil
import tempfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
MCP_DIR = TESTS_DIR.parent          # .../unified-mcp
REPO_ROOT = MCP_DIR.parent          # .../verdict (or the copied tree's root)

# Modules the temp server copy needs (server.py imports the rest from its dir).
MODULES = ("server.py", "context_planning.py", "discovery_validation.py",
           "target_credentials.py", "degraded.py", "fixloop_reporting.py",
           "surface_catalog.py", "discovery_spec.py",
           "console_brain.py", "brain_stages.py")


def new_run_dir(prefix):
    """Create a fresh, unique directory for one suite run."""
    base = os.environ.get("VERDICT_TEST_BASE") or None
    if base:
        os.makedirs(base, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    if not os.environ.get("VERDICT_TEST_KEEP"):
        atexit.register(shutil.rmtree, d, True)
    return d


def find_report_generator():
    """Return report/generate_report.py for this tree, or None if absent.

    Checks VERDICT_GENERATOR, then the repo's report/ dir, then a generator
    sitting next to the modules (the local staging layout).
    """
    cands = []
    env = os.environ.get("VERDICT_GENERATOR")
    if env:
        cands.append(Path(env))
    cands += [REPO_ROOT / "report" / "generate_report.py",
              MCP_DIR / "generate_report.py"]
    for c in cands:
        if c.exists():
            return c
    return None
