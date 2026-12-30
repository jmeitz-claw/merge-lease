"""Lite-edition tests: core CLI still works, Pro-only commands are refused, demo runs."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from merge_lease.cli import main as cli_main
from merge_lease.demo import run_demo
from merge_lease.store import LeaseStore

ROOT = Path(__file__).resolve().parents[1]
PRO_URL = "https://meitzcraft7.gumroad.com/l/kzzui"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class TestLiteEdition(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="ml-lite-")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        (Path(self.repo) / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    def test_version_is_1_1_0(self):
        import merge_lease
        self.assertEqual(merge_lease.__version__, "1.1.0")

    def test_claim_release_roundtrip_and_overlap_blocked(self):
        code, out, _ = run(["claim", "--repo", self.repo, "--agent", "a1", "--files", "a.py", "--json"])
        self.assertEqual(code, 0)
        lease = json.loads(out)["lease"]
        code, _, _ = run(["claim", "--repo", self.repo, "--agent", "a2", "--files", "a.py", "--json"])
        self.assertEqual(code, 1)
        code, _, _ = run(["release", "--repo", self.repo, "--lease-id", lease["lease_id"], "--agent", "a1"])
        self.assertEqual(code, 0)

    def test_check_conflicts_text_and_json(self):
        code, out, _ = run(["check-conflicts", "--repo", self.repo])
        self.assertIn(code, (0, 1))
        self.assertIn("MergeLease pre-merge check:", out)
        self.assertNotIn("<!--", out)
        code, out, _ = run(["check-conflicts", "--repo", self.repo, "--json"])
        self.assertIn("findings", json.loads(out))

    def test_demo_runs_without_handoff_step(self):
        res = run_demo()
        self.assertEqual(res["demo_status"], "ok")
        self.assertFalse(res["step_2_overlapping_claim_b_granted"])
        self.assertFalse(any(k.startswith("step_5") for k in res))
        code, out, _ = run(["demo"])
        self.assertEqual(code, 0)
        self.assertNotIn("handoff", out.lower())

    def test_pro_commands_are_refused_with_link(self):
        for argv in (["mcp"], ["init"], ["handoff-publish"], ["handoff-read"],
                     ["check-conflicts", "--repo", self.repo, "--sarif", "x.sarif"],
                     ["check-conflicts", "--markdown=x.md", "--repo", self.repo]):
            code, _, err = run(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("MergeLease Pro", err)
            self.assertIn(PRO_URL, err)

    def test_doctor_does_not_mention_mcp_entry_point(self):
        code, out, _ = run(["doctor", "--repo", self.repo, "--json"])
        self.assertIn(code, (0, 1))
        names = [c["check"] for c in json.loads(out)["checks"]]
        self.assertNotIn("mcp_entrypoint", names)

    def test_paid_modules_are_absent(self):
        import importlib.util
        for mod in ("merge_lease.mcp_server", "merge_lease.handoff", "merge_lease.init_gen"):
            self.assertIsNone(importlib.util.find_spec(mod), mod)
        self.assertFalse(hasattr(LeaseStore, "insert_handoff"))

    def test_help_lists_only_lite_commands(self):
        code, out, _ = run(["--help"])
        self.assertEqual(code, 0)
        for cmd in ("mcp", "handoff-publish", "handoff-read"):
            self.assertNotIn(cmd, out)


if __name__ == "__main__":
    unittest.main()
