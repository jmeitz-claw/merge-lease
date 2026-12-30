import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def make_repo():
    d = tempfile.mkdtemp(prefix="ml-r2m-")
    subprocess.run(["git", "init", "-q", d], check=True)
    return d


def cli(d, *args):
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-m", "merge_lease.cli", *args], cwd=d, env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


class CliContractTests(unittest.TestCase):
    def test_json_output_is_indented_two_spaces(self):
        d = make_repo()
        rc, out, err = cli(d, "status", "--json")
        self.assertEqual(rc, 0, err)
        self.assertIn('\n  "', out)
        self.assertNotIn('\n    "repo_root', out)

    def test_verify_exit_codes(self):
        d = make_repo()
        rc, out, _ = cli(d, "claim", "--agent", "A", "--files", "v.py", "--ttl", "1", "--json")
        tok = json.loads(out)["fencing_token"]
        self.assertEqual(cli(d, "verify", "--token", str(tok), "v.py")[0], 0)
        import time
        time.sleep(1.2)
        rc, out, _ = cli(d, "claim", "--agent", "B", "--files", "v.py", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(cli(d, "verify", "--token", str(tok), "v.py")[0], 1)

    def test_release_twice_reports_already_released(self):
        d = make_repo()
        rc, out, _ = cli(d, "claim", "--agent", "A", "--files", "v.py", "--json")
        lid = json.loads(out)["lease"]["lease_id"]
        rc1, out1, _ = cli(d, "release", "--lease-id", lid, "--agent", "A", "--json")
        rc2, out2, _ = cli(d, "release", "--lease-id", lid, "--agent", "A", "--json")
        self.assertEqual(rc1, 0)
        self.assertFalse(json.loads(out1).get("already_released"))
        self.assertTrue(json.loads(out2).get("already_released"))

    def test_status_lists_active_only_by_default(self):
        d = make_repo()
        rc, out, _ = cli(d, "claim", "--agent", "A", "--files", "v.py", "--json")
        lid = json.loads(out)["lease"]["lease_id"]
        cli(d, "release", "--lease-id", lid, "--agent", "A", "--json")
        cli(d, "claim", "--agent", "B", "--files", "w.py", "--json")
        st = json.loads(cli(d, "status", "--json")[1])
        self.assertEqual(st["active_count"], 1)
        self.assertTrue(all(l["status"] == "active" for l in st["leases"]))

    def test_doctor_exit_code_matches_status(self):
        d = make_repo()
        rc, out, err = cli(d, "doctor", "--json")
        doc = json.loads(out)
        self.assertEqual(rc, 0 if doc["status"] in ("pass", "ok", "warn") else 1, out)


class KeyModeUnitTests(unittest.TestCase):
    def test_probe_detects_sensitive_fs(self):
        from merge_lease.store import probe_filesystem
        d = Path(make_repo())
        res = probe_filesystem(d)
        (d / "CaseX").write_text("x")
        sensitive = not (d / "casex").exists()
        self.assertEqual(res["case_insensitive"], not sensitive)
        self.assertEqual(list(d.glob(".mlprobe-*")), [])

    def test_fold_key_normalizes(self):
        from merge_lease.store import fold_key
        self.assertEqual(fold_key("a/B.py"), fold_key("a/b.py"))
        self.assertEqual(fold_key("caf\u00e9.py"), fold_key("cafe\u0301.py"))
        self.assertNotEqual(fold_key("a.py"), fold_key("b.py"))

    def test_scope_get_merges_whole_file(self):
        from merge_lease.store import _scope_get
        scope = {"A.py": {"f"}, "a.py": set()}
        found, syms = _scope_get(scope, "a.py", True)
        self.assertTrue(found)
        self.assertEqual(syms, set())
        found, syms = _scope_get({"A.py": {"f"}}, "a.py", True)
        self.assertEqual(syms, {"f"})
        self.assertFalse(_scope_get({"A.py": {"f"}}, "a.py", False)[0])

    def test_marker_written_on_first_claim(self):
        d = make_repo()
        cli(d, "status", "--json")
        hwm = Path(d, ".merge-lease", "leases.db.hwm")
        cli(d, "claim", "--agent", "A", "--files", "v.py", "--json")
        self.assertEqual(hwm.read_text().strip(), "1")
        cli(d, "claim", "--agent", "B", "--files", "w.py", "--json")
        self.assertEqual(hwm.read_text().strip(), "2")


if __name__ == "__main__":
    unittest.main()
