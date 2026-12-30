import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from merge_lease.store import LeaseStore, StoreEmptiedError

ROOT = Path(__file__).resolve().parents[1]


def make_repo():
    d = tempfile.mkdtemp(prefix="ml-r1-")
    subprocess.run(["git", "init", "-q", d], check=True)
    return d


def cli(d, *args):
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    env.pop("MERGE_LEASE_KEY_MODE", None)
    p = subprocess.run([sys.executable, "-m", "merge_lease.cli", *args], cwd=d, env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


class KeyModeTests(unittest.TestCase):
    def test_exact_mode_keeps_case_distinct(self):
        s = LeaseStore(make_repo(), key_mode="exact")
        self.assertTrue(s.claim_scope("A", ["a/B.py"], compute_graph=False)["granted"])
        self.assertTrue(s.claim_scope("B", ["a/b.py"], compute_graph=False)["granted"])

    def test_fold_mode_case_conflict(self):
        s = LeaseStore(make_repo(), key_mode="fold")
        self.assertTrue(s.claim_scope("A", ["a/B.py"], compute_graph=False)["granted"])
        r = s.claim_scope("B", ["a/b.py"], compute_graph=False)
        self.assertFalse(r["granted"])

    def test_fold_mode_unicode_conflict(self):
        s = LeaseStore(make_repo(), key_mode="fold")
        self.assertTrue(s.claim_scope("A", ["caf\u00e9.py"], compute_graph=False)["granted"])
        self.assertFalse(s.claim_scope("B", ["cafe\u0301.py"], compute_graph=False)["granted"])

    def test_exact_mode_unicode_distinct(self):
        s = LeaseStore(make_repo(), key_mode="exact")
        self.assertTrue(s.claim_scope("A", ["caf\u00e9.py"], compute_graph=False)["granted"])
        self.assertTrue(s.claim_scope("B", ["cafe\u0301.py"], compute_graph=False)["granted"])

    def test_auto_on_case_sensitive_fs_is_exact(self):
        d = make_repo()
        s = LeaseStore(d, key_mode="auto")
        probe = Path(d, ".merge-lease", "Probe")
        probe.write_text("x")
        sensitive = not Path(d, ".merge-lease", "probe").exists()
        self.assertEqual(s.key_mode, "exact" if sensitive else "fold")

    def test_fold_reports_existing_collisions_without_merging(self):
        d = make_repo()
        s = LeaseStore(d, key_mode="exact")
        s.claim_scope("A", ["a/B.py"], compute_graph=False)
        s.claim_scope("B", ["a/b.py"], compute_graph=False)
        f = LeaseStore(d, key_mode="fold")
        cols = f.fold_collisions()
        self.assertEqual(len(cols), 1)
        db = sqlite3.connect(Path(d, ".merge-lease", "leases.db"))
        self.assertEqual(db.execute("select count(*) from leases where status='active'").fetchone()[0], 2)
        db.close()
        rc, out, err = cli(d, "status", "--key-mode", "fold", "--json")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(json.loads(out)["fold_collisions"]), 1)
        # a third agent is blocked by either spelling
        self.assertFalse(f.claim_scope("C", ["A/b.py"], compute_graph=False)["granted"])

    def test_cli_key_mode_flag(self):
        d = make_repo()
        self.assertEqual(cli(d, "claim", "--agent", "A", "--files", "X.py", "--key-mode", "fold", "--json")[0], 0)
        self.assertEqual(cli(d, "claim", "--agent", "B", "--files", "x.py", "--key-mode", "fold", "--json")[0], 1)


class EmptiedStoreTests(unittest.TestCase):
    def _claimed(self):
        d = make_repo()
        self.assertEqual(cli(d, "claim", "--agent", "A", "--files", "a.py", "--json")[0], 0)
        return d, Path(d, ".merge-lease", "leases.db")

    def test_fresh_repo_ok(self):
        d = make_repo()
        self.assertEqual(cli(d, "claim", "--agent", "A", "--files", "a.py", "--json")[0], 0)

    def test_truncated_to_zero_fails_closed(self):
        d, db = self._claimed()
        for suffix in ("-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        db.write_bytes(b"")
        rc, out, err = cli(d, "claim", "--agent", "B", "--files", "a.py", "--json")
        self.assertEqual(rc, 2, out + err)
        self.assertIn("reinit", out + err)

    def test_deleted_fails_closed(self):
        d, db = self._claimed()
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        rc, out, err = cli(d, "status", "--json")
        self.assertEqual(rc, 2, out + err)

    def test_reinit_allows_fresh_store(self):
        d, db = self._claimed()
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        rc, out, err = cli(d, "claim", "--agent", "B", "--files", "a.py", "--reinit", "--json")
        self.assertEqual(rc, 0, out + err)

    def test_api_raises(self):
        d, db = self._claimed()
        db.write_bytes(b"")
        for suffix in ("-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        with self.assertRaises(StoreEmptiedError):
            LeaseStore(d)


class VerifyTests(unittest.TestCase):
    def test_newer_holder_fails_verify(self):
        d = make_repo()
        s = LeaseStore(d)
        a = s.claim_scope("A", ["v.py"], ttl_sec=1, compute_graph=False)
        tok = a["fencing_token"]
        self.assertTrue(s.verify_token(tok, ["v.py"])["ok"])
        import time
        time.sleep(1.2)
        b = s.claim_scope("B", ["v.py"], compute_graph=False)
        self.assertTrue(b["granted"])
        self.assertFalse(s.verify_token(tok, ["v.py"])["ok"])
        self.assertTrue(s.verify_token(b["fencing_token"], ["v.py"])["ok"])
        rc, out, err = cli(d, "verify", "--token", str(tok), "v.py", "--json")
        self.assertEqual(rc, 1, out + err)

    def test_unrelated_path_ok(self):
        s = LeaseStore(make_repo())
        a = s.claim_scope("A", ["v.py"], compute_graph=False)
        s.claim_scope("B", ["other.py"], compute_graph=False)
        self.assertTrue(s.verify_token(a["fencing_token"], ["v.py"])["ok"])


if __name__ == "__main__":
    unittest.main()
