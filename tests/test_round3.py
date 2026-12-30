import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from merge_lease.store import LeaseStore, StoreEmptiedError, read_hw_ref

ROOT = Path(__file__).resolve().parents[1]


def make_repo(git=True):
    d = tempfile.mkdtemp(prefix="ml-r3-")
    if git:
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(["git", "-C", d, "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init"], check=True)
    return d


def git(d, *a):
    return subprocess.run(["git", "-C", d, "-c", "user.email=t@example.com", "-c", "user.name=t", *a], check=True, capture_output=True, text=True).stdout


class TamperTests(unittest.TestCase):
    def setUp(self):
        self.d = make_repo()
        LeaseStore(self.d).claim_scope("A", ["a.py"], compute_graph=False)
        self.ml = Path(self.d, ".merge-lease")

    def drop(self, which):
        if "db" in which:
            for s in ("", "-wal", "-shm"):
                p = self.ml / ("leases.db" + s)
                if p.exists():
                    p.unlink()
        if "marker" in which:
            (self.ml / "leases.db.hwm").unlink()
        if "zero" in which:
            (self.ml / "leases.db.hwm").write_text("0\n")
        if "ref" in which:
            subprocess.run(["git", "-C", self.d, "update-ref", "-d", "refs/mergelease/hw"], check=True)

    def assertClosed(self):
        with self.assertRaises(StoreEmptiedError):
            LeaseStore(self.d).claim_scope("B", ["a.py"], compute_graph=False)

    def test_ref_written(self):
        self.assertEqual(read_hw_ref(Path(self.d)), 1)

    def test_delete_db_only(self):
        self.drop(["db"]); self.assertClosed()

    def test_delete_marker_only(self):
        self.drop(["marker"])
        self.assertFalse(LeaseStore(self.d).claim_scope("B", ["a.py"], compute_graph=False)["granted"])

    def test_delete_ref_only(self):
        self.drop(["ref"])
        self.assertFalse(LeaseStore(self.d).claim_scope("B", ["a.py"], compute_graph=False)["granted"])

    def test_delete_db_and_marker(self):
        self.drop(["db", "marker"]); self.assertClosed()

    def test_delete_db_and_zero_marker(self):
        self.drop(["db", "zero"]); self.assertClosed()

    def test_delete_db_and_ref(self):
        self.drop(["db", "ref"]); self.assertClosed()

    def test_delete_marker_and_ref(self):
        self.drop(["marker", "ref"])
        self.assertFalse(LeaseStore(self.d).claim_scope("B", ["a.py"], compute_graph=False)["granted"])

    def test_delete_all_three_is_undetectable(self):
        self.drop(["db", "marker", "ref"])
        self.assertTrue(LeaseStore(self.d).claim_scope("B", ["a.py"], compute_graph=False)["granted"])

    def test_reinit_recovers(self):
        self.drop(["db", "marker"])
        r = LeaseStore(self.d, reinit=True).claim_scope("B", ["a.py"], compute_graph=False)
        self.assertTrue(r["granted"])
        self.assertGreater(r["fencing_token"], 1)


class RenameVerifyTests(unittest.TestCase):
    def test_verify_follows_rename_in_history(self):
        d = make_repo()
        Path(d, "old.py").write_text("x = 1\ny = 2\nz = 3\n")
        git(d, "add", "old.py"); git(d, "commit", "-q", "-m", "add")
        s = LeaseStore(d)
        a = s.claim_scope("A", ["old.py"], compute_graph=False)
        git(d, "mv", "old.py", "new.py"); git(d, "commit", "-q", "-m", "rename")
        res = LeaseStore(d).verify_token(0, ["new.py"])
        self.assertFalse(res["ok"])
        self.assertEqual(res["renames"][0]["renamed_from"], "old.py")
        self.assertTrue(LeaseStore(d).verify_token(a["fencing_token"], ["new.py"])["ok"])

    def test_verify_follows_uncommitted_rename(self):
        d = make_repo()
        Path(d, "old.py").write_text("x = 1\ny = 2\nz = 3\n")
        git(d, "add", "old.py"); git(d, "commit", "-q", "-m", "add")
        a = LeaseStore(d).claim_scope("A", ["old.py"], compute_graph=False)
        git(d, "mv", "old.py", "new.py")
        res = LeaseStore(d).verify_token(0, ["new.py"])
        self.assertFalse(res["ok"])
        self.assertEqual(res["renames"][0]["renamed_from"], "old.py")


class ReadOnlyWalTests(unittest.TestCase):
    def test_readonly_reads_wal(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores permissions")
        d = make_repo()
        holder = sqlite3.connect(Path(d, ".merge-lease", "leases.db")) if Path(d, ".merge-lease").exists() else None
        s = LeaseStore(d)
        s.claim_scope("A", ["a.py"], compute_graph=False)
        db = Path(d, ".merge-lease", "leases.db")
        # keep a connection open so the WAL is not checkpointed on close
        keeper = sqlite3.connect(db)
        keeper.execute("PRAGMA wal_autocheckpoint=0")
        keeper.execute("BEGIN")
        keeper.execute("SELECT * FROM leases").fetchall()
        s.claim_scope("B", ["b.py"], compute_graph=False)
        wal = Path(str(db) + "-wal")
        ml = Path(d, ".merge-lease")
        os.chmod(ml, 0o555)
        try:
            res = LeaseStore(d).list_leases()
            self.assertEqual(res["active_count"], 2, {"wal": wal.exists()})
        finally:
            os.chmod(ml, 0o755)
            keeper.close()


class PackagingTests(unittest.TestCase):
    def test_hook_in_source(self):
        self.assertTrue((ROOT / "hooks" / "pre-commit.sample").exists())


if __name__ == "__main__":
    unittest.main()
