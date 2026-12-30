"""Regression tests for the 1.0.2 startup race in the high-water tamper check."""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from merge_lease.store import LeaseStore, StoreEmptiedError

ROOT = Path(__file__).resolve().parents[1]


def make_repo():
    d = tempfile.mkdtemp(prefix="ml-hotfix-")
    subprocess.run(["git", "init", "-q", d], check=True)
    return d


class TornCopyStartupRaceTests(unittest.TestCase):
    """Force the exact interleaving seen on macOS: the high-water read copies the main DB
    file, then the last writer connection closes and checkpoints (moving the committed
    counter into the DB and resetting the WAL), then the WAL is copied. macOS leaves a
    0-byte -wal file behind, so the stale main-file copy was read as the DB counter."""

    def setUp(self):
        self.d = make_repo()
        LeaseStore(self.d).claim_scope("A", ["a.py"], compute_graph=False)
        self.db = Path(self.d, ".merge-lease", "leases.db").resolve()
        self.wal = Path(str(self.db) + "-wal")
        # A committed counter increase that lives only in the WAL.
        self.writer = sqlite3.connect(str(self.db))
        self.writer.execute("UPDATE meta SET value = '2' WHERE key = 'fencing_counter'")
        self.writer.commit()
        Path(str(self.db) + ".hwm").write_text("2\n", encoding="utf-8")
        self.assertTrue(self.wal.exists())

    def tearDown(self):
        try:
            self.writer.close()
        except sqlite3.Error:
            pass
        shutil.rmtree(self.d, ignore_errors=True)

    def _with_torn_copy(self, fn):
        real = shutil.copyfile
        state = {"checkpointed": False}

        def patched(src, dst, *a, **k):
            src_real = os.path.realpath(str(src))
            if src_real == str(self.wal) and state["checkpointed"] and not self.wal.exists():
                self.wal.write_bytes(b"")
            result = real(src, dst, *a, **k)
            if src_real == str(self.db) and not state["checkpointed"]:
                state["checkpointed"] = True
                self.writer.close()  # checkpoint: WAL content moves into the DB, WAL is reset
            return result

        shutil.copyfile = patched
        try:
            return fn()
        finally:
            shutil.copyfile = real

    def test_open_during_checkpoint_between_db_and_wal_copy(self):
        store = self._with_torn_copy(lambda: LeaseStore(self.d))
        self.assertEqual(store.high_water_sources()["db"], 2)

    def test_claim_during_checkpoint_between_db_and_wal_copy(self):
        res = self._with_torn_copy(
            lambda: LeaseStore(self.d).claim_scope("B", ["b.py"], compute_graph=False))
        self.assertTrue(res["granted"])
        self.assertEqual(res["fencing_token"], 3)

    def test_real_rollback_still_detected_after_recheck(self):
        # Counter rolled back below the marker and ref, no concurrency: must still fail closed.
        self.writer.execute("UPDATE meta SET value = '0' WHERE key = 'fencing_counter'")
        self.writer.commit()
        with self.assertRaises(StoreEmptiedError):
            LeaseStore(self.d)

    def test_deleted_db_and_marker_still_exit_closed(self):
        self.writer.close()
        ml = self.db.parent
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db) + suffix)
            if p.exists():
                p.unlink()
        Path(str(self.db) + ".hwm").unlink()
        with self.assertRaises(StoreEmptiedError):
            LeaseStore(self.d)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        p = subprocess.run([sys.executable, "-m", "merge_lease.cli", "status"], cwd=self.d,
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertTrue(ml.exists())


class ConcurrentStartupStressTests(unittest.TestCase):
    def test_sixteen_processes_start_together_repeatedly(self):
        worker = (
            "import sys; from merge_lease.store import LeaseStore; "
            "s = LeaseStore(sys.argv[1]); "
            "r = s.claim_scope(agent_id=sys.argv[2], files=['a.py'], ttl_sec=120, compute_graph=False); "
            "print(int(r['granted']))"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        for _round in range(5):
            d = make_repo()
            try:
                procs = [subprocess.Popen([sys.executable, "-c", worker, d, f"w{i}"], stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True, env=env) for i in range(16)]
                granted = 0
                for p in procs:
                    out, err = p.communicate(timeout=60)
                    self.assertEqual(p.returncode, 0, f"worker failed: {err}")
                    granted += int(out.strip())
                self.assertEqual(granted, 1)
            finally:
                shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
