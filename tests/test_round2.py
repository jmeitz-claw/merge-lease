import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from merge_lease.mcp_server import MergeLeaseMCPServer, TOOLS
from merge_lease.store import LeaseStore, StoreEmptiedError

ROOT = Path(__file__).resolve().parents[1]


def make_repo():
    d = tempfile.mkdtemp(prefix="ml-r2-")
    subprocess.run(["git", "init", "-q", d], check=True)
    return d


def call(server, name, args):
    return server._call_tool(name, args)


class MCPParityTests(unittest.TestCase):
    def test_verify_tool_listed(self):
        self.assertIn("verify_fencing_token", {t["name"] for t in TOOLS})

    def test_claim_returns_fencing_token_and_fold_key_mode(self):
        d = make_repo()
        srv = MergeLeaseMCPServer(default_repo=d)
        a = call(srv, "claim_scope", {"agent_id": "A", "files": ["a/B.py"], "key_mode": "fold"})
        self.assertTrue(a["granted"])
        self.assertIsInstance(a["fencing_token"], int)
        b = call(srv, "claim_scope", {"agent_id": "B", "files": ["a/b.py"], "key_mode": "fold"})
        self.assertFalse(b["granted"])
        c = call(srv, "claim_scope", {"agent_id": "C", "files": ["a/b.py"], "key_mode": "exact"})
        self.assertTrue(c["granted"])

    def test_invalid_key_mode_rejected(self):
        srv = MergeLeaseMCPServer(default_repo=make_repo())
        with self.assertRaises(ValueError):
            call(srv, "claim_scope", {"agent_id": "A", "files": ["x.py"], "key_mode": "weird"})

    def test_verify_tool_detects_newer_holder(self):
        d = make_repo()
        srv = MergeLeaseMCPServer(default_repo=d)
        a = call(srv, "claim_scope", {"agent_id": "A", "files": ["v.py"], "ttl_sec": 1})
        tok = a["fencing_token"]
        self.assertTrue(call(srv, "verify_fencing_token", {"token": tok, "paths": ["v.py"]})["ok"])
        time.sleep(1.2)
        b = call(srv, "claim_scope", {"agent_id": "B", "files": ["v.py"]})
        self.assertTrue(b["granted"])
        self.assertGreater(b["fencing_token"], tok)
        res = call(srv, "verify_fencing_token", {"token": tok, "paths": ["v.py"]})
        self.assertFalse(res["ok"])
        self.assertEqual(res["newer_holders"][0]["agent_id"], "B")
        self.assertTrue(call(srv, "verify_fencing_token", {"token": b["fencing_token"], "paths": ["v.py"]})["ok"])

    def test_reclaim_returns_new_token(self):
        d = make_repo()
        srv = MergeLeaseMCPServer(default_repo=d)
        a = call(srv, "claim_scope", {"agent_id": "A", "files": ["r.py"], "ttl_sec": 1})
        time.sleep(1.2)
        r = call(srv, "reclaim_scope", {"lease_id": a["lease"]["lease_id"], "agent_id": "B"})
        self.assertTrue(r["granted"])
        self.assertGreater(r["fencing_token"], a["fencing_token"])

    def test_reinit_via_mcp_after_deleted_db(self):
        d = make_repo()
        srv = MergeLeaseMCPServer(default_repo=d)
        call(srv, "claim_scope", {"agent_id": "A", "files": ["d.py"]})
        db = Path(d, ".merge-lease", "leases.db")
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        with self.assertRaises(StoreEmptiedError):
            call(srv, "list_leases", {})
        res = call(srv, "claim_scope", {"agent_id": "B", "files": ["d.py"], "reinit": True})
        self.assertTrue(res["granted"])


class MarkerAdversarialTests(unittest.TestCase):
    def _claimed(self):
        d = make_repo()
        LeaseStore(d).claim_scope("A", ["m.py"], compute_graph=False)
        return d, Path(d, ".merge-lease")

    def test_corrupt_marker_with_intact_db_does_not_lose_leases(self):
        d, ml = self._claimed()
        (ml / "leases.db.hwm").write_text("garbage!!")
        r = LeaseStore(d).claim_scope("B", ["m.py"], compute_graph=False)
        self.assertFalse(r["granted"])
        self.assertEqual((ml / "leases.db.hwm").read_text().strip(), "1")

    def test_missing_marker_with_intact_db_is_recreated(self):
        d, ml = self._claimed()
        (ml / "leases.db.hwm").unlink()
        r = LeaseStore(d).claim_scope("B", ["m.py"], compute_graph=False)
        self.assertFalse(r["granted"])
        self.assertTrue((ml / "leases.db.hwm").exists())

    def test_corrupt_marker_and_deleted_db_fails_closed(self):
        d, ml = self._claimed()
        (ml / "leases.db.hwm").write_text("garbage!!")
        for suffix in ("", "-wal", "-shm"):
            p = ml / ("leases.db" + suffix)
            if p.exists():
                p.unlink()
        with self.assertRaises(StoreEmptiedError):
            LeaseStore(d)


class FencingTests(unittest.TestCase):
    def test_tokens_increase_after_expiry_and_reclaim(self):
        d = make_repo()
        s = LeaseStore(d)
        a = s.claim_scope("A", ["f.py"], ttl_sec=1, compute_graph=False)
        time.sleep(1.2)
        b = s.claim_scope("B", ["f.py"], compute_graph=False)
        self.assertTrue(b["granted"])
        self.assertGreater(b["fencing_token"], a["fencing_token"])
        r = s.reclaim_scope(b["lease"]["lease_id"], "C", force=True)
        self.assertTrue(r["granted"])
        self.assertGreater(r["fencing_token"], b["fencing_token"])
        self.assertFalse(s.verify_token(a["fencing_token"], ["f.py"])["ok"])

    def test_reinit_does_not_reuse_tokens_when_marker_survives(self):
        d = make_repo()
        s = LeaseStore(d)
        a = s.claim_scope("A", ["f.py"], compute_graph=False)
        db = Path(d, ".merge-lease", "leases.db")
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db) + suffix)
            if p.exists():
                p.unlink()
        s2 = LeaseStore(d, reinit=True)
        b = s2.claim_scope("B", ["f.py"], compute_graph=False)
        self.assertGreater(b["fencing_token"], a["fencing_token"])


class VerifyPathTests(unittest.TestCase):
    def test_verify_deleted_and_renamed_paths(self):
        d = make_repo()
        Path(d, "old.py").write_text("x = 1\n")
        s = LeaseStore(d)
        a = s.claim_scope("A", ["old.py"], ttl_sec=1, compute_graph=False)
        os.rename(Path(d, "old.py"), Path(d, "new.py"))
        time.sleep(1.2)
        b = s.claim_scope("B", ["new.py"], compute_graph=False)
        self.assertTrue(b["granted"])
        # old name still refers to the lease A held; newer holder is on new.py only
        self.assertTrue(s.verify_token(a["fencing_token"], ["old.py"])["ok"])
        self.assertFalse(s.verify_token(a["fencing_token"], ["new.py"])["ok"])
        self.assertTrue(s.verify_token(a["fencing_token"], ["gone.py"])["ok"])


class ReadOnlyProbeTests(unittest.TestCase):
    def test_auto_mode_when_probe_cannot_write(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores directory write permissions")
        d = make_repo()
        s = LeaseStore(d)
        s.claim_scope("A", ["a/B.py"], compute_graph=False)
        ml = Path(d, ".merge-lease")
        os.chmod(ml, 0o555)
        try:
            s2 = LeaseStore(d, key_mode="auto")
            self.assertIn(s2.key_mode, ("exact", "fold"))
        finally:
            os.chmod(ml, 0o755)


if __name__ == "__main__":
    unittest.main()
