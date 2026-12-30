import math
import tempfile
import unittest
from pathlib import Path

from merge_lease.store import LeaseError, LeaseStore


class NonFiniteTtlTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ml-ttl-")
        self.store = LeaseStore(self.dir)

    def test_nan_ttl_rejected(self):
        with self.assertRaises(LeaseError):
            self.store.claim_scope("A", ["x.py"], ttl_sec=float("nan"), compute_graph=False)

    def test_inf_ttl_rejected_and_scope_stays_free(self):
        with self.assertRaises(LeaseError):
            self.store.claim_scope("A", ["x.py"], ttl_sec=float("inf"), compute_graph=False)
        r = self.store.claim_scope("B", ["x.py"], compute_graph=False)
        self.assertTrue(r["granted"])
        self.assertTrue(math.isfinite(r["lease"]["expires_at"]))

    def test_huge_ttl_rejected(self):
        with self.assertRaises(LeaseError):
            self.store.claim_scope("A", ["x.py"], ttl_sec=1e308, compute_graph=False)

    def test_heartbeat_inf_rejected(self):
        r = self.store.claim_scope("A", ["x.py"], compute_graph=False)
        with self.assertRaises(LeaseError):
            self.store.heartbeat_lease(r["lease"]["lease_id"], "A", extend_sec=float("inf"))

    def test_reclaim_nan_rejected(self):
        r = self.store.claim_scope("A", ["x.py"], ttl_sec=1, compute_graph=False)
        with self.assertRaises(LeaseError):
            self.store.reclaim_scope(r["lease"]["lease_id"], "B", ttl_sec=float("nan"), force=True)

    def test_normal_ttl_still_granted(self):
        r = self.store.claim_scope("A", ["ok.py"], ttl_sec=60, compute_graph=False)
        self.assertTrue(r["granted"])


if __name__ == "__main__":
    unittest.main()
