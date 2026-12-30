"""Comprehensive unit and adversarial hardening tests for MergeLease v1.0.0."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from merge_lease.cli import main as cli_main
from merge_lease.conflicts import check_semantic_conflicts
from merge_lease.store import LeaseStore, PathSecurityError, normalize_repo_path
from merge_lease.symbols import analyze_source, compare_signatures, compute_blast_radius


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


class TestLeaseStoreAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-test-store-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "a.py").write_text(
            "def foo(x: int) -> int:\n    return x + 1\n\n"
            "def bar(y: int) -> int:\n    return y * 2\n\n"
            "class Service:\n    def run(self) -> None:\n        pass\n",
            encoding="utf-8",
        )
        (self.repo / "b.py").write_text(
            "from a import foo\n\ndef caller() -> int:\n    return foo(1)\n",
            encoding="utf-8",
        )
        self.store = LeaseStore(self.repo)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_claim_overlap_disjoint_and_class_method(self) -> None:
        r1 = self.store.claim_scope(
            agent_id="agent-1",
            files=["a.py"],
            symbols=["a.py::foo"],
            intent="edit foo",
        )
        self.assertTrue(r1["granted"])
        self.assertEqual(r1["fencing_token"], 1)

        # Same symbol -> blocked (MC001)
        r2 = self.store.claim_scope(
            agent_id="agent-2",
            files=["a.py"],
            symbols=["a.py::foo"],
        )
        self.assertFalse(r2["granted"])
        self.assertEqual(r2["conflicts"][0]["rule_id"], "MC001")

        # Disjoint symbol in same file -> granted!
        r3 = self.store.claim_scope(
            agent_id="agent-2",
            files=["a.py"],
            symbols=["a.py::bar"],
        )
        self.assertTrue(r3["granted"])
        self.assertEqual(r3["fencing_token"], 2)

        # Class lock vs method lock overlap
        r4 = self.store.claim_scope(
            agent_id="agent-3",
            files=["a.py"],
            symbols=["a.py::Service"],
        )
        self.assertTrue(r4["granted"])
        r5 = self.store.claim_scope(
            agent_id="agent-4",
            files=["a.py"],
            symbols=["a.py::Service.run"],
        )
        self.assertFalse(r5["granted"])
        self.assertEqual(r5["conflicts"][0]["rule_id"], "MC001")

    def test_blast_radius_warning_and_strict_mode(self) -> None:
        r1 = self.store.claim_scope(agent_id="agent-1", files=["a.py"])
        self.assertTrue(r1["granted"])

        # b.py imports a.py -> granted with MC004 warning by default
        r2 = self.store.claim_scope(agent_id="agent-2", files=["b.py"])
        self.assertTrue(r2["granted"])
        self.assertEqual([w["rule_id"] for w in r2["blast_radius_warnings"]], ["MC004"])
        self.store.release_scope(r2["lease"]["lease_id"], "agent-2")

        # Strict blast radius mode denies it
        r3 = self.store.claim_scope(
            agent_id="agent-2",
            files=["b.py"],
            allow_blast_radius_overlap=False,
        )
        self.assertFalse(r3["granted"])
        self.assertEqual([w["rule_id"] for w in r3["blast_radius_warnings"]], ["MC004"])

    def test_heartbeat_ttl_reaping_and_fencing_token(self) -> None:
        t0 = 1_700_000_000.0
        r1 = self.store.claim_scope(agent_id="agent-1", files=["a.py"], ttl_sec=10.0, now=t0)
        lid = r1["lease"]["lease_id"]
        tok = r1["fencing_token"]

        # Wrong fencing token rejected
        bad_hb = self.store.heartbeat_lease(lid, "agent-1", extend_sec=30.0, fencing_token=tok + 99, now=t0 + 2)
        self.assertFalse(bad_hb["ok"])
        self.assertEqual(bad_hb["rule_id"], "MC005")

        # Valid heartbeat extends lease
        ok_hb = self.store.heartbeat_lease(lid, "agent-1", extend_sec=30.0, fencing_token=tok, now=t0 + 5)
        self.assertTrue(ok_hb["ok"])
        self.assertAlmostEqual(ok_hb["lease"]["expires_at"], t0 + 35.0)

        # Simulate crashed agent: time advances past expires_at -> auto-reaped on next claim!
        r2 = self.store.claim_scope(agent_id="agent-2", files=["a.py"], ttl_sec=60.0, now=t0 + 40.0)
        self.assertTrue(r2["granted"])
        self.assertIn(lid, r2["reaped_expired_leases"])
        self.assertGreater(r2["fencing_token"], tok)

        # Old lease verification fails with MC005
        ver = self.store.verify_fencing_token(lid, "agent-1", tok, now=t0 + 41.0)
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["rule_id"], "MC005")

    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        outside = self.tmp / "secret.txt"
        outside.write_text("top-secret", encoding="utf-8")
        link = self.repo / "escape_link.py"
        link.symlink_to(outside)

        for bad in ["../secret.txt", str(outside), "a\x00.py", "escape_link.py", "", "."]:
            with self.assertRaises(PathSecurityError):
                normalize_repo_path(self.repo, bad)

        with self.assertRaises(PathSecurityError):
            self.store.claim_scope(agent_id="evil", files=["../secret.txt"])

    def test_multiprocess_wal_concurrency_stress(self) -> None:
        """16 real OS processes race to claim the same file simultaneously."""
        worker_count = 16
        pkg_root = str(Path(__file__).resolve().parents[1])
        worker_code = (
            "import json, sys; "
            "from merge_lease.store import LeaseStore; "
            "store = LeaseStore(sys.argv[1]); "
            "res = store.claim_scope(agent_id=sys.argv[2], files=['a.py'], "
            "symbols=['a.py::foo'], ttl_sec=120, compute_graph=False); "
            "print(json.dumps({'granted': res['granted'], 'token': res['fencing_token'], 'agent': sys.argv[2]}))"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

        procs = [
            subprocess.Popen(
                [sys.executable, "-c", worker_code, str(self.repo), f"worker-{i}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            for i in range(worker_count)
        ]

        results = []
        for p in procs:
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, f"Worker failed: stderr={err}")
            results.append(json.loads(out.strip()))

        winners = [r for r in results if r["granted"]]
        losers = [r for r in results if not r["granted"]]
        self.assertEqual(len(winners), 1, f"Expected exactly 1 winner, got {winners}")
        self.assertEqual(len(losers), worker_count - 1)
        self.assertEqual(winners[0]["token"], 1)


class TestSymbolsAndBlastRadius(unittest.TestCase):
    def test_python_and_ts_ast_and_signatures(self) -> None:
        py_old = analyze_source(
            "mod.py",
            "def compute(a: int, b: int = 2, *, mode: str = 'fast') -> int:\n    return a + b\n",
        )
        py_safe = analyze_source(
            "mod.py",
            "def compute(a: int, b: int = 2, c: int = 0, *, mode: str = 'fast') -> int:\n    return a + b + c\n",
        )
        py_break = analyze_source(
            "mod.py",
            "def compute(a: int, scale: float, b: int = 2, *, mode: str) -> int:\n    return a\n",
        )
        self.assertEqual(compare_signatures(py_old.symbols["compute"], py_safe.symbols["compute"]), [])
        reasons = compare_signatures(py_old.symbols["compute"], py_break.symbols["compute"])
        self.assertTrue(len(reasons) >= 2, f"Expected breaking reasons, got {reasons}")

        ts_old = analyze_source(
            "src/api.ts",
            "// export function fakeCommented(x: number) {}\n"
            "/* export function blockCommented() {} */\n"
            "export async function fetchOrder(id: string, retries = 3): Promise<void> {}\n"
            "export const calcTax = (amount: number, rate?: number) => amount * (rate ?? 0.1);\n"
            "export interface Order { id: string }\n",
        )
        self.assertNotIn("fakeCommented", ts_old.symbols)
        self.assertNotIn("blockCommented", ts_old.symbols)
        self.assertIn("fetchOrder", ts_old.symbols)
        self.assertIn("calcTax", ts_old.symbols)
        self.assertIn("Order", ts_old.symbols)

        ts_safe = analyze_source(
            "src/api.ts",
            "export async function fetchOrder(id: string, retries = 3, timeoutMs?: number): Promise<void> {}\n",
        )
        ts_break = analyze_source(
            "src/api.ts",
            "export async function fetchOrder(id: string, tenantId: string, retries = 3): Promise<void> {}\n",
        )
        self.assertEqual(compare_signatures(ts_old.symbols["fetchOrder"], ts_safe.symbols["fetchOrder"]), [])
        self.assertTrue(len(compare_signatures(ts_old.symbols["fetchOrder"], ts_break.symbols["fetchOrder"])) >= 1)

    def test_ts_import_blast_radius(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="ml-test-ts-"))
        try:
            (tmp / "src").mkdir()
            (tmp / "src/math.ts").write_text("export function add(a: number, b: number) { return a + b; }\n", encoding="utf-8")
            (tmp / "src/cart.ts").write_text("import { add } from './math';\nexport function total() { return add(1, 2); }\n", encoding="utf-8")
            (tmp / "src/app.ts").write_text("import { total } from './cart.js';\nconsole.log(total());\n", encoding="utf-8")
            br = compute_blast_radius(tmp, ["src/math.ts"], ["src/math.ts::add"])
            self.assertEqual(br["direct_importers"], ["src/cart.ts"])
            self.assertEqual(br["impacted_file_count"], 2)
            self.assertEqual(br["symbol_callers"]["src/math.ts::add"], ["src/cart.ts"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestWorktreeSemanticConflicts(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-test-wt-"))
        self.repo = self.tmp / "repo"
        _init_git_repo(self.repo)
        (self.repo / "core.py").write_text(
            "def price(amount: float, tax: float = 0.05) -> float:\n"
            "    return amount * (1.0 + tax)\n\n"
            "def helper_unused() -> int:\n"
            "    return 42\n\n"
            "def independent_a() -> str:\n"
            "    return 'a'\n\n"
            "def independent_b() -> str:\n"
            "    return 'b'\n",
            encoding="utf-8",
        )
        (self.repo / "app.py").write_text(
            "from core import price\n\ndef run() -> float:\n    return price(100.0)\n",
            encoding="utf-8",
        )
        (self.repo / "unrelated.py").write_text(
            "def ping() -> str:\n    return 'pong'\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "base")

        self.wt_a = self.tmp / "wt-a"
        self.wt_b = self.tmp / "wt-b"
        _git(self.repo, "worktree", "add", "-b", "branch-a", str(self.wt_a))
        _git(self.repo, "worktree", "add", "-b", "branch-b", str(self.wt_b))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_clean_independent_worktrees_zero_fp(self) -> None:
        # Agent A adds optional param + removes unused helper; Agent B edits unrelated.py
        (self.wt_a / "core.py").write_text(
            "def price(amount: float, tax: float = 0.05, discount: float = 0.0) -> float:\n"
            "    return amount * (1.0 + tax) - discount\n\n"
            "def independent_a() -> str:\n    return 'a'\n\n"
            "def independent_b() -> str:\n    return 'b'\n",
            encoding="utf-8",
        )
        (self.wt_b / "unrelated.py").write_text(
            "def ping() -> str:\n    return 'pong-v2'\n",
            encoding="utf-8",
        )
        rep = check_semantic_conflicts(self.repo, [self.wt_a, self.wt_b], base_ref="main")
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["findings"], [])

    def test_disjoint_symbols_in_same_file_zero_fp(self) -> None:
        (self.wt_a / "core.py").write_text(
            "def price(amount: float, tax: float = 0.05) -> float:\n"
            "    return amount * (1.0 + tax)\n\n"
            "def helper_unused() -> int:\n    return 42\n\n"
            "def independent_a() -> str:\n    return 'a-updated'\n\n"
            "def independent_b() -> str:\n    return 'b'\n",
            encoding="utf-8",
        )
        (self.wt_b / "core.py").write_text(
            "def price(amount: float, tax: float = 0.05) -> float:\n"
            "    return amount * (1.0 + tax)\n\n"
            "def helper_unused() -> int:\n    return 42\n\n"
            "def independent_a() -> str:\n    return 'a'\n\n"
            "def independent_b() -> str:\n    return 'b-updated'\n",
            encoding="utf-8",
        )
        rep = check_semantic_conflicts(self.repo, [self.wt_a, self.wt_b], base_ref="main")
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["findings"], [])



class TestHandoffInitDemoCLIAndMCP(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-test-mcp-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "svc.py").write_text("def greet(name: str) -> str:\n    return name\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


    def test_cli_exit_codes(self) -> None:
        self.assertEqual(cli_main(["demo", "--json"]), 0)
        self.assertEqual(
            cli_main(["claim", "--repo", str(self.repo), "--agent", "a1", "--files", "svc.py", "--json"]),
            0,
        )
        # Overlapping claim -> exit code 1
        self.assertEqual(
            cli_main(["claim", "--repo", str(self.repo), "--agent", "a2", "--files", "svc.py", "--json"]),
            1,
        )
        # Traversal path -> exit code 2
        self.assertEqual(
            cli_main(["claim", "--repo", str(self.repo), "--agent", "a3", "--files", "../etc/passwd", "--json"]),
            2,
        )





class TestAdversarialHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-test-adv-"))
        self.repo = self.tmp / "repo"
        _init_git_repo(self.repo)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_package_init_reexport_zero_false_positive_mc004(self) -> None:
        """Editing pkg/alpha.py and tests/test_beta.py (both via pkg/__init__.py) must NOT fire MC004."""
        (self.repo / "pkg").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "pkg/__init__.py").write_text(
            "from .alpha import alpha_fn\nfrom .beta import beta_fn\n",
            encoding="utf-8",
        )
        (self.repo / "pkg/alpha.py").write_text("def alpha_fn(x: int) -> int:\n    return x\n", encoding="utf-8")
        (self.repo / "pkg/beta.py").write_text("def beta_fn(y: int) -> int:\n    return y\n", encoding="utf-8")
        (self.repo / "tests/test_beta.py").write_text(
            "import pkg\n\ndef test_b():\n    assert pkg.beta_fn(1) == 1\n",
            encoding="utf-8",
        )
        (self.repo / "tests/test_alpha.py").write_text(
            "import pkg\n\ndef test_a():\n    assert pkg.alpha_fn(1) == 1\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "pkg base")

        wt1 = self.tmp / "wt1"
        wt2 = self.tmp / "wt2"
        _git(self.repo, "worktree", "add", "-b", "b1", str(wt1))
        _git(self.repo, "worktree", "add", "-b", "b2", str(wt2))

        (wt1 / "pkg/alpha.py").write_text("def alpha_fn(x: int, extra: int = 0) -> int:\n    return x + extra\n", encoding="utf-8")
        (wt2 / "tests/test_beta.py").write_text(
            "import pkg\n\ndef test_b():\n    assert pkg.beta_fn(2) == 2\n",
            encoding="utf-8",
        )
        rep_clean = check_semantic_conflicts(self.repo, [wt1, wt2], base_ref="main", fail_on="medium")
        self.assertEqual(rep_clean["status"], "pass")
        self.assertEqual(rep_clean["findings"], [])

        # Now wt2 edits tests/test_alpha.py which actually uses alpha_fn -> MC004 MUST fire!
        (wt2 / "tests/test_alpha.py").write_text(
            "import pkg\n\ndef test_a():\n    assert pkg.alpha_fn(2) == 2\n",
            encoding="utf-8",
        )
        rep_dep = check_semantic_conflicts(self.repo, [wt1, wt2], base_ref="main", fail_on="medium")
        self.assertIn("MC004", {f["rule_id"] for f in rep_dep["findings"]})

    def test_same_agent_different_worktrees_blocked(self) -> None:
        (self.repo / "x.py").write_text("def f(): pass\n", encoding="utf-8")
        store = LeaseStore(self.repo)
        r1 = store.claim_scope(agent_id="claude", files=["x.py"], worktree=str(self.tmp / "wt-1"))
        self.assertTrue(r1["granted"])
        r2 = store.claim_scope(agent_id="claude", files=["x.py"], worktree=str(self.tmp / "wt-2"))
        self.assertFalse(r2["granted"])
        self.assertEqual(r2["conflicts"][0]["rule_id"], "MC001")

    def test_modify_vs_delete_same_file_mc001(self) -> None:
        (self.repo / "m.py").write_text("def work() -> int:\n    return 1\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "base")
        wt1 = self.tmp / "wt1"
        wt2 = self.tmp / "wt2"
        _git(self.repo, "worktree", "add", "-b", "mod", str(wt1))
        _git(self.repo, "worktree", "add", "-b", "del", str(wt2))

        (wt1 / "m.py").write_text("def work() -> int:\n    return 2\n", encoding="utf-8")
        (wt2 / "m.py").unlink()
        rep = check_semantic_conflicts(self.repo, [wt1, wt2], base_ref="main")
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC001", {f["rule_id"] for f in rep["findings"]})

    def test_removed_symbol_when_all_callers_updated_in_same_worktree_zero_fp(self) -> None:
        (self.repo / "lib.py").write_text("def legacy() -> int:\n    return 1\n", encoding="utf-8")
        (self.repo / "use.py").write_text("from lib import legacy\n\ndef go():\n    return legacy()\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "base")
        wt1 = self.tmp / "wt1"
        _git(self.repo, "worktree", "add", "-b", "refactor", str(wt1))
        (wt1 / "lib.py").write_text("def modern() -> int:\n    return 1\n", encoding="utf-8")
        (wt1 / "use.py").write_text("from lib import modern\n\ndef go():\n    return modern()\n", encoding="utf-8")
        rep = check_semantic_conflicts(self.repo, [wt1], base_ref="main")
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["findings"], [])

    def test_typescript_worktree_mc002_and_mc003(self) -> None:
        (self.repo / "src").mkdir()
        (self.repo / "src/auth.ts").write_text(
            "export function verifyToken(token: string, strict = true): boolean { return Boolean(token); }\n"
            "export function parseHeader(h: string): string { return h; }\n",
            encoding="utf-8",
        )
        (self.repo / "src/handler.ts").write_text(
            "import { verifyToken, parseHeader } from './auth';\n"
            "export function handle(h: string) { return verifyToken(parseHeader(h)); }\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "ts base")
        wt1 = self.tmp / "wt-ts-1"
        wt2 = self.tmp / "wt-ts-2"
        _git(self.repo, "worktree", "add", "-b", "ts-a", str(wt1))
        _git(self.repo, "worktree", "add", "-b", "ts-b", str(wt2))

        # wt1 breaks verifyToken signature and removes parseHeader
        (wt1 / "src/auth.ts").write_text(
            "export function verifyToken(token: string, secret: string, strict = true): boolean { return Boolean(token); }\n",
            encoding="utf-8",
        )
        (wt2 / "src/handler.ts").write_text(
            "import { verifyToken, parseHeader } from './auth';\n"
            "export function handle(h: string) { return verifyToken(parseHeader(h), false); }\n",
            encoding="utf-8",
        )
        rep = check_semantic_conflicts(self.repo, [wt1, wt2], base_ref="main")
        rules = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC002", rules)
        self.assertIn("MC003", rules)
        self.assertIn("MC004", rules)


    def test_monotonic_fencing_tokens_across_rounds(self) -> None:
        (self.repo / "f.py").write_text("x = 1\n", encoding="utf-8")
        store = LeaseStore(self.repo)
        tokens = []
        for i in range(5):
            r = store.claim_scope(agent_id=f"ag-{i}", files=["f.py"], compute_graph=False)
            self.assertTrue(r["granted"])
            tokens.append(r["fencing_token"])
            store.release_scope(r["lease"]["lease_id"], f"ag-{i}", fencing_token=r["fencing_token"])
        self.assertEqual(tokens, [1, 2, 3, 4, 5])

    def test_fencing_check_violation_in_conflict_report(self) -> None:
        (self.repo / "f.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "base")
        store = LeaseStore(self.repo)
        r = store.claim_scope(agent_id="ag-1", files=["f.py"], compute_graph=False)
        rep = check_semantic_conflicts(
            self.repo,
            fencing_checks=[{
                "lease_id": r["lease"]["lease_id"],
                "agent_id": "ag-1",
                "fencing_token": r["fencing_token"] + 10,
                "file": "f.py",
            }],
        )
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC005", {f["rule_id"] for f in rep["findings"]})


if __name__ == "__main__":
    unittest.main()
