"""Comprehensive unit and adversarial hardening tests for MergeLease v1.0.0."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from merge_lease import __version__
from merge_lease.cli import main as cli_main
from merge_lease.conflicts import (
    REPORT_MARKER,
    check_semantic_conflicts,
    render_markdown_report,
    render_sarif_report,
)
from merge_lease.demo import run_demo
from merge_lease.handoff import publish_handoff, read_handoff
from merge_lease.init_gen import scaffold_init_files
from merge_lease.mcp_server import (
    MAX_MESSAGE_BYTES,
    TOOLS,
    FramingError,
    MergeLeaseMCPServer,
    read_frame,
    run_stdio_server,
)
from merge_lease.store import LeaseStore, PathSecurityError, normalize_repo_path
from merge_lease.symbols import (
    analyze_source,
    build_repo_graph,
    compare_signatures,
    compute_blast_radius,
)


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

    def test_mc001_mc002_mc003_mc004_mc005_and_sarif_markdown(self) -> None:
        # MC003 + MC004: wt_a breaks price() signature; wt_b edits app.py (imports core.py)
        (self.wt_a / "core.py").write_text(
            "def price(amount: float, currency: str, tax: float = 0.05) -> float:\n"
            "    return amount * (1.0 + tax)\n\n"
            "def independent_a() -> str:\n    return 'a'\n\n"
            "def independent_b() -> str:\n    return 'b'\n",
            encoding="utf-8",
        )
        (self.wt_b / "app.py").write_text(
            "from core import price\n\ndef run() -> float:\n    return price(200.0)\n",
            encoding="utf-8",
        )
        # Also create an expired lease for wt_a/core.py -> MC005
        store = LeaseStore(self.repo)
        store.claim_scope(
            agent_id="crashed-agent",
            files=["core.py"],
            worktree=str(self.wt_a),
            ttl_sec=1.0,
            now=time.time() - 100.0,
        )

        rep = check_semantic_conflicts(self.repo, [self.wt_a, self.wt_b], base_ref="main")
        rules = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC003", rules)
        self.assertIn("MC004", rules)
        self.assertIn("MC005", rules)

        # Validate Markdown & SARIF 2.1.0
        md = render_markdown_report(rep)
        self.assertIn(REPORT_MARKER, md)
        self.assertIn("MC003", md)

        sarif = render_sarif_report(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "MergeLease")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 5)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)

        # MC002: remove exported symbol price()
        (self.wt_a / "core.py").write_text(
            "def compute_new(amount: float) -> float:\n    return amount\n",
            encoding="utf-8",
        )
        rep2 = check_semantic_conflicts(self.repo, [self.wt_a, self.wt_b], base_ref="main")
        self.assertIn("MC002", {f["rule_id"] for f in rep2["findings"]})


class TestHandoffInitDemoCLIAndMCP(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-test-mcp-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "svc.py").write_text("def greet(name: str) -> str:\n    return name\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_handoff_compact_and_init_and_demo(self) -> None:
        pub = publish_handoff(
            repo_root=self.repo,
            from_agent="claude-code",
            to_agent="cursor-agent",
            summary="Implemented greet validation",
            changed_files=["svc.py"],
            changed_symbols=["svc.py::greet"],
            open_assumptions=["Empty names return guest"],
            verification_evidence=["unittest passed 12/12"],
            next_actions=["Wire greet into CLI"],
        )
        self.assertLess(pub["estimated_tokens"], 250)
        got = read_handoff(self.repo, to_agent="cursor-agent")
        self.assertEqual(got["count"], 1)
        self.assertIn("HANDOFF", got["handoffs"][0]["compact_text"])

        init1 = scaffold_init_files(self.repo)
        self.assertEqual(len(init1["created"]), 7)
        self.assertEqual(init1["skipped"], [])
        init2 = scaffold_init_files(self.repo)
        self.assertEqual(init2["created"], [])
        self.assertEqual(len(init2["skipped"]), 7)

        demo = run_demo()
        self.assertEqual(demo["demo_status"], "ok")
        self.assertTrue(demo["step_1_claim_a_granted"])
        self.assertFalse(demo["step_2_overlapping_claim_b_granted"])
        self.assertEqual(demo["step_4_pre_merge_status"], "fail")
        self.assertIn("MC003", demo["step_4_detected_rules"])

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

    def test_mcp_dual_framing_header_order_bounds_and_8_tools(self) -> None:
        # 1. Reversed header order (Content-Type before Content-Length, mixed case)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8")
        frame = f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\ncontent-length: {len(body)}\r\n\r\n".encode("ascii") + body
        # 2. NDJSON message right after
        ndjson = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8") + b"\n"
        # 3. Unknown method
        unknown = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "nope/method"}).encode("utf-8") + b"\n"

        out = io.BytesIO()
        run_stdio_server(default_repo=str(self.repo), in_stream=io.BytesIO(frame + ndjson + unknown), out_stream=out)
        out.seek(0)

        p1, m1 = read_frame(out)
        self.assertEqual(m1, "lsp")
        r1 = json.loads(p1.decode("utf-8"))
        self.assertEqual(r1["result"]["serverInfo"]["version"], __version__)

        p2, m2 = read_frame(out)
        self.assertEqual(m2, "ndjson")
        r2 = json.loads(p2.decode("utf-8"))
        self.assertEqual(len(r2["result"]["tools"]), 11)
        self.assertEqual({t["name"] for t in r2["result"]["tools"]}, {t["name"] for t in TOOLS})

        p3, _ = read_frame(out)
        r3 = json.loads(p3.decode("utf-8"))
        self.assertEqual(r3["error"]["code"], -32601)

        # Bounds checks on read_frame
        for bad_hdr in [
            b"Content-Length: -5\r\n\r\n",
            f"Content-Length: {MAX_MESSAGE_BYTES + 1}\r\n\r\n".encode("ascii"),
            b"Content-Length: abc\r\n\r\n",
            b"X-Other: 1\r\n\r\n",
        ]:
            with self.assertRaises(FramingError):
                read_frame(io.BytesIO(bad_hdr))

        # Full round-trip tool calls in-process
        srv = MergeLeaseMCPServer(default_repo=str(self.repo))
        c1 = srv.handle_message({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": {"name": "claim_scope", "arguments": {"agent_id": "mcp-a", "files": ["svc.py"]}},
        })
        self.assertFalse(c1["result"]["isError"])
        lid = c1["result"]["structuredContent"]["lease"]["lease_id"]
        tok = c1["result"]["structuredContent"]["fencing_token"]

        hb = srv.handle_message({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "heartbeat_lease", "arguments": {"lease_id": lid, "agent_id": "mcp-a", "fencing_token": tok}},
        })
        self.assertTrue(hb["result"]["structuredContent"]["ok"])

        # Path traversal via MCP returns isError=True
        evil = srv.handle_message({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "claim_scope", "arguments": {"agent_id": "mcp-x", "files": ["../escape.py"]}},
        })
        self.assertTrue(evil["result"]["isError"])

        rel = srv.handle_message({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {"name": "release_scope", "arguments": {"lease_id": lid, "agent_id": "mcp-a", "fencing_token": tok}},
        })
        self.assertTrue(rel["result"]["structuredContent"]["ok"])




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

    def test_mcp_zero_length_malformed_json_notification_and_all_8_tools(self) -> None:
        (self.repo / "a.py").write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "base")

        with self.assertRaises(FramingError):
            read_frame(io.BytesIO(b"Content-Length: 0\r\n\r\n"))

        # Malformed JSON + notification (no reply) + ping
        stream_in = io.BytesIO(
            b"{not valid json\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
            + b"\n"
            + json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
            + b"\n"
        )
        stream_out = io.BytesIO()
        run_stdio_server(default_repo=str(self.repo), in_stream=stream_in, out_stream=stream_out)
        stream_out.seek(0)
        p1, _ = read_frame(stream_out)
        self.assertEqual(json.loads(p1.decode("utf-8"))["error"]["code"], -32700)
        p2, _ = read_frame(stream_out)
        self.assertEqual(json.loads(p2.decode("utf-8"))["id"], 99)

        # Exercise remaining MCP tools: list_leases, compute_blast_radius, check_semantic_conflicts, publish_handoff, read_handoff
        srv = MergeLeaseMCPServer(default_repo=str(self.repo))
        for idx, (tname, targs) in enumerate([
            ("list_leases", {}),
            ("compute_blast_radius", {"files": ["a.py"]}),
            ("check_semantic_conflicts", {}),
            ("publish_handoff", {"from_agent": "a1", "to_agent": "a2", "summary": "done", "changed_files": ["a.py"]}),
            ("read_handoff", {"to_agent": "a2"}),
        ], start=20):
            resp = srv.handle_message({
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": tname, "arguments": targs},
            })
            self.assertFalse(resp["result"]["isError"], f"Tool {tname} failed: {resp}")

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
