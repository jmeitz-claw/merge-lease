"""Regression tests for the skeptical-developer audit hardening of MergeLease."""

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

from merge_lease.cli import main as cli_main
from merge_lease.conflicts import check_semantic_conflicts, discover_worktrees
from merge_lease.doctor import run_doctor
from merge_lease.mcp_server import MergeLeaseMCPServer, run_stdio_server, read_frame
from merge_lease.store import LeaseStore
from merge_lease.symbols import analyze_source, compute_blast_radius


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=true", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace')}")
    return proc.stdout.decode("utf-8", "replace")


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "core.quotepath", "true")


def _commit(repo: Path, msg: str = "base") -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)


class TestLeaseLifecycleHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-audit-lease-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "a.py").write_text("def foo():\n    return 1\n\ndef bar():\n    return 2\n", encoding="utf-8")
        self.store = LeaseStore(self.repo)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_heartbeat_never_shortens_lease(self) -> None:
        t0 = 1_700_000_000.0
        r = self.store.claim_scope("a1", ["a.py"], ttl_sec=900.0, now=t0, compute_graph=False)
        lid = r["lease"]["lease_id"]
        hb = self.store.heartbeat_lease(lid, "a1", extend_sec=5.0, now=t0 + 1)
        self.assertTrue(hb["ok"])
        self.assertAlmostEqual(hb["lease"]["expires_at"], t0 + 900.0)
        hb2 = self.store.heartbeat_lease(lid, "a1", extend_sec=1800.0, now=t0 + 2)
        self.assertAlmostEqual(hb2["lease"]["expires_at"], t0 + 1802.0)

    def test_same_agent_reclaim_is_idempotent_renewal(self) -> None:
        r1 = self.store.claim_scope("a1", ["a.py"], compute_graph=False)
        r2 = self.store.claim_scope("a1", ["a.py"], compute_graph=False)
        self.assertTrue(r2["granted"])
        self.assertTrue(r2.get("idempotent_renewal"))
        self.assertEqual(r1["lease"]["lease_id"], r2["lease"]["lease_id"])
        self.assertEqual(r1["fencing_token"], r2["fencing_token"])
        self.assertEqual(self.store.list_leases()["active_count"], 1)

    def test_conflict_reports_holder_expiry_symbols_and_remediation(self) -> None:
        r1 = self.store.claim_scope("holder", ["a.py"], symbols=["a.py::foo"], intent="refactor foo", compute_graph=False)
        self.assertTrue(r1["granted"])
        r2 = self.store.claim_scope("other", ["a.py"], symbols=["a.py::foo"], compute_graph=False)
        self.assertFalse(r2["granted"])
        c = r2["conflicts"][0]
        self.assertEqual(c["held_by_agent"], "holder")
        self.assertEqual(c["held_by_intent"], "refactor foo")
        self.assertIn("foo", c["symbols"])
        self.assertGreater(c["held_by_expires_in_sec"], 0)
        self.assertAlmostEqual(c["held_by_expires_at"], r1["lease"]["expires_at"])
        self.assertIn("force-release", c["remediation"])

    def test_force_release_unblocks_crashed_agent_and_invalidates_token(self) -> None:
        r1 = self.store.claim_scope("crashed", ["a.py"], ttl_sec=900.0, compute_graph=False)
        lid, tok = r1["lease"]["lease_id"], r1["fencing_token"]
        blocked = self.store.claim_scope("next", ["a.py"], compute_graph=False)
        self.assertFalse(blocked["granted"])

        fr = self.store.force_release(lid, released_by="team-lead", reason="agent crashed")
        self.assertTrue(fr["ok"])
        self.assertEqual(fr["lease"]["status"], "force_released")
        self.assertEqual(fr["lease"]["released_by"], "team-lead")
        self.assertEqual(fr["previous_holder"], "crashed")

        ver = self.store.verify_fencing_token(lid, "crashed", tok)
        self.assertFalse(ver["valid"])
        granted = self.store.claim_scope("next", ["a.py"], compute_graph=False)
        self.assertTrue(granted["granted"])
        self.assertGreater(granted["fencing_token"], tok)

        again = self.store.force_release(lid, released_by="team-lead")
        self.assertTrue(again["ok"])
        self.assertTrue(again["already_inactive"])
        missing = self.store.force_release("ls_missing", released_by="team-lead")
        self.assertFalse(missing["ok"])

    def test_reclaim_expired_and_forced_active(self) -> None:
        t0 = time.time()
        r1 = self.store.claim_scope("crashed", ["a.py"], symbols=["a.py::foo"], ttl_sec=10.0, now=t0 - 100, compute_graph=False)
        lid = r1["lease"]["lease_id"]
        rc = self.store.reclaim_scope(lid, "rescuer", now=t0)
        self.assertTrue(rc["granted"], rc)
        self.assertEqual(rc["lease"]["files"], ["a.py"])
        self.assertEqual(rc["lease"]["symbols"], ["a.py::foo"])
        self.assertGreater(rc["fencing_token"], r1["fencing_token"])

        # Active lease cannot be reclaimed without force
        active_id = rc["lease"]["lease_id"]
        denied = self.store.reclaim_scope(active_id, "other")
        self.assertFalse(denied["granted"])
        self.assertEqual(denied["error_code"], "LEASE_STILL_ACTIVE")
        self.assertEqual(denied["held_by_agent"], "rescuer")

        forced = self.store.reclaim_scope(active_id, "other", force=True, released_by="ci")
        self.assertTrue(forced["granted"])
        self.assertEqual(forced["previous_lease"]["status"], "force_released")
        old_ver = self.store.verify_fencing_token(active_id, "rescuer", rc["fencing_token"])
        self.assertFalse(old_ver["valid"])

    def test_status_reports_expires_in(self) -> None:
        self.store.claim_scope("a1", ["a.py"], ttl_sec=300, compute_graph=False)
        ls = self.store.list_leases()["leases"][0]
        self.assertGreater(ls["expires_in_sec"], 250)

    def test_cli_force_release_reclaim_renew_doctor(self) -> None:
        r = self.store.claim_scope("crashed", ["a.py"], compute_graph=False)
        lid = r["lease"]["lease_id"]
        self.assertEqual(cli_main(["renew", "--repo", str(self.repo), "--lease-id", lid, "--agent", "crashed", "--json"]), 0)
        self.assertEqual(
            cli_main(["reclaim", "--repo", str(self.repo), "--lease-id", lid, "--agent", "b", "--json"]), 1
        )
        self.assertEqual(
            cli_main(["force-release", "--repo", str(self.repo), "--lease-id", lid, "--by", "lead", "--json"]), 0
        )
        self.assertEqual(cli_main(["doctor", "--repo", str(self.repo), "--json"]), 0)
        rep = run_doctor(self.repo)
        self.assertIn(rep["status"], {"ok", "warn"})
        names = {c["check"] for c in rep["checks"]}
        self.assertIn("lease_database", names)
        self.assertIn("repo_root", names)


class TestSharedRootAcrossWorktreesAndSubdirs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-audit-root-"))
        self.repo = self.tmp / "repo"
        _init_repo(self.repo)
        (self.repo / "src").mkdir()
        (self.repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
        _commit(self.repo)
        self.wt = self.tmp / "wt"
        _git(self.repo, "worktree", "add", "-b", "agent-wt", str(self.wt))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_subdir_and_linked_worktree_share_one_lease_db(self) -> None:
        sub = LeaseStore(self.repo / "src")
        linked = LeaseStore(self.wt)
        self.assertEqual(sub.db_path, self.repo.resolve() / ".merge-lease" / "leases.db")
        self.assertEqual(linked.db_path, sub.db_path)
        r1 = sub.claim_scope("agent-sub", ["a.py"], compute_graph=False)
        self.assertTrue(r1["granted"])
        self.assertEqual(r1["lease"]["files"], ["src/a.py"])
        r2 = linked.claim_scope("agent-wt", ["src/a.py"], compute_graph=False)
        self.assertFalse(r2["granted"])
        self.assertEqual(r2["conflicts"][0]["held_by_agent"], "agent-sub")


class TestSymbolCoverage(unittest.TestCase):
    def test_python_constants_aliases_conditionals_nested_classes(self) -> None:
        src = (
            "MAX_RETRIES = 5\n"
            "from typing import TypeAlias\n"
            "Handler: TypeAlias = int\n\n"
            "import sys\n"
            "if sys.version_info >= (3, 11):\n"
            "    def guarded():\n        return 1\n\n"
            "class Outer:\n"
            "    class Inner:\n"
            "        def m(self):\n            return 1\n"
        )
        syms = analyze_source("m.py", src).symbols
        for name in ("MAX_RETRIES", "Handler", "guarded", "Outer", "Outer.Inner", "Outer.Inner.m"):
            self.assertIn(name, syms)
        self.assertEqual(syms["Handler"].kind, "type")
        self.assertEqual(syms["MAX_RETRIES"].kind, "const")

    def test_js_ts_arrows_generators_enums_methods_consts(self) -> None:
        src = (
            "export const single = x => x + 1;\n"
            "export const asyncSingle = async x => x;\n"
            "export function* gen() { yield 1; }\n"
            "export enum Color { Red }\n"
            "export const LIMIT = 10;\n"
            "export class Service {\n"
            "  run(a: number): void {}\n"
            "  private hidden() {}\n"
            "  async load() {}\n"
            "}\n"
            "export interface Api {\n  call(x: string): void;\n}\n"
        )
        syms = analyze_source("m.ts", src).symbols
        for name in ("single", "asyncSingle", "gen", "Color", "LIMIT", "Service", "Service.run", "Service.load", "Api.call"):
            self.assertIn(name, syms)
        self.assertEqual(syms["asyncSingle"].kind, "async_function")
        self.assertEqual(syms["Color"].kind, "enum")
        self.assertFalse(syms["Service.hidden"].exported)

    def test_generic_go_and_rust_declarations(self) -> None:
        go = analyze_source("main.go", "package main\n\nfunc Hello() {}\nfunc hidden() {}\ntype Server struct{}\n")
        self.assertIn("Hello", go.symbols)
        self.assertTrue(go.symbols["Hello"].exported)
        self.assertFalse(go.symbols["hidden"].exported)
        self.assertIn("Server", go.symbols)
        rs = analyze_source("lib.rs", "pub fn run() {}\nfn private_fn() {}\npub struct Config;\n")
        self.assertTrue(rs.symbols["run"].exported)
        self.assertFalse(rs.symbols["private_fn"].exported)
        self.assertIn("Config", rs.symbols)


class TestWorktreeEdgeCases(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-audit-wt-"))
        self.repo = self.tmp / "repo"
        _init_repo(self.repo)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _two_worktrees(self) -> tuple[Path, Path]:
        wt1 = self.tmp / "wt1"
        wt2 = self.tmp / "wt2"
        _git(self.repo, "worktree", "add", "-b", "agent1", str(wt1))
        _git(self.repo, "worktree", "add", "-b", "agent2", str(wt2))
        return wt1, wt2

    def test_rename_vs_edit_of_old_path_is_detected(self) -> None:
        (self.repo / "lib.py").write_text("def f():\n    return 1\n\ndef g():\n    return 2\n", encoding="utf-8")
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        _git(wt1, "mv", "lib.py", "lib2.py")
        _git(wt1, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "rename")
        (wt2 / "lib.py").write_text("def f():\n    return 10\n\ndef g():\n    return 2\n", encoding="utf-8")
        rep = check_semantic_conflicts(self.repo)
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC001", {f["rule_id"] for f in rep["findings"]})
        renamed = [w for w in rep["worktrees"] if w["label"] == "agent1"][0]
        self.assertIn("lib.py", renamed["modified_files"])
        self.assertIn("lib2.py", renamed["modified_files"])

    def test_binary_files_do_not_crash_and_overlap_is_mc001(self) -> None:
        (self.repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01")
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        (wt1 / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x02")
        (wt2 / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x03")
        rep = check_semantic_conflicts(self.repo)
        self.assertEqual(rep["status"], "fail")
        self.assertIn("MC001", {f["rule_id"] for f in rep["findings"]})

    def test_latin1_python_source_does_not_crash(self) -> None:
        (self.repo / "l1.py").write_bytes(b"# -*- coding: latin-1 -*-\n# caf\xe9\ndef f():\n    return 1\n")
        _commit(self.repo)
        (self.repo / "l1.py").write_bytes(b"# -*- coding: latin-1 -*-\n# caf\xe9!\ndef f():\n    return 2\n")
        rep = check_semantic_conflicts(self.repo)
        self.assertIn(rep["status"], {"pass", "fail"})

    def test_non_ascii_paths_with_quotepath_enabled(self) -> None:
        env_backup = {k: os.environ.get(k) for k in ("GIT_CONFIG_COUNT",)}
        (self.repo / "caf\u00e9.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        (wt1 / "caf\u00e9.py").write_text("def f():\n    return 2\n", encoding="utf-8")
        (wt2 / "caf\u00e9.py").write_text("def f():\n    return 3\n", encoding="utf-8")
        # Force quoting regardless of ambient GIT_CONFIG overrides.
        old = os.environ.pop("GIT_CONFIG_COUNT", None)
        try:
            rep = check_semantic_conflicts(self.repo)
        finally:
            if old is not None:
                os.environ["GIT_CONFIG_COUNT"] = old
        del env_backup
        files = {f for w in rep["worktrees"] for f in w["modified_files"]}
        self.assertIn("caf\u00e9.py", files)
        self.assertEqual(rep["status"], "fail")

    def test_js_disjoint_symbols_same_file_zero_fp_and_same_symbol_mc001(self) -> None:
        (self.repo / "app.ts").write_text(
            "export function alpha(a: number): number {\n  return a;\n}\n\n"
            "export function beta(b: number): number {\n  return b;\n}\n",
            encoding="utf-8",
        )
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        (wt1 / "app.ts").write_text(
            "export function alpha(a: number): number {\n  return a + 1;\n}\n\n"
            "export function beta(b: number): number {\n  return b;\n}\n",
            encoding="utf-8",
        )
        (wt2 / "app.ts").write_text(
            "export function alpha(a: number): number {\n  return a;\n}\n\n"
            "export function beta(b: number): number {\n  return b + 2;\n}\n",
            encoding="utf-8",
        )
        rep = check_semantic_conflicts(self.repo, fail_on="high")
        self.assertNotIn("MC001", {f["rule_id"] for f in rep["findings"]})

        (wt2 / "app.ts").write_text(
            "export function alpha(a: number): number {\n  return a + 5;\n}\n\n"
            "export function beta(b: number): number {\n  return b;\n}\n",
            encoding="utf-8",
        )
        rep2 = check_semantic_conflicts(self.repo)
        mc001 = [f for f in rep2["findings"] if f["rule_id"] == "MC001"]
        self.assertTrue(mc001)
        self.assertIn("alpha", mc001[0]["symbol"])

    def test_detached_head_labels_are_distinct(self) -> None:
        (self.repo / "x.py").write_text("x = 1\n", encoding="utf-8")
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        _git(wt1, "checkout", "--detach")
        labels = [w["branch"] for w in discover_worktrees(self.repo)]
        self.assertTrue(any(l.startswith("detached@") for l in labels), labels)

    def test_findings_include_actionable_remediation(self) -> None:
        (self.repo / "x.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        _commit(self.repo)
        wt1, wt2 = self._two_worktrees()
        (wt1 / "x.py").write_text("def f():\n    return 2\n", encoding="utf-8")
        (wt2 / "x.py").write_text("def f():\n    return 3\n", encoding="utf-8")
        rep = check_semantic_conflicts(self.repo)
        self.assertTrue(rep["findings"])
        for f in rep["findings"]:
            self.assertTrue(f["details"].get("remediation"))


class TestMCPConflictErgonomics(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ml-audit-mcp-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _call(self, srv: MergeLeaseMCPServer, idx: int, name: str, args: dict) -> dict:
        return srv.handle_message(
            {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": name, "arguments": args}}
        )

    def test_denied_claim_sets_is_error_with_structured_holder_details(self) -> None:
        srv = MergeLeaseMCPServer(default_repo=str(self.repo))
        ok = self._call(srv, 1, "claim_scope", {"agent_id": "A", "files": ["a.py"]})
        self.assertFalse(ok["result"]["isError"])
        denied = self._call(srv, 2, "claim_scope", {"agent_id": "B", "files": ["a.py"]})
        self.assertTrue(denied["result"]["isError"])
        sc = denied["result"]["structuredContent"]
        self.assertEqual(sc["error_code"], "MC001")
        c = sc["conflicts"][0]
        self.assertEqual(c["held_by_agent"], "A")
        self.assertIn("held_by_expires_at", c)
        self.assertEqual(c["symbols"], ["*"])

        lid = ok["result"]["structuredContent"]["lease"]["lease_id"]
        fr = self._call(srv, 3, "force_release_lease", {"lease_id": lid, "released_by": "lead"})
        self.assertTrue(fr["result"]["structuredContent"]["ok"])
        rc_claim = self._call(srv, 4, "claim_scope", {"agent_id": "B", "files": ["a.py"]})
        self.assertTrue(rc_claim["result"]["structuredContent"]["granted"])

    def test_new_tools_over_both_framings(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode() + body
        nd = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode() + b"\n"
        out = io.BytesIO()
        run_stdio_server(default_repo=str(self.repo), in_stream=io.BytesIO(framed + nd), out_stream=out)
        out.seek(0)
        p1, m1 = read_frame(out)
        p2, m2 = read_frame(out)
        self.assertEqual((m1, m2), ("lsp", "ndjson"))
        for payload in (p1, p2):
            names = {t["name"] for t in json.loads(payload)["result"]["tools"]}
            self.assertIn("force_release_lease", names)
            self.assertIn("reclaim_scope", names)


if __name__ == "__main__":
    unittest.main()
