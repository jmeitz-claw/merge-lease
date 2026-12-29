"""Git worktree discovery, pre-merge semantic conflict detection, Markdown & SARIF 2.1.0."""

from __future__ import annotations

import ast
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from merge_lease.store import LeaseStore, resolve_coordination_root
from merge_lease.symbols import (
    SUPPORTED_EXTS,
    FileAnalysis,
    RepoGraph,
    analyze_source,
    build_repo_graph,
    clone_graph_with_overrides,
    compare_signatures,
    find_symbol_callers,
)

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPORT_MARKER = "<!-- merge-lease-report -->"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

RULE_DEFINITIONS: Dict[str, Dict[str, str]] = {
    "MC001": {
        "name": "DirectScopeCollision",
        "severity": "high",
        "short": "Direct file or symbol collision across parallel agents/worktrees",
        "help": "Two concurrent agents or worktrees hold overlapping file/symbol edits. Coordinate via claim_scope or split into disjoint symbols.",
    },
    "MC002": {
        "name": "RemovedExportedSymbolReferenced",
        "severity": "high",
        "short": "Removed or renamed exported symbol is still imported or called elsewhere",
        "help": "An exported symbol deleted or renamed in one worktree is still referenced by another worktree or untouched callers in the repository.",
    },
    "MC003": {
        "name": "BreakingSignatureChange",
        "severity": "high",
        "short": "Backward-incompatible function or method signature change with active callers",
        "help": "A callable signature changed in a way that breaks existing positional or keyword callers in another worktree or the repository.",
    },
    "MC004": {
        "name": "BlastRadiusDependencyOverlap",
        "severity": "medium",
        "short": "Concurrent edits share a direct import dependency edge",
        "help": "Two active worktrees or leases modify modules connected by a direct import edge. Verify interface assumptions before merging.",
    },
    "MC005": {
        "name": "StaleLeaseOrFencingViolation",
        "severity": "high",
        "short": "Stale/expired lease or invalid fencing token on active edits",
        "help": "Active edits exist on files whose lease expired (crashed agent) or whose fencing token was superseded. Re-claim scope before continuing.",
    },
}


REMEDIATION: Dict[str, str] = {
    "MC001": "Two worktrees edit the same file/symbol. Have one agent rebase onto the other, split the edit into disjoint symbols, or coordinate via claim_scope before merging.",
    "MC002": "An exported symbol was removed or renamed while callers still use it. Restore the symbol, keep a compatibility alias, or update every listed caller in the same change.",
    "MC003": "A callable signature changed incompatibly while callers still use the old signature. Keep the old parameters optional/accepted, or update every listed caller before merging.",
    "MC004": "Concurrent edits touch modules joined by a direct import edge. Review the interface between the two files and run the callers' tests before merging.",
    "MC005": "The lease covering these edits expired or its fencing token was superseded. Re-claim the scope (or reclaim the stale lease) and re-run the check before merging.",
}


@dataclass
class ConflictFinding:
    rule_id: str
    severity: str
    file: str
    message: str
    line: int = 1
    symbol: str = ""
    worktrees: List[str] = field(default_factory=list)
    callers: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "symbol": self.symbol,
            "message": self.message,
            "worktrees": list(self.worktrees),
            "callers": list(self.callers),
            "details": dict(self.details),
        }


def _run_git(cwd: str | Path, args: Sequence[str]) -> Tuple[int, str, str]:
    """Run git and decode output safely (never raises on binary or non-UTF-8 bytes)."""
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _run_git_bytes(cwd: str | Path, args: Sequence[str]) -> Tuple[int, bytes]:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
    )
    return proc.returncode, proc.stdout


def _decode_source(data: bytes) -> Optional[str]:
    """Decode file bytes for analysis. Binary files (NUL byte) return None."""
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _split_z(data: bytes) -> List[str]:
    return [x.decode("utf-8", errors="surrogateescape") for x in data.split(b"\x00") if x]


def discover_worktrees(repo_root: str | Path) -> List[Dict[str, Any]]:
    """Discover git worktrees via git worktree list --porcelain."""
    root = Path(repo_root).resolve()
    rc, out, _ = _run_git(root, ["worktree", "list", "--porcelain"])
    if rc != 0 or not out.strip():
        return [{"path": str(root), "head": "", "branch": "", "is_main": True}]

    worktrees: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    for line in out.splitlines():
        if not line.strip():
            if current.get("path"):
                worktrees.append(current)
            current = {}
            continue
        if line.startswith("worktree "):
            current["path"] = str(Path(line[len("worktree ") :].strip()).resolve())
        elif line.startswith("HEAD "):
            current["head"] = line[len("HEAD ") :].strip()
        elif line.startswith("branch "):
            ref = line[len("branch ") :].strip()
            current["branch"] = ref.replace("refs/heads/", "")
        elif line == "bare":
            current["bare"] = True
        elif line == "detached":
            current["detached"] = True
    if current.get("path"):
        worktrees.append(current)

    for idx, wt in enumerate(worktrees):
        wt.setdefault("head", "")
        wt.setdefault("branch", "")
        if wt.get("detached") or not wt["branch"]:
            short = wt["head"][:8] if wt.get("head") else "unknown"
            wt["branch"] = f"detached@{short}"
        wt["is_main"] = idx == 0
    return [wt for wt in worktrees if not wt.get("bare")]


def _git_show_file(cwd: str | Path, rev: str, rel_path: str) -> Optional[str]:
    rc, out = _run_git_bytes(cwd, ["show", f"{rev}:{rel_path}"])
    if rc != 0:
        return None
    return _decode_source(out)


def _read_worktree_file(path: Path) -> Tuple[Optional[str], bool]:
    """Return (source_text_or_None, is_binary)."""
    try:
        data = path.read_bytes()
    except OSError:
        return None, False
    text = _decode_source(data)
    return text, text is None


def _get_worktree_base(wt_path: Path, base_ref: Optional[str], main_head: str) -> str:
    if base_ref:
        rc, out, _ = _run_git(wt_path, ["merge-base", base_ref, "HEAD"])
        if rc == 0 and out.strip():
            return out.strip()
        return base_ref
    if main_head:
        rc, out, _ = _run_git(wt_path, ["merge-base", main_head, "HEAD"])
        if rc == 0 and out.strip():
            return out.strip()
    rc, out, _ = _run_git(wt_path, ["rev-parse", "HEAD"])
    return out.strip() if rc == 0 and out.strip() else "HEAD"


def _get_modified_files(wt_path: Path, base_commit: str) -> List[str]:
    """Files changed vs base (committed, staged, unstaged) plus untracked files.

    Uses NUL-delimited output so non-ASCII, quoted, or whitespace paths are exact,
    and rename detection so both the old and the new path of a rename are reported.
    """
    files: Set[str] = set()
    rc, out = _run_git_bytes(
        wt_path, ["diff", "--name-status", "-M", "-z", "--no-ext-diff", base_commit]
    )
    if rc == 0:
        parts = _split_z(out)
        i = 0
        while i < len(parts):
            status = parts[i]
            if status[:1] in {"R", "C"} and i + 2 < len(parts):
                paths = [parts[i + 1], parts[i + 2]]
                i += 3
            elif i + 1 < len(parts):
                paths = [parts[i + 1]]
                i += 2
            else:
                break
            for p in paths:
                p = p.replace("\\", "/")
                if p and not p.startswith(".merge-lease/"):
                    files.add(p)
    rc2, out2 = _run_git_bytes(wt_path, ["ls-files", "--others", "--exclude-standard", "-z"])
    if rc2 == 0:
        for p in _split_z(out2):
            p = p.replace("\\", "/")
            if p and not p.startswith(".merge-lease/"):
                files.add(p)
    return sorted(files)


def _changed_js_symbols(rel_path: str, old_src: Optional[str], new_src: Optional[str]) -> Tuple[Set[str], bool]:
    """Symbol-level change detection for JS/TS using extracted declaration spans."""
    if old_src is None or new_src is None:
        return set(), True
    old_an = analyze_source(rel_path, old_src)
    new_an = analyze_source(rel_path, new_src)
    if not old_an.symbols and not new_an.symbols:
        return set(), old_src != new_src

    def spans(src: str, an: FileAnalysis) -> Tuple[Dict[str, str], str]:
        lines = src.splitlines(keepends=True)
        # Top-level symbols only (methods are covered by their class span).
        tops = sorted(
            (sym for sym in an.symbols.values() if "." not in sym.name),
            key=lambda x: x.line,
        )
        result: Dict[str, str] = {}
        covered: Set[int] = set()
        for idx, sym in enumerate(tops):
            start = max(1, sym.line)
            end = sym.end_line if sym.end_line and sym.end_line > sym.line else None
            if end is None:
                nxt = tops[idx + 1].line - 1 if idx + 1 < len(tops) else len(lines)
                end = max(start, nxt)
            end = min(end, len(lines))
            result[sym.name] = "".join(lines[start - 1 : end])
            covered.update(range(start, end + 1))
        rest = "".join(ln for n, ln in enumerate(lines, start=1) if n not in covered)
        return result, rest

    old_spans, old_rest = spans(old_src, old_an)
    new_spans, new_rest = spans(new_src, new_an)
    changed = {
        name for name in set(old_spans) | set(new_spans) if old_spans.get(name) != new_spans.get(name)
    }
    return changed, old_rest.strip() != new_rest.strip()


def _changed_generic_symbols(rel_path: str, old_src: Optional[str], new_src: Optional[str]) -> Tuple[Set[str], bool]:
    if old_src is None or new_src is None:
        return set(), True
    return _changed_js_symbols(rel_path, old_src, new_src)


def _changed_python_symbols(old_src: Optional[str], new_src: Optional[str]) -> Tuple[Set[str], bool]:
    """Return (changed_symbol_names, has_top_level_non_symbol_change)."""
    if old_src is None or new_src is None:
        return set(), True
    try:
        old_tree = ast.parse(old_src)
        new_tree = ast.parse(new_src)
    except SyntaxError:
        return set(), True

    def _index_nodes(tree: ast.Module) -> Tuple[Dict[str, str], List[str]]:
        syms: Dict[str, str] = {}
        other: List[str] = []
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                syms[stmt.name] = ast.dump(stmt, include_attributes=False)
            elif isinstance(stmt, ast.ClassDef):
                cls_other: List[str] = []
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        syms[f"{stmt.name}.{item.name}"] = ast.dump(
                            item, include_attributes=False
                        )
                    else:
                        cls_other.append(ast.dump(item, include_attributes=False))
                syms[stmt.name] = "|".join(
                    [ast.dump(b, include_attributes=False) for b in stmt.bases] + cls_other
                )
            else:
                other.append(ast.dump(stmt, include_attributes=False))
        return syms, other

    old_syms, old_other = _index_nodes(old_tree)
    new_syms, new_other = _index_nodes(new_tree)
    changed: Set[str] = set()
    for name in set(old_syms) | set(new_syms):
        if old_syms.get(name) != new_syms.get(name):
            changed.add(name)
    return changed, (old_other != new_other)


def _detect_changed_symbols(
    rel_path: str, old_src: Optional[str], new_src: Optional[str]
) -> Tuple[Set[str], bool]:
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        return _changed_python_symbols(old_src, new_src)
    if old_src == new_src:
        return set(), False
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return _changed_js_symbols(rel_path, old_src, new_src)
    from merge_lease.symbols import GENERIC_DECL_EXTS

    if ext in GENERIC_DECL_EXTS:
        return _changed_generic_symbols(rel_path, old_src, new_src)
    return set(), True


def _references_module_exports(graph: RepoGraph, consumer: str, provider: str) -> bool:
    """Return True if consumer references at least one exported symbol defined in provider."""
    prov_an = graph.files.get(provider)
    cons_an = graph.files.get(consumer)
    if prov_an is None or cons_an is None:
        return False
    exported_names = {
        s.name.split(".")[0] for s in prov_an.symbols.values() if s.exported
    }
    if not exported_names:
        return False
    return bool(exported_names & (cons_an.calls | cons_an.references))


def _are_direct_neighbors(graph: RepoGraph, f1: str, f2: str) -> bool:
    if f2 in graph.imports_out.get(f1, set()) or f1 in graph.imports_out.get(f2, set()):
        return True
    for init_file in graph.importers_in.get(f1, set()):
        if init_file.endswith("/__init__.py") or init_file == "__init__.py":
            if f2 in graph.importers_in.get(init_file, set()) and _references_module_exports(
                graph, f2, f1
            ):
                return True
    for init_file in graph.importers_in.get(f2, set()):
        if init_file.endswith("/__init__.py") or init_file == "__init__.py":
            if f1 in graph.importers_in.get(init_file, set()) and _references_module_exports(
                graph, f1, f2
            ):
                return True
    return False


def check_semantic_conflicts(
    repo_root: str | Path,
    worktree_paths: Optional[Sequence[str | Path]] = None,
    base_ref: Optional[str] = None,
    db_path: Optional[str | Path] = None,
    fail_on: str = "high",
    fencing_checks: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run MC001-MC005 pre-merge semantic conflict checks across git worktrees and leases."""
    root = resolve_coordination_root(Path(repo_root).resolve())
    discovered = discover_worktrees(root)
    main_head = discovered[0]["head"] if discovered else ""

    if worktree_paths:
        wt_list: List[Dict[str, Any]] = []
        for idx, p in enumerate(worktree_paths):
            rp = Path(p).resolve()
            rc_h, h_out, _ = _run_git(rp, ["rev-parse", "HEAD"])
            rc_b, b_out, _ = _run_git(rp, ["rev-parse", "--abbrev-ref", "HEAD"])
            branch_name = b_out.strip() if rc_b == 0 else ""
            head_sha = h_out.strip() if rc_h == 0 else ""
            if branch_name == "HEAD":
                branch_name = f"detached@{head_sha[:8] or 'unknown'}"
            wt_list.append(
                {
                    "path": str(rp),
                    "head": head_sha,
                    "branch": branch_name,
                    "is_main": idx == 0 and str(rp) == str(root),
                }
            )
    else:
        wt_list = discovered

    base_graph = build_repo_graph(root)

    wt_states: List[Dict[str, Any]] = []
    for wt in wt_list:
        wt_path = Path(wt["path"])
        base_commit = _get_worktree_base(wt_path, base_ref, main_head)
        mod_files = _get_modified_files(wt_path, base_commit)
        file_changes: Dict[str, Dict[str, Any]] = {}
        overrides: Dict[str, Optional[str]] = {}

        for rel in mod_files:
            old_src = _git_show_file(wt_path, base_commit, rel)
            full_path = wt_path / rel
            new_src: Optional[str] = None
            is_binary = False
            if full_path.exists() and full_path.is_file():
                new_src, is_binary = _read_worktree_file(full_path)
            overrides[rel] = new_src
            is_supported = Path(rel).suffix.lower() in SUPPORTED_EXTS
            old_an = analyze_source(rel, old_src) if (old_src is not None and is_supported) else None
            new_an = analyze_source(rel, new_src) if (new_src is not None and is_supported) else None
            changed_syms, has_top_level = _detect_changed_symbols(rel, old_src, new_src)
            file_changes[rel] = {
                "old_src": old_src,
                "new_src": new_src,
                "old_analysis": old_an,
                "new_analysis": new_an,
                "changed_symbols": changed_syms,
                "has_top_level_change": has_top_level,
            }

        wt_graph = clone_graph_with_overrides(base_graph, overrides) if overrides else base_graph
        wt_states.append(
            {
                "label": wt["branch"] or wt_path.name,
                "path": str(wt_path),
                "branch": wt["branch"],
                "base_commit": base_commit,
                "modified_files": mod_files,
                "file_changes": file_changes,
                "graph": wt_graph,
            }
        )

    findings: List[ConflictFinding] = []
    seen_finding_keys: Set[Tuple[str, str, str, Tuple[str, ...]]] = set()

    def _add_finding(f: ConflictFinding) -> None:
        key = (f.rule_id, f.file, f.symbol, tuple(sorted(f.worktrees)))
        if key not in seen_finding_keys:
            seen_finding_keys.add(key)
            findings.append(f)

    dirty_wts = [w for w in wt_states if w["modified_files"]]

    # MC001: Direct overlapping file/symbol edits across distinct worktrees
    for i in range(len(dirty_wts)):
        for j in range(i + 1, len(dirty_wts)):
            w1, w2 = dirty_wts[i], dirty_wts[j]
            shared_files = sorted(set(w1["modified_files"]) & set(w2["modified_files"]))
            for rel in shared_files:
                c1 = w1["file_changes"][rel]
                c2 = w2["file_changes"][rel]
                s1: Set[str] = c1["changed_symbols"]
                s2: Set[str] = c2["changed_symbols"]
                overlap_syms = sorted(s1 & s2)
                if overlap_syms or c1["has_top_level_change"] or c2["has_top_level_change"] or (not s1 or not s2):
                    sym_desc = ", ".join(overlap_syms) if overlap_syms else "*"
                    line_no = 1
                    if overlap_syms and c1["new_analysis"] and overlap_syms[0] in c1["new_analysis"].symbols:
                        line_no = c1["new_analysis"].symbols[overlap_syms[0]].line
                    _add_finding(
                        ConflictFinding(
                            rule_id="MC001",
                            severity="high",
                            file=rel,
                            line=line_no,
                            symbol=sym_desc,
                            worktrees=[w1["label"], w2["label"]],
                            message=(
                                f"Direct overlapping edit on {rel} (symbols: {sym_desc}) "
                                f"across worktrees '{w1['label']}' and '{w2['label']}'"
                            ),
                            details={
                                "worktree_a_symbols": sorted(s1),
                                "worktree_b_symbols": sorted(s2),
                            },
                        )
                    )

    # MC002 (Removed exported symbol) & MC003 (Breaking signature change)
    for w in dirty_wts:
        other_wts = [ow for ow in dirty_wts if ow["path"] != w["path"]]
        w_mod_set = set(w["modified_files"])

        for rel, ch in w["file_changes"].items():
            old_an: Optional[FileAnalysis] = ch["old_analysis"]
            new_an: Optional[FileAnalysis] = ch["new_analysis"]
            if old_an is None:
                continue

            for sym_name, old_sym in old_an.symbols.items():
                if not old_sym.exported:
                    continue

                def _collect_impacted_callers(target_sym: str) -> List[str]:
                    impacted: Set[str] = set()
                    for caller in find_symbol_callers(base_graph, rel, target_sym):
                        if caller not in w_mod_set:
                            impacted.add(caller)
                    for caller in find_symbol_callers(w["graph"], rel, target_sym):
                        if caller in w_mod_set and caller != rel:
                            impacted.add(caller)
                    for ow in other_wts:
                        for caller in find_symbol_callers(ow["graph"], rel, target_sym):
                            if caller in ow["modified_files"] or caller not in w_mod_set:
                                impacted.add(caller)
                    return sorted(impacted)

                new_sym = new_an.symbols.get(sym_name) if new_an is not None else None
                if new_sym is None or not new_sym.exported:
                    callers = _collect_impacted_callers(sym_name)
                    if callers:
                        _add_finding(
                            ConflictFinding(
                                rule_id="MC002",
                                severity="high",
                                file=rel,
                                line=old_sym.line,
                                symbol=sym_name,
                                worktrees=[w["label"]] + [ow["label"] for ow in other_wts if any(c in ow["modified_files"] for c in callers)],
                                callers=callers,
                                message=(
                                    f"Exported symbol '{sym_name}' removed/hidden in worktree "
                                    f"'{w['label']}' ({rel}) but still referenced by {len(callers)} "
                                    f"caller file(s): {', '.join(callers[:5])}"
                                ),
                                details={"old_signature": old_sym.signature_str()},
                            )
                        )
                    continue

                reasons = compare_signatures(old_sym, new_sym)
                if reasons:
                    callers = _collect_impacted_callers(sym_name)
                    if callers:
                        _add_finding(
                            ConflictFinding(
                                rule_id="MC003",
                                severity="high",
                                file=rel,
                                line=new_sym.line,
                                symbol=sym_name,
                                worktrees=[w["label"]] + [ow["label"] for ow in other_wts if any(c in ow["modified_files"] for c in callers)],
                                callers=callers,
                                message=(
                                    f"Breaking signature change on '{sym_name}' in worktree "
                                    f"'{w['label']}' ({rel}): {'; '.join(reasons)}. "
                                    f"Impacted callers ({len(callers)}): {', '.join(callers[:5])}"
                                ),
                                details={
                                    "old_signature": old_sym.signature_str(),
                                    "new_signature": new_sym.signature_str(),
                                    "reasons": reasons,
                                },
                            )
                        )

    # MC004: Blast-radius dependency overlap between distinct dirty worktrees
    for i in range(len(dirty_wts)):
        for j in range(i + 1, len(dirty_wts)):
            w1, w2 = dirty_wts[i], dirty_wts[j]
            for f1 in w1["modified_files"]:
                for f2 in w2["modified_files"]:
                    if f1 == f2:
                        continue
                    if (
                        _are_direct_neighbors(base_graph, f1, f2)
                        or _are_direct_neighbors(w1["graph"], f1, f2)
                        or _are_direct_neighbors(w2["graph"], f1, f2)
                    ):
                        _add_finding(
                            ConflictFinding(
                                rule_id="MC004",
                                severity="medium",
                                file=f1,
                                line=1,
                                symbol=f"{f1} <-> {f2}",
                                worktrees=[w1["label"], w2["label"]],
                                callers=[f2],
                                message=(
                                    f"Blast-radius dependency overlap: worktree '{w1['label']}' "
                                    f"edits {f1} while worktree '{w2['label']}' edits {f2} "
                                    f"(direct import edge)"
                                ),
                                details={"file_a": f1, "file_b": f2},
                            )
                        )

    # MC005: Stale/expired lease or fencing-token violations
    leases_snapshot: List[Dict[str, Any]] = []
    db_file = Path(db_path).resolve() if db_path is not None else (root / ".merge-lease/leases.db")
    if db_file.exists() or fencing_checks:
        store = LeaseStore(root, db_path=db_file)
        lease_data = store.list_leases(include_expired=True)
        leases_snapshot = lease_data["leases"]
        active_by_file: Dict[str, List[Dict[str, Any]]] = {}
        expired_by_wt_file: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for ls in leases_snapshot:
            if ls["status"] == "active":
                for f in ls["files"]:
                    active_by_file.setdefault(f, []).append(ls)
            elif ls["status"] == "expired":
                for f in ls["files"]:
                    expired_by_wt_file[(ls["worktree"], f)] = ls

        for w in dirty_wts:
            for rel in w["modified_files"]:
                exp = expired_by_wt_file.get((w["path"], rel))
                if exp is not None and not any(
                    a["worktree"] == w["path"] for a in active_by_file.get(rel, [])
                ):
                    _add_finding(
                        ConflictFinding(
                            rule_id="MC005",
                            severity="high",
                            file=rel,
                            line=1,
                            symbol=exp["lease_id"],
                            worktrees=[w["label"]],
                            message=(
                                f"Worktree '{w['label']}' has active edits on {rel} whose lease "
                                f"{exp['lease_id']} (agent {exp['agent_id']}, token {exp['fencing_token']}) "
                                f"expired without renewal"
                            ),
                            details={"expired_lease": exp},
                        )
                    )

        for chk in fencing_checks or []:
            res = store.verify_fencing_token(
                lease_id=str(chk.get("lease_id", "")),
                agent_id=str(chk.get("agent_id", "")),
                fencing_token=int(chk.get("fencing_token", -1)),
            )
            if not res.get("valid"):
                _add_finding(
                    ConflictFinding(
                        rule_id="MC005",
                        severity="high",
                        file=str(chk.get("file", ".")),
                        line=1,
                        symbol=str(chk.get("lease_id", "")),
                        message=(
                            f"Fencing token violation for lease {chk.get('lease_id')} "
                            f"(agent {chk.get('agent_id')}): {res.get('reason')}"
                        ),
                        details={"check": dict(chk), "verification": res},
                    )
                )

    for f in findings:
        if "remediation" not in f.details:
            f.details["remediation"] = REMEDIATION.get(f.rule_id, "")

    threshold = SEVERITY_ORDER.get(fail_on.lower(), 3)
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 1) >= threshold]
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "schema_version": "1.0",
        "repo_root": str(root),
        "status": "fail" if blocking else "pass",
        "fail_on": fail_on.lower(),
        "summary": {
            "worktrees_checked": len(wt_states),
            "dirty_worktrees": len(dirty_wts),
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "by_severity": counts,
        },
        "worktrees": [
            {
                "label": w["label"],
                "path": w["path"],
                "branch": w["branch"],
                "base_commit": w["base_commit"],
                "modified_files": w["modified_files"],
            }
            for w in wt_states
        ],
        "findings": [f.to_dict() for f in findings],
        "active_leases_count": sum(1 for x in leases_snapshot if x.get("status") == "active"),
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Render an idempotent PR/status Markdown summary."""
    bt = chr(96)
    status = report.get("status", "pass").upper()
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    badge = "PASS" if status == "PASS" else "BLOCKED"
    fail_on_val = report.get("fail_on", "high")
    lines: List[str] = [
        REPORT_MARKER,
        f"## MergeLease Pre-Merge Semantic Conflict Report — **{badge}**",
        "",
        f"- **Worktrees checked:** {summary.get('worktrees_checked', 0)} "
        f"(dirty: {summary.get('dirty_worktrees', 0)})",
        f"- **Findings:** {summary.get('total_findings', 0)} total "
        f"(high: {summary.get('by_severity', {}).get('high', 0)}, "
        f"medium: {summary.get('by_severity', {}).get('medium', 0)}, "
        f"low: {summary.get('by_severity', {}).get('low', 0)})",
        f"- **Gate threshold ({bt}--fail-on{bt}):** {bt}{fail_on_val}{bt} "
        f"({summary.get('blocking_findings', 0)} blocking)",
        "",
    ]
    if not findings:
        lines.append("No semantic conflicts or lease violations detected across active worktrees.")
    else:
        lines.append("| Rule | Severity | File | Symbol | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in findings:
            msg = str(f.get("message", "")).replace("|", "\\|").replace("\n", " ")
            rid = f.get("rule_id")
            sev = f.get("severity")
            fpath = f.get("file")
            sym = f.get("symbol") or "-"
            lines.append(
                f"| {bt}{rid}{bt} | {sev} | {bt}{fpath}{bt} | {bt}{sym}{bt} | {msg} |"
            )
    lines.append("")
    return "\n".join(lines)


def render_sarif_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Render a valid SARIF 2.1.0 document from a conflict report."""
    level_map = {"high": "error", "medium": "warning", "low": "note"}
    rules = []
    for rid, meta in RULE_DEFINITIONS.items():
        rules.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["help"]},
                "defaultConfiguration": {
                    "level": level_map.get(meta["severity"], "warning")
                },
            }
        )

    results = []
    for f in report.get("findings", []):
        uri = str(f.get("file", ".")).lstrip("./") or "."
        line = max(1, int(f.get("line", 1)))
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": level_map.get(str(f.get("severity", "medium")), "warning"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "properties": {
                    "symbol": f.get("symbol", ""),
                    "worktrees": f.get("worktrees", []),
                    "callers": f.get("callers", []),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MergeLease",
                        "version": "1.0.1",
                        "informationUri": "https://github.com/jmeitz-claw/merge-lease",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
