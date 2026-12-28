"""Environment and coordination health checks for merge-lease doctor."""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from merge_lease import __version__
from merge_lease.store import LeaseStore, resolve_coordination_root


def _check(name: str, status: str, detail: str, fix: str = "") -> Dict[str, str]:
    item = {"check": name, "status": status, "detail": detail}
    if fix:
        item["fix"] = fix
    return item


def run_doctor(repo: str | Path = ".", db_path: Optional[str | Path] = None) -> Dict[str, Any]:
    checks: List[Dict[str, str]] = []

    py_ok = sys.version_info >= (3, 9)
    checks.append(
        _check(
            "python_version",
            "ok" if py_ok else "fail",
            f"Python {sys.version.split()[0]}",
            "" if py_ok else "MergeLease requires Python 3.9 or newer.",
        )
    )

    git_bin = shutil.which("git")
    if git_bin:
        proc = subprocess.run(["git", "--version"], capture_output=True, check=False)
        checks.append(_check("git", "ok", proc.stdout.decode("utf-8", "replace").strip()))
    else:
        checks.append(
            _check("git", "fail", "git executable not found on PATH", "Install git; worktree discovery needs it.")
        )

    requested = Path(repo).resolve()
    root = resolve_coordination_root(requested)
    if git_bin:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(requested if requested.is_dir() else requested.parent),
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            detail = f"coordination root {root}"
            if requested != root:
                detail += f" (resolved from {requested})"
            checks.append(_check("repo_root", "ok", detail))
            wt = subprocess.run(
                ["git", "worktree", "list", "--porcelain"],
                cwd=str(root),
                capture_output=True,
                check=False,
            )
            count = sum(
                1 for ln in wt.stdout.decode("utf-8", "replace").splitlines() if ln.startswith("worktree ")
            )
            checks.append(_check("git_worktrees", "ok", f"{count} worktree(s) registered"))
        else:
            checks.append(
                _check(
                    "repo_root",
                    "warn",
                    f"{requested} is not inside a git repository; leases still work, but check-conflicts cannot compare worktrees",
                    "Run inside a git repository or pass --repo <path>.",
                )
            )

    try:
        store = LeaseStore(root, db_path=db_path)
        conn = sqlite3.connect(str(store.db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            conn.close()
        checks.append(
            _check(
                "lease_database",
                "ok" if str(mode).lower() == "wal" else "warn",
                f"{store.db_path} (journal_mode={mode})",
            )
        )
        data = store.list_leases(include_expired=True)
        active = [x for x in data["leases"] if x["status"] == "active"]
        stale = [x for x in active if x.get("expires_in_sec", 1) < 60]
        checks.append(
            _check(
                "active_leases",
                "warn" if stale else "ok",
                f"{len(active)} active lease(s)"
                + (
                    "; expiring within 60s: "
                    + ", ".join(f"{x['lease_id']} ({x['agent_id']})" for x in stale)
                    if stale
                    else ""
                ),
                "Agents should call heartbeat_lease before the TTL runs out." if stale else "",
            )
        )
        ignore = store.db_path.parent / ".gitignore"
        tracked = False
        if git_bin:
            ls = subprocess.run(
                ["git", "ls-files", "--", ".merge-lease"],
                cwd=str(root),
                capture_output=True,
                check=False,
            )
            tracked = bool(ls.stdout.strip())
        ignored = False
        if git_bin:
            ci = subprocess.run(
                ["git", "check-ignore", "-q", str(store.db_path)],
                cwd=str(root),
                capture_output=True,
                check=False,
            )
            ignored = ci.returncode == 0
        if tracked:
            checks.append(
                _check(
                    "lease_db_ignored",
                    "warn",
                    ".merge-lease files are tracked by git",
                    "Run 'git rm -r --cached .merge-lease' and add .merge-lease/ to .gitignore.",
                )
            )
        elif ignored or ignore.exists():
            checks.append(_check("lease_db_ignored", "ok", "lease database is excluded from git"))
        else:
            checks.append(
                _check(
                    "lease_db_ignored",
                    "warn",
                    "lease database is not ignored by git",
                    "Run 'merge-lease init' (writes .merge-lease/.gitignore) or add .merge-lease/ to .gitignore.",
                )
            )
    except (OSError, sqlite3.Error) as exc:
        checks.append(_check("lease_database", "fail", f"cannot open lease database: {exc}"))

    mcp_bin = shutil.which("merge-lease-mcp")
    if not mcp_bin:
        sibling = Path(sys.prefix) / ("Scripts" if sys.platform == "win32" else "bin") / "merge-lease-mcp"
        if sibling.exists():
            mcp_bin = str(sibling)
    checks.append(
        _check(
            "mcp_entrypoint",
            "ok" if mcp_bin else "warn",
            mcp_bin or "merge-lease-mcp not on PATH (python -m merge_lease.mcp_server still works)",
            "" if mcp_bin else "Install the wheel so the merge-lease-mcp console script is on PATH.",
        )
    )

    status = "ok"
    if any(c["status"] == "fail" for c in checks):
        status = "fail"
    elif any(c["status"] == "warn" for c in checks):
        status = "warn"
    return {
        "tool": "merge-lease",
        "version": __version__,
        "status": status,
        "repo_root": str(root),
        "checks": checks,
    }
