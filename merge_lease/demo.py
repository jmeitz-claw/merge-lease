"""Zero-config self-contained MergeLease multi-agent demo."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict

from merge_lease.conflicts import check_semantic_conflicts
from merge_lease.handoff import publish_handoff, read_handoff
from merge_lease.store import LeaseStore


def _git(cwd: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")


def run_demo() -> Dict[str, Any]:
    """Run an end-to-end 2-agent git worktree coordination demo in a temp directory."""
    tmp = Path(tempfile.mkdtemp(prefix="merge-lease-demo-"))
    try:
        repo = tmp / "repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "MergeLease Demo")
        _git(repo, "config", "user.email", "demo@merge-lease.local")

        (repo / "pricing.py").write_text(
            "def calculate_total(subtotal: float, tax_rate: float = 0.08) -> float:\n"
            "    return round(subtotal * (1.0 + tax_rate), 2)\n\n"
            "def format_currency(amount: float) -> str:\n"
            "    return f'${amount:.2f}'\n",
            encoding="utf-8",
        )
        (repo / "checkout.py").write_text(
            "from pricing import calculate_total, format_currency\n\n"
            "def build_receipt(subtotal: float) -> str:\n"
            "    total = calculate_total(subtotal)\n"
            "    return f'Total: {format_currency(total)}'\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial commit")

        wt_a = tmp / "wt-agent-a"
        wt_b = tmp / "wt-agent-b"
        _git(repo, "worktree", "add", "-b", "agent-a/pricing", str(wt_a))
        _git(repo, "worktree", "add", "-b", "agent-b/checkout", str(wt_b))

        store = LeaseStore(repo)

        # 1. Agent A claims pricing.py::calculate_total
        claim_a = store.claim_scope(
            agent_id="claude-code-a",
            files=["pricing.py"],
            symbols=["pricing.py::calculate_total"],
            intent="Add multi-currency support to calculate_total",
            worktree=str(wt_a),
        )

        # 2. Agent B attempts overlapping claim on pricing.py -> blocked (MC001)
        claim_b_blocked = store.claim_scope(
            agent_id="cursor-agent-b",
            files=["pricing.py"],
            symbols=["pricing.py::calculate_total"],
            intent="Refactor tax calculation",
            worktree=str(wt_b),
        )

        # 3. Agent B claims checkout.py instead -> granted with MC004 blast-radius warning
        claim_b_ok = store.claim_scope(
            agent_id="cursor-agent-b",
            files=["checkout.py"],
            intent="Add item count to receipt",
            worktree=str(wt_b),
        )

        # 4. Agent A introduces a breaking signature change in wt_a while Agent B calls it in wt_b
        (wt_a / "pricing.py").write_text(
            "def calculate_total(subtotal: float, currency: str, tax_rate: float = 0.08) -> float:\n"
            "    return round(subtotal * (1.0 + tax_rate), 2)\n\n"
            "def format_currency(amount: float) -> str:\n"
            "    return f'${amount:.2f}'\n",
            encoding="utf-8",
        )
        (wt_b / "checkout.py").write_text(
            "from pricing import calculate_total, format_currency\n\n"
            "def build_receipt(subtotal: float, items: int = 1) -> str:\n"
            "    total = calculate_total(subtotal)\n"
            "    return f'{items} item(s) - Total: {format_currency(total)}'\n",
            encoding="utf-8",
        )

        conflict_report = check_semantic_conflicts(
            repo_root=repo,
            worktree_paths=[wt_a, wt_b],
            base_ref="main",
            fail_on="high",
        )

        # 5. Agent A publishes compact handoff -> Agent B reads it
        pub = publish_handoff(
            repo_root=repo,
            from_agent="claude-code-a",
            to_agent="cursor-agent-b",
            summary="Added required currency param to calculate_total; update checkout.py caller.",
            changed_files=["pricing.py"],
            changed_symbols=["pricing.py::calculate_total"],
            open_assumptions=["Default currency in checkout should be USD"],
            verification_evidence=["AST conflict check flagged MC003 on checkout.py"],
            next_actions=["Pass currency='USD' in build_receipt()"],
        )
        got = read_handoff(repo_root=repo, to_agent="cursor-agent-b", limit=1)

        # Release leases cleanly
        store.release_scope(claim_a["lease"]["lease_id"], "claude-code-a")
        store.release_scope(claim_b_ok["lease"]["lease_id"], "cursor-agent-b")

        return {
            "demo_status": "ok",
            "step_1_claim_a_granted": claim_a["granted"],
            "step_1_fencing_token": claim_a["fencing_token"],
            "step_2_overlapping_claim_b_granted": claim_b_blocked["granted"],
            "step_2_conflict_rules": [c["rule_id"] for c in claim_b_blocked["conflicts"]],
            "step_3_neighbor_claim_b_granted": claim_b_ok["granted"],
            "step_3_blast_radius_warnings": [
                w["rule_id"] for w in claim_b_ok["blast_radius_warnings"]
            ],
            "step_4_pre_merge_status": conflict_report["status"],
            "step_4_detected_rules": sorted(
                {f["rule_id"] for f in conflict_report["findings"]}
            ),
            "step_4_findings_count": len(conflict_report["findings"]),
            "step_5_handoff_id": pub["handoff"]["handoff_id"],
            "step_5_handoff_tokens": pub["estimated_tokens"],
            "step_5_handoff_read_count": got["count"],
            "step_5_compact_preview": pub["compact_text"],
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
