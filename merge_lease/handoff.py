"""Compact structured multi-agent handoff bus backed by SQLite WAL."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from merge_lease.store import LeaseStore


def estimate_tokens(text: str) -> int:
    """Deterministic lightweight token estimate (~4 chars per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def format_compact_handoff(record: Dict[str, Any]) -> str:
    """Format a handoff record into a tight ~150-350 token brief for the next agent."""
    lines: List[str] = [
        f"HANDOFF {record['handoff_id']} | {record['from_agent']} -> {record['to_agent']}",
        f"SUMMARY: {record['summary']}",
    ]
    if record.get("changed_files"):
        lines.append("FILES: " + ", ".join(record["changed_files"]))
    if record.get("changed_symbols"):
        lines.append("SYMBOLS: " + ", ".join(record["changed_symbols"]))
    if record.get("open_assumptions"):
        lines.append("ASSUMPTIONS:")
        for item in record["open_assumptions"]:
            lines.append(f"  - {item}")
    if record.get("verification_evidence"):
        lines.append("VERIFIED:")
        for item in record["verification_evidence"]:
            lines.append(f"  - {item}")
    if record.get("next_actions"):
        lines.append("NEXT:")
        for item in record["next_actions"]:
            lines.append(f"  - {item}")
    return "\n".join(lines)


def publish_handoff(
    repo_root: str | Path,
    from_agent: str,
    to_agent: str,
    summary: str,
    changed_files: Sequence[str] = (),
    changed_symbols: Sequence[str] = (),
    open_assumptions: Sequence[str] = (),
    verification_evidence: Sequence[str] = (),
    next_actions: Sequence[str] = (),
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Persist a structured handoff and return the record + compact wire brief."""
    if not from_agent or not from_agent.strip():
        raise ValueError("from_agent must be non-empty")
    if not to_agent or not to_agent.strip():
        raise ValueError("to_agent must be non-empty")
    if not summary or not summary.strip():
        raise ValueError("summary must be non-empty")

    store = LeaseStore(repo_root, db_path=db_path)
    rec = store.insert_handoff(
        from_agent=from_agent,
        to_agent=to_agent,
        summary=summary,
        changed_files=changed_files,
        changed_symbols=changed_symbols,
        open_assumptions=open_assumptions,
        verification_evidence=verification_evidence,
        next_actions=next_actions,
    )
    compact = format_compact_handoff(rec)
    return {
        "handoff": rec,
        "compact_text": compact,
        "estimated_tokens": estimate_tokens(compact),
    }


def read_handoff(
    repo_root: str | Path,
    handoff_id: Optional[str] = None,
    to_agent: Optional[str] = None,
    limit: int = 5,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Read latest or targeted handoff(s) with compact formatted briefs."""
    store = LeaseStore(repo_root, db_path=db_path)
    records = store.query_handoffs(handoff_id=handoff_id, to_agent=to_agent, limit=limit)
    items: List[Dict[str, Any]] = []
    for rec in records:
        compact = format_compact_handoff(rec)
        items.append(
            {
                "handoff": rec,
                "compact_text": compact,
                "estimated_tokens": estimate_tokens(compact),
            }
        )
    return {
        "count": len(items),
        "handoffs": items,
    }
