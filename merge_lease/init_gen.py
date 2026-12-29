"""60-second drop-in setup generator for Cursor, Claude Code, Codex, and GitHub Actions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List


def _cursor_mcp_config() -> str:
    cfg = {
        "mcpServers": {
            "merge-lease": {
                "command": "merge-lease-mcp",
                "args": ["--repo", "."],
            }
        }
    }
    return json.dumps(cfg, indent=2) + "\n"


def _claude_mcp_config() -> str:
    cfg = {
        "mcpServers": {
            "merge-lease": {
                "command": "merge-lease-mcp",
                "args": ["--repo", "."],
                "env": {},
            }
        }
    }
    return json.dumps(cfg, indent=2) + "\n"


def _cursor_rule_mdc() -> str:
    return (
        "---\n"
        "description: Multi-agent coordination protocol via MergeLease MCP server\n"
        'globs: ["**/*"]\n'
        "alwaysApply: true\n"
        "---\n\n"
        "# MergeLease Multi-Agent Coordination Protocol\n\n"
        "Before editing any file in this repository:\n"
        "1. Call claim_scope with your agent_id, target files, and specific symbols (if editing a function/class), plus a short intent.\n"
        "2. If granted is false, do NOT edit the conflicting file/symbol — pick a disjoint task or call read_handoff to coordinate.\n"
        "3. If blast_radius_warnings is non-empty, avoid breaking exported signatures in the leased files without coordinating.\n"
        "4. For tasks longer than 10 minutes, call heartbeat_lease with your lease_id and fencing_token.\n"
        "5. Before committing or merging, call check_semantic_conflicts to catch removed symbols (MC002) or breaking signature changes (MC003) across worktrees.\n"
        "6. When done, call publish_handoff with a compact summary, changed symbols, verification evidence, and next actions, then call release_scope.\n"
    )


def _claude_md() -> str:
    return (
        "# MergeLease Coordination Rules (Claude Code)\n\n"
        "This repository uses **MergeLease** (merge-lease-mcp) to coordinate parallel AI coding agents across git worktrees.\n\n"
        "## Required Workflow\n"
        "1. **Claim before editing:** Call claim_scope(agent_id, files, symbols, intent, ttl_sec=900). Never edit a file/symbol held by another active agent.\n"
        "2. **Respect blast radius:** Inspect blast_radius and blast_radius_warnings returned by claim_scope before changing exported function or method signatures.\n"
        "3. **Pre-merge semantic check:** Run check_semantic_conflicts before opening a PR or merging worktrees.\n"
        "4. **Compact handoff & release:** Call publish_handoff(...) so downstream agents inherit state in ~200 tokens, then call release_scope(lease_id, agent_id, fencing_token).\n"
    )


def _codex_prompt() -> str:
    return (
        "You are operating in a multi-agent repository coordinated by MergeLease.\n"
        "Before editing any source file, call the MergeLease MCP tool claim_scope (or run merge-lease claim).\n"
        "Check blast_radius_warnings before modifying exported signatures.\n"
        "Before finishing, run check_semantic_conflicts, publish a compact publish_handoff record, and release your lease with release_scope.\n"
    )


def _ci_workflow_yml() -> str:
    return (
        "name: MergeLease Semantic Conflict Check\n\n"
        "on:\n"
        "  pull_request:\n"
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  security-events: write\n\n"
        "jobs:\n"
        "  merge-lease:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Checkout repository\n"
        "        uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n\n"
        "      - name: Set up Python\n"
        "        uses: actions/setup-python@v5\n"
        "        with:\n"
        '          python-version: "3.12"\n\n'
        "      - name: Install MergeLease\n"
        "        # Planned switch after our PyPI release: pip install merge-lease\n"
        "        run: pip install \"git+https://github.com/jmeitz-claw/merge-lease@v1.0.0\"\n\n"
        "      - name: Run pre-merge semantic conflict check\n"
        "        run: |\n"
        "          merge-lease check-conflicts \\\n"
        "            --repo . \\\n"
        "            --base \"origin/${{ github.base_ref || 'main' }}\" \\\n"
        "            --fail-on high \\\n"
        "            --markdown merge-lease-report.md \\\n"
        "            --sarif merge-lease.sarif\n\n"
        "      - name: Upload SARIF report\n"
        "        if: always()\n"
        "        uses: github/codeql-action/upload-sarif@v3\n"
        "        with:\n"
        "          sarif_file: merge-lease.sarif\n"
    )


def scaffold_init_files(repo_root: str | Path, force: bool = False) -> Dict[str, Any]:
    """Write drop-in MCP configs, agent rules, and fork-safe CI template."""
    root = Path(repo_root).resolve()
    templates: Dict[str, str] = {
        "mcp-configs/cursor.mcp.json": _cursor_mcp_config(),
        "mcp-configs/claude-code.mcp.json": _claude_mcp_config(),
        ".cursor/rules/merge-lease.mdc": _cursor_rule_mdc(),
        "CLAUDE_MERGE_LEASE.md": _claude_md(),
        "CODEX_PROMPT.md": _codex_prompt(),
        "ci-templates/merge-lease.yml": _ci_workflow_yml(),
        ".merge-lease/.gitignore": "# MergeLease runtime state (SQLite WAL lease DB) stays local\n*\n!.gitignore\n",
    }
    created: List[str] = []
    skipped: List[str] = []
    for rel, content in templates.items():
        target = root / rel
        if target.exists() and not force:
            skipped.append(rel)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        created.append(rel)
    return {
        "repo_root": str(root),
        "created": created,
        "skipped": skipped,
    }
