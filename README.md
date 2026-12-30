# MergeLease (merge-lease)

**MergeLease keeps parallel AI coding agents from editing the same code and finds conflicts that Git would merge without reporting.**

**MergeLease Lite** is the free edition, available here and on PyPI under the MIT License. **[MergeLease Pro](https://meitzcraft7.gumroad.com/l/kzzui)** adds the MCP server, the agent handoff bus, PR-comment Markdown and SARIF reports, and project scaffolding. MergeLease Pro is pay-what-you-want, starting at $9 (suggested $19), one-time.

Python 3.9 or newer. Uses only the Python standard library.

## Lite and Pro

| Feature | Lite (free, this repository) | Pro ([Gumroad](https://meitzcraft7.gumroad.com/l/kzzui)) |
| --- | --- | --- |
| Lease CLI: `claim`, `heartbeat`/`renew`, `release`, `force-release`, `reclaim`, `status`, `verify` | Yes | Yes |
| Symbol-level leases, fencing tokens, TTL reaping, path and symlink checks, fold key mode | Yes | Yes |
| `blast-radius` and `check-conflicts` (`MC001`–`MC005`) with terminal summary, `--json` and exit codes | Yes | Yes |
| `doctor` and `demo` | Yes | Yes |
| Pre-commit hook sample (`hooks/pre-commit.sample`) | Yes | Yes |
| MCP server (`merge-lease mcp`, `merge-lease-mcp`) with all coordination tools | Pro | Yes |
| Agent handoff bus (`handoff-publish`, `handoff-read`) | Pro | Yes |
| PR-comment Markdown and SARIF 2.1.0 reports (`check-conflicts --markdown`, `--sarif`) | Pro | Yes |
| `init` scaffolding: MCP configs, agent rules, GitHub Actions workflow | Pro | Yes |

If you run a Pro-only command or option, Lite prints a one-line note with the Pro link and exits with code 2. Lite and Pro use the same lease database format.

## Quick start

Run these commands in any folder. Requires Python 3.9 or newer.

```bash
pip install merge-lease
merge-lease demo
```

Runs a built-in demo with two agents: one overlapping edit is blocked, and a conflicting function change is found before merging. Requires Git.

![MergeLease terminal demo](assets/merge-lease-terminal-demo.gif)

## Install from GitHub

Alternatively, install from source:

```bash
git clone https://github.com/jmeitz-claw/merge-lease.git
cd merge-lease
pip install --no-deps .
```

You can also run `pip install --no-deps .` in the extracted Gumroad download.

## Benchmark at a glance

On 20 labeled parallel-agent scenarios built from pallets/click, MergeLease caught all 8 tested cross-worktree breakages that Git merged without reporting a conflict, with 0 false positives across 6 clean scenarios. The accuracy figures apply to this labeled test suite. See [BENCHMARK_OSS.md](BENCHMARK_OSS.md).

## How MergeLease works

MergeLease gives every agent an editor-agnostic coordination layer, driven from the command line in Lite:

1. **Atomic SQLite WAL Leasing (`claim_scope`, `heartbeat_lease`, `release_scope`, `list_leases`):**
   - `WAL` mode + explicit `BEGIN IMMEDIATE` transactions + monotonic `fencing_token` + automatic heartbeat TTL reaping so expired leases from crashed agents can be recovered.
   - Symbol-level locking (`file.py::ClassName.method`) lets two agents safely edit disjoint functions in the same file while blocking overlapping edits (`MC001`).
   - Strict path traversal and symlink escape rejection outside `repo_root`.
2. **AST Symbol & Import-Graph Blast Radius (`compute_blast_radius`):**
   - Python `ast` + deterministic pure-stdlib JS/TS (`.js/.jsx/.ts/.tsx/.mjs/.cjs`) extractor for exported functions, classes, methods, interfaces, types, full parameter signatures, and import/caller edges.
   - Warns immediately (`MC004`) when another active agent holds a direct import neighbor.
3. **Pre-Merge Semantic Conflict Detector (`check_semantic_conflicts`):**
   - Discovers active git worktrees (`git worktree list --porcelain`) and checks 5 high-precision rules before merge:
     - `MC001` (high): Direct overlapping file/symbol collision across worktrees or leases.
     - `MC002` (high): Removed or renamed exported symbol still imported/called in another worktree or repo callers.
     - `MC003` (high): Backward-incompatible function/method signature change (added required param, removed param, renamed/reordered param, removed `*args`/`**kwargs`) with active callers.
     - `MC004` (medium): Blast-radius dependency overlap between concurrent worktrees.
     - `MC005` (high): Stale/expired lease (crashed agent) or fencing-token violation.
   - Outputs structured JSON or a terminal summary. PR Markdown and SARIF 2.1.0 reports are part of Pro.
4. **Agent Handoff Bus (Pro):** compact structured handoff briefs are part of MergeLease Pro.
5. **60-Second Drop-In Setup (`merge-lease init`):**
   - Lite is driven from the command line, scripts and Git hooks. Pro adds `merge-lease init`, which scaffolds MCP configs, coordination rules and a GitHub Actions workflow.

## Install from the release wheel or set up a project

```bash
# Alternative installation, from the extracted Gumroad download:
pip install wheels/merge_lease-<version>-py3-none-any.whl

# In the Git repository you want agents to work on:
merge-lease doctor --repo .
```

## CLI Subcommands (`merge-lease`)

| Subcommand | Description |
| --- | --- |
| `claim` | Atomically claim a file/symbol scope lease with fencing token & blast-radius check |
| `heartbeat` / `renew` | Extend an active lease TTL (never shortens it) and verify fencing token |
| `release` | Release an active lease |
| `force-release` | Operator override: release a lease held by a crashed/abandoned agent (`--by`, `--reason`) |
| `reclaim` | Take over an expired lease's scope with a new fencing token (`--force` for a still-active lease whose agent crashed) |
| `doctor` | Check Python, git, coordination root, lease DB/WAL, expiring leases, and gitignore |
| `status` | List active (or all) leases after reaping expired ones |
| `blast-radius` | Compute Python AST / JS-TS direct & transitive importers and symbol callers |
| `check-conflicts` | Run `MC001`–`MC005` across git worktrees (terminal summary or `--json`) |
| `demo` | Run self-contained 2-agent git worktree demo |

Exit codes: `0` clean/granted, `1` conflict/blocked, `2` CLI/config/input error.

## Audit Hardening (skeptical-developer review)

- **Crashed agents:** expired leases are reaped automatically inside the same `BEGIN IMMEDIATE` transaction as every claim. If a crashed agent still holds an unexpired lease, a human or CI can run `merge-lease force-release --lease-id <id> --by <operator>` or `merge-lease reclaim --lease-id <id> --agent <new> --force`; the old fencing token then fails verification (`MC005`). Agents on long tasks call `heartbeat`/`renew`, which never shortens the remaining TTL. Retrying a claim you already hold renews it instead of creating a duplicate lease.
- **One lease DB per repository:** `--repo` may point at a subdirectory or a linked worktree; leases are stored in the main working tree's `.merge-lease/leases.db`, so agents in different worktrees see each other's leases.
- **Worktree edge cases:** renames report both old and new paths, binary and non-UTF-8 files no longer crash the check, non-ASCII paths are read NUL-delimited, and detached HEADs get distinct labels.
- **Languages:** Python (constants, type aliases, guarded definitions, nested classes), JS/TS (arrows with or without parentheses, generators, enums, consts, class methods, interfaces/types, re-exports) with per-symbol change detection so disjoint edits in one file do not raise `MC001`, plus best-effort declarations for Go, Rust, Java, Ruby and similar languages.
- **Actionable conflicts:** a denied claim names the holder, lease, fencing token, overlapping symbols, when the lease expires, and a remediation.
- **Onboarding:** `merge-lease doctor` verifies the setup; add `.merge-lease/` to `.gitignore` so the lease database is not committed.

## Real-World OSS Benchmark

Benchmarked on **`pallets/click`** (`fb0a8e1`, 145 source files, real `git worktree` checkouts) across 20 labeled multi-agent scenarios:
- **Clean parallel worktrees (6/6):** **0.0% false positives**
- **Semantic conflicts & lease violations (14/14):** **1.0000 Precision, 1.0000 Recall, 1.0000 F1** (20/20 exact rule matches, 20/20 valid SARIF 2.1.0) (SARIF output is part of Pro)
- **Silent `git merge` breakages caught pre-merge:** **8/8 (100%)** — cases where `git merge-tree` cleanly auto-merged textually while silently breaking callers
- **SQLite WAL 16-process OS contention stress test:** 80 concurrent claims (5 rounds × 16 processes), **0 errors**, strictly 1 winner/round, `1.58 ms` p50 / `8.74 ms` p95 claim latency
- **Handoff token efficiency (Pro):** `143` tokens vs `57,215` raw changed-file tokens (**99.75% reduction**)

See [BENCHMARK_OSS.md](BENCHMARK_OSS.md) for full reproducible methodology and per-scenario results.

## Related tools

| Tool | What it does |
| --- | --- |
| [Agent CI Suite v2](https://github.com/jmeitz-claw/agent-ci) | Run MCP tool, replay, and loop checks together on each pull request. [Store page](https://meitzcraft7.gumroad.com/l/fbftpk). |
| [EvalDiff](https://github.com/jmeitz-claw/eval-diff) | Compare agent behavior before and after a model or prompt change. [Store page](https://meitzcraft7.gumroad.com/l/sazloi). |
| [Local-First Hypothesis Swarm](https://github.com/jmeitz-claw/hypothesis-swarm-obsidian) | Research ideas locally and save ranked evidence for Obsidian. [Store page](https://meitzcraft7.gumroad.com/l/zsbrgn). |

<details>
<summary>More tools from the same developer</summary>

- [PerfBisect](https://github.com/jmeitz-claw/perf-bisect): Find the commit that made code slower. [Store page](https://meitzcraft7.gumroad.com/l/twbzdv).
- [MCPLock](https://github.com/jmeitz-claw/mcp-lock): Detect changed or suspicious tools used by AI agents. [Store page](https://meitzcraft7.gumroad.com/l/mjtrsw).
- [LoopLedger](https://github.com/jmeitz-claw/loop-ledger): Find repeated work and wasted tokens in agent runs. [Store page](https://meitzcraft7.gumroad.com/l/kjlksu).
- [TraceReplay](https://github.com/jmeitz-claw/trace-replay): Replay recorded agent runs offline and compare behavior. [Store page](https://meitzcraft7.gumroad.com/l/pqxldu).
- [SpliceLab](https://github.com/jmeitz-claw/splice-lab): Merge model weights, layers, and LoRA adapters offline. [Store page](https://meitzcraft7.gumroad.com/l/sxjmqq).
- [ToolGate](https://github.com/jmeitz-claw/tool-gate): Enforce permissions, spending limits, and secret redaction during tool calls. [Store page](https://meitzcraft7.gumroad.com/l/dgshdi).
- [ContextShield](https://github.com/jmeitz-claw/context-shield): Remove hidden instructions and secrets from text before an agent reads it. [Store page](https://meitzcraft7.gumroad.com/l/ykcrdj).

</details>

## License

MIT License. You may use, modify, and redistribute MergeLease under the MIT terms in [LICENSE](LICENSE).
