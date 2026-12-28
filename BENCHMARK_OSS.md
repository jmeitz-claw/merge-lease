# MergeLease v1.0.0 — Real-World OSS Parallel-Agent Benchmark

Re-run after the skeptical-developer audit hardening (rename tracking, binary-safe git reads, JS/TS per-symbol diffs, shared coordination root). Accuracy is unchanged: 0 clean false positives, F1 1.0000, 20/20 exact rules, 8/8 silent git-merge breakages caught. Latency differences are within run-to-run variance on a shared machine.

## Target Repository
- **Repository:** `pallets/click` (commit `fb0a8e1`)
- **Indexed source files:** 145 Python files
- **Full repo AST & import-graph build time:** `420.09 ms`
- **Blast-radius query (`src/click/core.py::Command.parse_args`):** `0.37 ms` (`111` impacted files)
- **Benchmark harness:** The benchmark was run with a local harness (`run_benchmark.py`), which is not included in this release.

## Summary Results

| Metric | Result |
| --- | --- |
| Labeled parallel-agent worktree scenarios | **20** (6 clean, 14 conflict/lease-violation) |
| Clean parallel worktrees false-positive rate | **0.0%** (0 / 6) |
| Conflict detection Precision | **1.0000** (14 TP, 0 FP) |
| Conflict detection Recall | **1.0000** (14 TP, 0 FN) |
| Conflict detection F1 | **1.0000** |
| Exact rule matches (`MC001`–`MC005`) | **20 / 20** |
| Valid SARIF 2.1.0 outputs | **20 / 20** |
| Silent `git merge` breakages caught pre-merge | **8 / 8 (100%)** |
| Mean / p95 `check_semantic_conflicts` latency | **581.34 ms / 777.42 ms** |

## Silent `git merge` Breakages Caught Pre-Merge

For all 8 cross-worktree `MC002` (removed/renamed exported symbol) and `MC003` (breaking function/method signature change) scenarios, we committed both worktrees and ran `git merge-tree --write-tree <wt_a> <wt_b>`. **Every single one (8/8) cleanly auto-merged in git with exit code 0** — meaning standard git workflows would silently ship broken callers to `main`. MergeLease caught **8/8** before merge.

## Per-Scenario Breakdown

| Scenario | Expected | Actual | Expected Rule | Detected Rules | `git merge-tree` Auto-Merged? | Latency (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| `clean_01_disjoint_modules` | pass | pass | NONE | NONE | — | 433.50 |
| `clean_02_disjoint_symbols_same_file` | pass | pass | NONE | NONE | — | 489.79 |
| `clean_03_optional_param_addition` | pass | pass | NONE | NONE | — | 525.05 |
| `clean_04_unrelated_reexport_modules` | pass | pass | NONE | NONE | — | 492.01 |
| `clean_05_private_helper_addition` | pass | pass | NONE | NONE | — | 471.01 |
| `clean_06_three_agent_parallel_clean` | pass | pass | NONE | NONE | — | 566.44 |
| `conflict_01_mc001_same_function` | fail | fail | MC001 | MC001 | — | 484.85 |
| `conflict_02_mc001_same_class_method` | fail | fail | MC001 | MC001 | — | 895.99 |
| `conflict_03_mc001_modify_vs_delete` | fail | fail | MC001 | MC001, MC002 | — | 488.19 |
| `conflict_04_mc002_removed_echo` | fail | fail | MC002 | MC002, MC004 | **Yes (silent break)** | 585.80 |
| `conflict_05_mc002_renamed_style` | fail | fail | MC002 | MC002 | **Yes (silent break)** | 473.07 |
| `conflict_06_mc002_removed_write_dl` | fail | fail | MC002 | MC002, MC004 | **Yes (silent break)** | 697.05 |
| `conflict_07_mc003_added_req_param_echo` | fail | fail | MC003 | MC003, MC004 | **Yes (silent break)** | 571.30 |
| `conflict_08_mc003_removed_param_style` | fail | fail | MC003 | MC003 | **Yes (silent break)** | 526.61 |
| `conflict_09_mc003_renamed_param_format_filename` | fail | fail | MC003 | MC003, MC004 | **Yes (silent break)** | 708.25 |
| `conflict_10_mc003_added_req_param_prompt` | fail | fail | MC003 | MC003, MC004 | **Yes (silent break)** | 762.99 |
| `conflict_11_mc003_command_parse_args` | fail | fail | MC003 | MC003, MC004 | **Yes (silent break)** | 739.21 |
| `conflict_12_mc004_blast_radius_overlap` | fail | fail | MC004 | MC004 | — | 777.42 |
| `conflict_13_mc005_crashed_agent_expired_lease` | fail | fail | MC005 | MC005 | — | 517.98 |
| `conflict_14_mc005_stale_fencing_token` | fail | fail | MC005 | MC005 | — | 420.36 |

## Multi-Process SQLite WAL Contention Stress Benchmark

- **Workload:** 5 rounds × 16 real OS subprocesses racing simultaneously to claim the same file against a single SQLite WAL database (**80 concurrent claims**).
- **Database errors / lock failures:** **0**
- **Winners per round:** `[1, 1, 1, 1, 1]` (strict mutual exclusion)
- **Fencing tokens issued:** `[1, 2, 3, 4, 5]` (strictly monotonic)
- **Claim latency:** **`1.58 ms` p50**, **`8.74 ms` p95**

## Compact Handoff Token-Efficiency Benchmark

- **Changed files:** `src/click/core.py`, `src/click/termui.py`, `src/click/utils.py`
- **Raw changed-file context:** `57,215` estimated tokens
- **MergeLease compact structured handoff:** `143` estimated tokens
- **Token reduction:** **`99.75%`**
