# Changelog

## [1.1.0] - 2026-12-30

### Changed
- **Lite edition.** From 1.1.0 the free release is MergeLease Lite. It keeps the lease CLI (`claim`, `heartbeat`/`renew`, `release`, `force-release`, `reclaim`, `status`, `verify`), `blast-radius`, `check-conflicts` with a terminal summary or `--json`, `doctor`, `demo` and the pre-commit hook sample.
- **Moved to MergeLease Pro:** the MCP server (`mcp`, `merge-lease-mcp`), the handoff bus (`handoff-publish`, `handoff-read`), PR-comment Markdown and SARIF output (`check-conflicts --markdown/--sarif`), and `init` scaffolding. These names now print a one-line note with the Pro link and exit 2.
- `check-conflicts` without `--json` prints a plain terminal summary instead of the PR Markdown report.
- `demo` no longer runs the handoff step. `doctor` no longer checks for the `merge-lease-mcp` entry point.
- Versions up to 1.0.2 remain available unchanged on PyPI and GitHub.

## [1.0.2] - 2026-12-30

### Fixed
- **Startup race in the high-water check (hotfix).** When many processes opened a new store at the same moment, the startup tamper check copied the DB file and its WAL separately. If another process closed its connection and checkpointed between the two copies, the copy paired an old main file with a reset WAL, so the DB counter read back stale (for example 0 while the marker said 1) and the process refused to start with `StoreEmptiedError`. This reproduced reliably on macOS with Python 3.9. The check now reads the DB counter through SQLite in one read transaction, so it always sees a consistent snapshot. If the counter still looks behind, the check re-reads the DB, marker and git ref while holding the write lock before failing closed, and a DB that another writer is still initializing is not treated as emptied. Tamper detection is unchanged: deleting the DB plus the marker still fails closed with exit 2. Added `tests/test_hotfix_startup_race.py`, which forces the interleaving deterministically.

### Fixed
- **NaN, infinite and oversized TTLs.** `claim --ttl nan` failed with a SQLite NOT NULL error, and `--ttl inf` (or a value that overflows to infinity) granted a lease that never expired, so a crashed holder blocked the scope forever. `claim`, `reclaim`, `heartbeat`/`renew` and the matching MCP tools now reject non-finite TTLs and TTLs over 7 days with a clear error (exit 2). Finite TTLs up to 7 days are unchanged.

### Added
- **Filesystem-aware lease keys (round 1).** `--key-mode auto|exact|fold` (also `MERGE_LEASE_KEY_MODE` or `key_mode` in `.merge-lease/config.json`). `auto` probes the store directory with temp files; `fold` compares paths by NFC normalization and case folding, so `a/B.py` and `a/b.py`, and NFC and NFD spellings, conflict. Existing leases are never rewritten; `status` in fold mode reports active leases that collide only under folding instead of merging them.
- **Fencing verification (round 1).** `merge-lease verify --token N <paths>` exits 1 when an active lease with a newer fencing token overlaps the paths. A sample hook is in `hooks/pre-commit.sample`.
- **MCP parity (round 2).** MCP tools accept `key_mode` and `reinit`. New `verify_fencing_token` tool. Claim and reclaim results include the fencing token.

### Fixed
- **Emptied lease store (round 1).** A sidecar high-water marker `leases.db.hwm` is written atomically. If the DB is missing or zero bytes while the marker says leases were issued, commands exit 2 with a recovery hint unless `--reinit` is passed. A fresh repo is unaffected.
- **Corrupt marker (round 2).** A marker that exists but cannot be parsed is treated as evidence that leases existed, so a missing or empty DB fails closed instead of starting fresh.
- **Fencing tokens after `--reinit` (round 2).** A reinitialized store starts its fencing counter at the marker high-water mark, so tokens are not reused.
- **Read-only store directory (round 2).** If the key-mode probe cannot write, `auto` falls back to `fold`. An existing DB in a read-only directory is opened read-only, so `status` and `verify` work instead of failing with "attempt to write a readonly database".
- **Claim performance (round 1).** Claims and reclaims look up candidate leases through a `lease_files` index instead of scanning and decoding every active lease.

### Added
- **Tamper-evident high-water mark (round 3).** The high-water fencing counter is mirrored into the git ref `refs/mergelease/hw`. On startup the DB counter, the marker file and the ref are compared, and the command fails closed (exit 2) if the marker or the ref is ahead of the DB, unless `--reinit` is passed. Deleting or zeroing the marker together with the DB is now detected through the ref. Deleting all three sources is still undetectable, and outside a git repository only the DB and marker are checked.

### Fixed
- **Verify follows renames (round 3).** When a checked path is the target of a rename (uncommitted, staged, or in recent history), `verify` and `verify_fencing_token` also check the lease on the old name, and report the mapping in `renames`.
- **Read-only WAL reads (round 3).** In a read-only store directory, the DB and its WAL are copied to a temporary directory and read from the copy, so committed changes still in the WAL are visible. If the copy fails, JSON output includes a `stale-read` warning.

### Changed
- **Packaging (round 3).** `hooks/pre-commit.sample` is included in the sdist and installed from the wheel under `share/merge-lease/hooks/`.

## [1.0.1] - 2026-12-28

- Published to PyPI as `merge-lease`.
- `init` and the CI template now generate `pip install merge-lease`, replacing the incorrect install command in the previous tagged release.

## [1.0.0] - 2026-12-28 — skeptical-developer audit hardening
### Fixed
- **Rename blind spot:** `check-conflicts` now uses rename-aware `git diff --name-status -M -z`, so a rename in one worktree plus an edit of the old path in another worktree is reported (`MC001`/`MC002`) instead of passing silently.
- **Binary and non-UTF-8 files crashed `check-conflicts`** (`UnicodeDecodeError` from `git show` / file reads). Git output is now read as bytes; binary files are treated as opaque whole-file changes and legacy encodings (e.g. Latin-1) decode without crashing.
- **Non-ASCII paths:** git is invoked with `-c core.quotepath=false` and NUL-delimited output, so quoted paths are never mis-parsed on machines with the default `core.quotepath=true`.
- **JS/TS disjoint edits in the same file raised a false `MC001`** because every non-Python change was treated as whole-file. JS/TS (and generic-language) changes are now compared per top-level symbol.
- **Heartbeat could shorten a lease** when `extend_sec` was smaller than the remaining TTL. Heartbeats and `renew` now only ever extend expiry.
- **Split lease databases:** running from a repository subdirectory or a linked `git worktree` created a separate `.merge-lease/leases.db`. The coordination root is now the main working tree, and paths given relative to a subdirectory are re-based onto it.
- Detached-HEAD worktrees now get distinct labels (`detached@<sha>`) instead of all sharing `HEAD`.

### Added
- `force-release` (CLI) / `force_release_lease` (MCP): operator override that releases a crashed agent's lease, records `released_by` / `release_reason`, and invalidates the old fencing token.
- `reclaim` (CLI) / `reclaim_scope` (MCP): take over an expired lease's scope with a new fencing token; an active lease requires `--force` / `force=true`.
- `renew` alias for `heartbeat`.
- Idempotent re-claim: the same agent in the same worktree re-claiming a scope it already holds renews the existing lease instead of stacking duplicates.
- Conflict payloads now include `held_by_expires_at`, `held_by_expires_in_sec`, `held_by_intent`, `error_code`, and an actionable `remediation`; every `MC001`–`MC005` finding carries a `remediation`.
- MCP: denied claims, failed heartbeats/releases/reclaims now return `isError: true` with the structured payload preserved; input errors include `error_code` (`PATH_SECURITY` / `INVALID_ARGUMENT`).
- `merge-lease doctor`: checks Python, git, coordination root, worktrees, lease DB + WAL mode, leases expiring within 60s, git ignore status of the lease DB, and the MCP entry point.
- `merge-lease init` writes `.merge-lease/.gitignore` so the SQLite lease DB is not committed.
- `status` shows symbols, remaining TTL, and intent.
- Symbol coverage: Python module constants, `TypeAlias`, definitions inside top-level `if`/`try`/`with`, nested classes; JS/TS single-parameter arrows without parentheses, generators, enums, exported consts, class methods and interface members; best-effort declaration extraction for Go, Rust, Java, Kotlin, Ruby, C#, PHP, Swift, C/C++ and Scala.
- 20 regression tests in `tests/test_audit_hardening.py` (41 tests total).

## [1.0.0] - 2026-12-28
### Added
- Initial release of `merge-lease` (`merge_lease` v1.0.0), a zero-dependency pure Python 3.9+ stdlib Multi-Agent Symbol Lock, Semantic Conflict & Handoff MCP Server.
- Atomic SQLite WAL lease store (`store.py`) with `BEGIN IMMEDIATE` transactions, monotonic fencing tokens, heartbeat TTL reaping, and path traversal / symlink escape rejection.
- Python AST and deterministic JS/TS symbol, parameter signature, and import-graph blast-radius extractor (`symbols.py`) with incremental worktree graph cloning (`clone_graph_with_overrides`).
- Git worktree pre-merge semantic conflict detector (`conflicts.py`) covering rules `MC001`–`MC005` with JSON, idempotent Markdown (`<!-- merge-lease-report -->`), and SARIF 2.1.0 outputs.
- Compact structured multi-agent handoff bus (`handoff.py`).
- 60-second drop-in `merge-lease init` scaffolder (`init_gen.py`) for Cursor, Claude Code, Codex, and GitHub Actions.
- Self-contained `merge-lease demo`, 11-subcommand CLI (`merge-lease`), and dual-framed stdio JSON-RPC 2.0 MCP server (`merge-lease-mcp`) exposing 8 tools.
