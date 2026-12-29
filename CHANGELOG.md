# Changelog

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
