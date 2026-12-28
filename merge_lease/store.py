"""Crash-proof atomic SQLite WAL lease and handoff store."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, TypeVar

from merge_lease.symbols import RepoGraph, build_repo_graph, compute_blast_radius

T = TypeVar("T")

DEFAULT_DB_REL = ".merge-lease/leases.db"
BUSY_TIMEOUT_MS = 30_000
MAX_TX_RETRIES = 40


class PathSecurityError(ValueError):
    """Raised when a requested file path escapes repo_root via traversal or symlink."""


class LeaseError(ValueError):
    """Raised on invalid lease operations or fencing-token violations."""


def normalize_repo_path(repo_root: str | Path, raw_path: str) -> str:
    """Validate and normalize a file path so it cannot escape repo_root."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathSecurityError("File path must be a non-empty string")
    if "\x00" in raw_path:
        raise PathSecurityError("File path contains NUL byte")

    root = Path(repo_root).resolve()
    cleaned = raw_path.strip().replace("\\", "/")
    candidate = Path(cleaned)

    if ".." in candidate.parts:
        raise PathSecurityError(f"Path traversal rejected: {raw_path!r}")

    if candidate.is_absolute():
        joined = candidate
    else:
        joined = root / candidate

    try:
        resolved = joined.resolve()
    except OSError as exc:
        raise PathSecurityError(f"Cannot resolve path {raw_path!r}: {exc}") from exc

    try:
        rel = resolved.relative_to(root)
    except ValueError as exc:
        raise PathSecurityError(
            f"Path escapes repo_root ({root}): {raw_path!r} -> {resolved}"
        ) from exc

    rel_posix = rel.as_posix()
    if rel_posix in {"", "."}:
        raise PathSecurityError(f"File path must point to a file inside repo_root: {raw_path!r}")
    return rel_posix


def _parse_symbol_scope(
    files: Sequence[str],
    symbols: Optional[Sequence[str]],
) -> Dict[str, Set[str]]:
    """Map each leased file -> set of leased symbol names (empty set = whole file)."""
    scope: Dict[str, Set[str]] = {f: set() for f in files}
    if not symbols:
        return scope
    for raw in symbols:
        s = raw.strip()
        if not s:
            continue
        if "::" in s:
            fpart, spart = s.split("::", 1)
            fpart = fpart.replace("\\", "/").lstrip("./")
            if fpart in scope and spart.strip():
                scope[fpart].add(spart.strip())
        elif len(files) == 1:
            scope[files[0]].add(s)
        else:
            for f in files:
                scope[f].add(s)
    return scope


def _symbols_overlap(set_a: Set[str], set_b: Set[str]) -> Tuple[bool, List[str]]:
    """Return (overlaps, overlapping_symbols). Empty set means whole-file lock."""
    if not set_a or not set_b:
        return True, ["*"]
    overlap: Set[str] = set()
    for a in set_a:
        for b in set_b:
            if a == b or a.startswith(f"{b}.") or b.startswith(f"{a}."):
                overlap.add(a if len(a) >= len(b) else b)
    return (len(overlap) > 0), sorted(overlap)


def resolve_coordination_root(path: str | Path) -> Path:
    """Return the shared coordination root for a path inside a git repository.

    Agents frequently run from a subdirectory or from a linked ``git worktree``.
    Leases must be shared across all worktrees of one repository, so the root is
    the main working tree (the parent of the shared ``.git`` directory). Falls
    back to the resolved input path when git is unavailable or the directory is
    not inside a non-bare repository.
    """
    p = Path(path).resolve()
    cwd = p if p.is_dir() else p.parent
    if not cwd.is_dir():
        return p
    # Fast path: a directory that directly contains the .git directory is the main
    # working tree, so no git subprocess is needed (keeps claim latency low).
    if (p / ".git").is_dir():
        return p
    # No .git file or directory anywhere above: not a repository, skip git entirely.
    if not any((d / ".git").exists() for d in (cwd, *cwd.parents)):
        return p
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel", "--git-common-dir"],
            cwd=str(cwd),
            capture_output=True,
            check=False,
        )
    except (OSError, ValueError):
        return p
    if proc.returncode != 0:
        return p
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    if len(lines) < 2 or not lines[0].strip():
        return p
    top = Path(lines[0].strip())
    if not top.is_absolute():
        top = cwd / top
    common = Path(lines[1].strip())
    if not common.is_absolute():
        common = cwd / common
    common = common.resolve()
    if common.name == ".git" and (common.parent / ".git").exists():
        # Only treat the parent as the main tree when it is a working tree.
        rc = subprocess.run(
            ["git", "rev-parse", "--is-bare-repository"],
            cwd=str(common.parent),
            capture_output=True,
            check=False,
        )
        if rc.returncode == 0 and rc.stdout.strip() == b"false":
            return common.parent.resolve()
    return top.resolve()


def reinterpret_paths_for_root(
    original_root: str | Path,
    canonical_root: str | Path,
    files: Sequence[str],
) -> List[str]:
    """Re-base relative paths given from a subdirectory onto the canonical root."""
    orig = Path(original_root).resolve()
    canon = Path(canonical_root).resolve()
    if orig == canon:
        return list(files)
    out: List[str] = []
    for f in files:
        if not isinstance(f, str) or not f.strip() or Path(f).is_absolute():
            out.append(f)
            continue
        if (canon / f).exists():
            out.append(f)
            continue
        if (orig / f).exists():
            try:
                out.append((orig / f).resolve().relative_to(canon).as_posix())
                continue
            except ValueError:
                pass
        # Non-existent path: assume it is relative to the caller's directory.
        try:
            joined = (orig / f).resolve()
            out.append(joined.relative_to(canon).as_posix())
        except (ValueError, OSError):
            out.append(f)
    return out


class LeaseStore:
    """Atomic SQLite WAL store for multi-agent leases and compact handoffs."""

    def __init__(self, repo_root: str | Path, db_path: Optional[str | Path] = None) -> None:
        self.requested_root = Path(repo_root).resolve()
        self.repo_root = resolve_coordination_root(self.requested_root)
        if db_path is not None:
            self.db_path = Path(db_path).resolve()
        else:
            self.db_path = self.repo_root / DEFAULT_DB_REL
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _run_immediate_tx(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        last_err: Optional[Exception] = None
        for attempt in range(MAX_TX_RETRIES):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                result = fn(conn)
                conn.execute("COMMIT")
                return result
            except sqlite3.OperationalError as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    last_err = exc
                    time.sleep(min(0.005 * (attempt + 1), 0.1))
                    continue
                raise
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        raise sqlite3.OperationalError(
            f"SQLite transaction failed after {MAX_TX_RETRIES} retries: {last_err}"
        )

    def _init_schema(self) -> None:
        def _setup(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('fencing_counter', '0')"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS leases (
                    lease_id TEXT PRIMARY KEY,
                    fencing_token INTEGER NOT NULL UNIQUE,
                    agent_id TEXT NOT NULL,
                    repo_root TEXT NOT NULL,
                    worktree TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    files_json TEXT NOT NULL,
                    symbols_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    released_at REAL
                )
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(leases)").fetchall()}
            if "released_by" not in cols:
                conn.execute("ALTER TABLE leases ADD COLUMN released_by TEXT")
            if "release_reason" not in cols:
                conn.execute("ALTER TABLE leases ADD COLUMN release_reason TEXT")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_leases_status_expires
                ON leases (status, expires_at)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS handoffs (
                    handoff_id TEXT PRIMARY KEY,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    repo_root TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    changed_files_json TEXT NOT NULL,
                    changed_symbols_json TEXT NOT NULL,
                    open_assumptions_json TEXT NOT NULL,
                    verification_evidence_json TEXT NOT NULL,
                    next_actions_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_handoffs_to_created
                ON handoffs (to_agent, created_at DESC)
                """
            )

        conn = self._connect()
        try:
            for attempt in range(MAX_TX_RETRIES):
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                        time.sleep(min(0.005 * (attempt + 1), 0.1))
                        continue
                    raise
        finally:
            conn.close()

        self._run_immediate_tx(_setup)

    @staticmethod
    def _row_to_lease(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "lease_id": row["lease_id"],
            "fencing_token": int(row["fencing_token"]),
            "agent_id": row["agent_id"],
            "repo_root": row["repo_root"],
            "worktree": row["worktree"],
            "intent": row["intent"],
            "files": json.loads(row["files_json"]),
            "symbols": json.loads(row["symbols_json"]),
            "status": row["status"],
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "expires_at": float(row["expires_at"]),
            "released_at": float(row["released_at"]) if row["released_at"] is not None else None,
            "released_by": row["released_by"] if "released_by" in row.keys() else None,
            "release_reason": row["release_reason"] if "release_reason" in row.keys() else None,
        }

    @staticmethod
    def _reap_in_tx(conn: sqlite3.Connection, now: float) -> List[str]:
        rows = conn.execute(
            "SELECT lease_id FROM leases WHERE status = 'active' AND expires_at <= ?",
            (now,),
        ).fetchall()
        expired_ids = [r["lease_id"] for r in rows]
        if expired_ids:
            conn.execute(
                "UPDATE leases SET status = 'expired', updated_at = ? WHERE status = 'active' AND expires_at <= ?",
                (now, now),
            )
        return expired_ids

    def reap_expired(self, now: Optional[float] = None) -> List[str]:
        ts = time.time() if now is None else float(now)
        return self._run_immediate_tx(lambda conn: self._reap_in_tx(conn, ts))

    def claim_scope(
        self,
        agent_id: str,
        files: Sequence[str],
        symbols: Optional[Sequence[str]] = None,
        intent: str = "",
        ttl_sec: float = 900.0,
        worktree: str = "",
        allow_blast_radius_overlap: bool = True,
        compute_graph: bool = True,
        graph: Optional[RepoGraph] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        if not agent_id or not agent_id.strip():
            raise LeaseError("agent_id must be a non-empty string")
        if ttl_sec <= 0:
            raise LeaseError("ttl_sec must be positive")
        if not files:
            raise LeaseError("files must contain at least one path")

        files = reinterpret_paths_for_root(self.requested_root, self.repo_root, list(files))
        norm_files = sorted({normalize_repo_path(self.repo_root, f) for f in files})
        norm_symbols = sorted({s.strip() for s in (symbols or []) if s and s.strip()})
        req_scope = _parse_symbol_scope(norm_files, norm_symbols)
        repo_str = str(self.repo_root)
        wt_str = str(Path(worktree).resolve()) if worktree else repo_str

        blast_info: Dict[str, Any] = {
            "target_files": norm_files,
            "direct_importers": [],
            "transitive_importers": [],
            "direct_dependencies": [],
            "symbol_callers": {},
            "impacted_file_count": 0,
        }
        if compute_graph:
            g = graph if graph is not None else build_repo_graph(self.repo_root)
            blast_info = compute_blast_radius(
                self.repo_root, norm_files, norm_symbols, graph=g
            )

        blast_neighbors: Set[str] = set(blast_info["direct_importers"]) | set(
            blast_info["direct_dependencies"]
        )

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            reaped = self._reap_in_tx(conn, ts)

            rows = conn.execute(
                "SELECT * FROM leases WHERE status = 'active' AND repo_root = ? ORDER BY fencing_token ASC",
                (repo_str,),
            ).fetchall()
            active = [self._row_to_lease(r) for r in rows]

            conflicts: List[Dict[str, Any]] = []
            blast_warnings: List[Dict[str, Any]] = []

            # Idempotent re-claim: the same agent in the same worktree retrying a claim
            # that an existing active lease already covers renews that lease instead of
            # stacking a duplicate lease that would have to be released separately.
            for own in active:
                if own["agent_id"] != agent_id.strip() or own["worktree"] != wt_str:
                    continue
                if not set(norm_files).issubset(set(own["files"])):
                    continue
                own_scope = _parse_symbol_scope(own["files"], own["symbols"])
                covered = True
                for f in norm_files:
                    held = own_scope.get(f, set())
                    want = req_scope.get(f, set())
                    if held and (not want or not want.issubset(held)):
                        # whole-file request is not covered by a symbol lease;
                        # requested symbols must be within held symbols (or class prefix)
                        covered = False
                        break
                    if held and want:
                        for wsym in want:
                            if not any(
                                wsym == h or wsym.startswith(f"{h}.") for h in held
                            ):
                                covered = False
                                break
                if not covered:
                    continue
                new_exp = max(float(own["expires_at"]), ts + float(ttl_sec))
                conn.execute(
                    "UPDATE leases SET expires_at = ?, updated_at = ? WHERE lease_id = ?",
                    (new_exp, ts, own["lease_id"]),
                )
                refreshed = conn.execute(
                    "SELECT * FROM leases WHERE lease_id = ?", (own["lease_id"],)
                ).fetchone()
                return {
                    "granted": True,
                    "idempotent_renewal": True,
                    "lease": self._row_to_lease(refreshed),
                    "fencing_token": int(own["fencing_token"]),
                    "conflicts": [],
                    "blast_radius_warnings": [],
                    "blast_radius": blast_info,
                    "reaped_expired_leases": reaped,
                }

            for other in active:
                same_owner = (
                    other["agent_id"] == agent_id.strip() and other["worktree"] == wt_str
                )
                if same_owner:
                    continue
                other_scope = _parse_symbol_scope(other["files"], other["symbols"])
                for f in norm_files:
                    if f in other_scope:
                        overlaps, ov_syms = _symbols_overlap(req_scope[f], other_scope[f])
                        if overlaps:
                            conflicts.append(
                                {
                                    "rule_id": "MC001",
                                    "severity": "high",
                                    "file": f,
                                    "symbols": ov_syms,
                                    "held_by_agent": other["agent_id"],
                                    "held_by_lease_id": other["lease_id"],
                                    "held_by_fencing_token": other["fencing_token"],
                                    "held_by_worktree": other["worktree"],
                                    "held_by_expires_at": other["expires_at"],
                                    "held_by_expires_in_sec": round(max(0.0, other["expires_at"] - ts), 3),
                                    "held_by_intent": other["intent"],
                                    "error_code": "MC001",
                                    "remediation": (
                                        f"Wait for {other['agent_id']} to release lease {other['lease_id']} "
                                        f"or for it to expire, claim a disjoint symbol in {f}, or ask a "
                                        f"human/CI to run 'merge-lease force-release --lease-id {other['lease_id']}' "
                                        f"if that agent crashed."
                                    ),
                                    "message": (
                                        f"Direct scope collision on {f} "
                                        f"({', '.join(ov_syms)}) held by {other['agent_id']} "
                                        f"(lease {other['lease_id']}, expires in "
                                        f"{max(0.0, other['expires_at'] - ts):.0f}s)"
                                    ),
                                }
                            )
                other_files = set(other["files"])
                shared_neighbors = sorted(blast_neighbors & other_files)
                if shared_neighbors:
                    blast_warnings.append(
                        {
                            "rule_id": "MC004",
                            "severity": "medium",
                            "neighbor_files": shared_neighbors,
                            "held_by_agent": other["agent_id"],
                            "held_by_lease_id": other["lease_id"],
                            "message": (
                                f"Blast-radius dependency overlap: {other['agent_id']} holds "
                                f"{', '.join(shared_neighbors)} which shares an import edge with "
                                f"{', '.join(norm_files)}"
                            ),
                        }
                    )

            if conflicts or (blast_warnings and not allow_blast_radius_overlap):
                return {
                    "granted": False,
                    "lease": None,
                    "fencing_token": None,
                    "conflicts": conflicts,
                    "blast_radius_warnings": blast_warnings,
                    "blast_radius": blast_info,
                    "reaped_expired_leases": reaped,
                }

            counter_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'fencing_counter'"
            ).fetchone()
            next_token = int(counter_row["value"]) + 1 if counter_row else 1
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('fencing_counter', ?)",
                (str(next_token),),
            )

            lease_id = f"ls_{uuid.uuid4().hex[:12]}"
            expires_at = ts + float(ttl_sec)
            conn.execute(
                """
                INSERT INTO leases (
                    lease_id, fencing_token, agent_id, repo_root, worktree, intent,
                    files_json, symbols_json, status, created_at, updated_at, expires_at, released_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, NULL)
                """,
                (
                    lease_id,
                    next_token,
                    agent_id.strip(),
                    repo_str,
                    wt_str,
                    intent.strip(),
                    json.dumps(norm_files),
                    json.dumps(norm_symbols),
                    ts,
                    ts,
                    expires_at,
                ),
            )
            lease_row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            return {
                "granted": True,
                "lease": self._row_to_lease(lease_row),
                "fencing_token": next_token,
                "conflicts": [],
                "blast_radius_warnings": blast_warnings,
                "blast_radius": blast_info,
                "reaped_expired_leases": reaped,
            }

        return self._run_immediate_tx(_tx)

    def heartbeat_lease(
        self,
        lease_id: str,
        agent_id: str,
        extend_sec: float = 900.0,
        fencing_token: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        if extend_sec <= 0:
            raise LeaseError("extend_sec must be positive")

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            self._reap_in_tx(conn, ts)
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": f"Lease not found: {lease_id}",
                    "lease": None,
                }
            lease = self._row_to_lease(row)
            if lease["agent_id"] != agent_id.strip():
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": f"Lease {lease_id} is owned by {lease['agent_id']}, not {agent_id}",
                    "lease": lease,
                }
            if lease["status"] != "active":
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": f"Lease {lease_id} is {lease['status']} (expired or released)",
                    "lease": lease,
                }
            if fencing_token is not None and int(fencing_token) != lease["fencing_token"]:
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": (
                        f"Fencing token mismatch for {lease_id}: expected "
                        f"{lease['fencing_token']}, got {fencing_token}"
                    ),
                    "lease": lease,
                }
            # A heartbeat may only extend a lease, never shorten it.
            new_exp = max(float(lease["expires_at"]), ts + float(extend_sec))
            conn.execute(
                "UPDATE leases SET expires_at = ?, updated_at = ? WHERE lease_id = ?",
                (new_exp, ts, lease_id),
            )
            updated = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            return {"ok": True, "lease": self._row_to_lease(updated)}

        return self._run_immediate_tx(_tx)

    def release_scope(
        self,
        lease_id: str,
        agent_id: str,
        fencing_token: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            self._reap_in_tx(conn, ts)
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": f"Lease not found: {lease_id}",
                    "lease": None,
                }
            lease = self._row_to_lease(row)
            if lease["agent_id"] != agent_id.strip():
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": f"Lease {lease_id} is owned by {lease['agent_id']}, not {agent_id}",
                    "lease": lease,
                }
            if fencing_token is not None and int(fencing_token) != lease["fencing_token"]:
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error": (
                        f"Fencing token mismatch for {lease_id}: expected "
                        f"{lease['fencing_token']}, got {fencing_token}"
                    ),
                    "lease": lease,
                }
            if lease["status"] == "released":
                return {"ok": True, "already_released": True, "lease": lease}
            conn.execute(
                "UPDATE leases SET status = 'released', updated_at = ?, released_at = ? WHERE lease_id = ?",
                (ts, ts, lease_id),
            )
            updated = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            return {"ok": True, "already_released": False, "lease": self._row_to_lease(updated)}

        return self._run_immediate_tx(_tx)

    def list_leases(
        self,
        include_expired: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            reaped = self._reap_in_tx(conn, ts)
            if include_expired:
                rows = conn.execute(
                    "SELECT * FROM leases WHERE repo_root = ? ORDER BY fencing_token ASC",
                    (str(self.repo_root),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM leases WHERE repo_root = ? AND status = 'active' ORDER BY fencing_token ASC",
                    (str(self.repo_root),),
                ).fetchall()
            leases = [self._row_to_lease(r) for r in rows]
            for item in leases:
                item["expires_in_sec"] = (
                    round(max(0.0, item["expires_at"] - ts), 3) if item["status"] == "active" else 0.0
                )
            return {
                "repo_root": str(self.repo_root),
                "active_count": sum(1 for x in leases if x["status"] == "active"),
                "leases": leases,
                "reaped_expired_leases": reaped,
            }

        return self._run_immediate_tx(_tx)

    def verify_fencing_token(
        self,
        lease_id: str,
        agent_id: str,
        fencing_token: int,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            self._reap_in_tx(conn, ts)
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                return {"valid": False, "rule_id": "MC005", "reason": "lease_not_found"}
            lease = self._row_to_lease(row)
            if lease["status"] != "active":
                return {
                    "valid": False,
                    "rule_id": "MC005",
                    "reason": f"lease_{lease['status']}",
                    "lease": lease,
                }
            if lease["agent_id"] != agent_id.strip():
                return {
                    "valid": False,
                    "rule_id": "MC005",
                    "reason": "agent_mismatch",
                    "lease": lease,
                }
            if lease["fencing_token"] != int(fencing_token):
                return {
                    "valid": False,
                    "rule_id": "MC005",
                    "reason": "fencing_token_mismatch",
                    "lease": lease,
                }
            return {"valid": True, "lease": lease}

        return self._run_immediate_tx(_tx)

    def force_release(
        self,
        lease_id: str,
        released_by: str,
        reason: str = "",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Administratively release a lease held by a crashed or abandoned agent.

        Intended for a human or CI operator. The lease is marked force_released
        so the previous holder's fencing token stops verifying (MC005).
        """
        if not released_by or not released_by.strip():
            raise LeaseError("released_by must be a non-empty operator identifier")

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            self._reap_in_tx(conn, ts)
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                return {
                    "ok": False,
                    "rule_id": "MC005",
                    "error_code": "LEASE_NOT_FOUND",
                    "error": f"Lease not found: {lease_id}",
                    "lease": None,
                }
            lease = self._row_to_lease(row)
            if lease["status"] != "active":
                return {"ok": True, "already_inactive": True, "lease": lease}
            conn.execute(
                """
                UPDATE leases
                SET status = 'force_released', updated_at = ?, released_at = ?,
                    released_by = ?, release_reason = ?
                WHERE lease_id = ?
                """,
                (ts, ts, released_by.strip(), (reason or "").strip(), lease_id),
            )
            updated = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            return {
                "ok": True,
                "already_inactive": False,
                "previous_holder": lease["agent_id"],
                "lease": self._row_to_lease(updated),
            }

        return self._run_immediate_tx(_tx)

    def reclaim_scope(
        self,
        lease_id: str,
        agent_id: str,
        released_by: str = "",
        reason: str = "",
        ttl_sec: float = 900.0,
        force: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Take over the scope of a stale lease for agent_id with a new fencing token.

        An expired lease can always be reclaimed. An active lease held by another
        agent is only reclaimed when force is true (operator override); the old
        lease is then marked force_released so its fencing token is rejected.
        """
        if not agent_id or not agent_id.strip():
            raise LeaseError("agent_id must be a non-empty string")
        if ttl_sec <= 0:
            raise LeaseError("ttl_sec must be positive")

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            reaped = self._reap_in_tx(conn, ts)
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                return {
                    "granted": False,
                    "rule_id": "MC005",
                    "error_code": "LEASE_NOT_FOUND",
                    "error": f"Lease not found: {lease_id}",
                    "lease": None,
                }
            old = self._row_to_lease(row)
            if old["status"] == "active" and not force:
                return {
                    "granted": False,
                    "rule_id": "MC001",
                    "error_code": "LEASE_STILL_ACTIVE",
                    "error": (
                        f"Lease {lease_id} is still active and held by {old['agent_id']} "
                        f"(expires in {max(0.0, old['expires_at'] - ts):.0f}s). "
                        f"Pass force=true only if that agent crashed."
                    ),
                    "held_by_agent": old["agent_id"],
                    "held_by_expires_at": old["expires_at"],
                    "lease": None,
                    "previous_lease": old,
                }

            rows = conn.execute(
                "SELECT * FROM leases WHERE status = 'active' AND repo_root = ? AND lease_id != ?",
                (str(self.repo_root), lease_id),
            ).fetchall()
            old_scope = _parse_symbol_scope(old["files"], old["symbols"])
            conflicts: List[Dict[str, Any]] = []
            for r in rows:
                other = self._row_to_lease(r)
                if other["agent_id"] == agent_id.strip() and other["worktree"] == old["worktree"]:
                    continue
                other_scope = _parse_symbol_scope(other["files"], other["symbols"])
                for f in old["files"]:
                    if f in other_scope:
                        overlaps, ov = _symbols_overlap(old_scope.get(f, set()), other_scope[f])
                        if overlaps:
                            conflicts.append(
                                {
                                    "rule_id": "MC001",
                                    "error_code": "MC001",
                                    "severity": "high",
                                    "file": f,
                                    "symbols": ov,
                                    "held_by_agent": other["agent_id"],
                                    "held_by_lease_id": other["lease_id"],
                                    "held_by_fencing_token": other["fencing_token"],
                                    "held_by_expires_at": other["expires_at"],
                                    "held_by_expires_in_sec": round(max(0.0, other["expires_at"] - ts), 3),
                                    "message": (
                                        f"Cannot reclaim {lease_id}: {f} ({', '.join(ov)}) is now held by "
                                        f"{other['agent_id']} (lease {other['lease_id']})"
                                    ),
                                }
                            )
            if conflicts:
                return {
                    "granted": False,
                    "rule_id": "MC001",
                    "error_code": "MC001",
                    "conflicts": conflicts,
                    "lease": None,
                    "previous_lease": old,
                }

            if old["status"] == "active":
                conn.execute(
                    """
                    UPDATE leases
                    SET status = 'force_released', updated_at = ?, released_at = ?,
                        released_by = ?, release_reason = ?
                    WHERE lease_id = ?
                    """,
                    (
                        ts,
                        ts,
                        (released_by or agent_id).strip(),
                        (reason or f"reclaimed by {agent_id.strip()}").strip(),
                        lease_id,
                    ),
                )

            counter_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'fencing_counter'"
            ).fetchone()
            next_token = int(counter_row["value"]) + 1 if counter_row else 1
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('fencing_counter', ?)",
                (str(next_token),),
            )
            new_id = f"ls_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO leases (
                    lease_id, fencing_token, agent_id, repo_root, worktree, intent,
                    files_json, symbols_json, status, created_at, updated_at, expires_at, released_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, NULL)
                """,
                (
                    new_id,
                    next_token,
                    agent_id.strip(),
                    old["repo_root"],
                    old["worktree"],
                    f"reclaimed from {old['lease_id']} ({old['agent_id']})",
                    json.dumps(old["files"]),
                    json.dumps(old["symbols"]),
                    ts,
                    ts,
                    ts + float(ttl_sec),
                ),
            )
            new_row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (new_id,)
            ).fetchone()
            prev = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            return {
                "granted": True,
                "lease": self._row_to_lease(new_row),
                "fencing_token": next_token,
                "previous_lease": self._row_to_lease(prev),
                "reaped_expired_leases": reaped,
                "conflicts": [],
            }

        return self._run_immediate_tx(_tx)

    def insert_handoff(
        self,
        from_agent: str,
        to_agent: str,
        summary: str,
        changed_files: Sequence[str],
        changed_symbols: Sequence[str],
        open_assumptions: Sequence[str],
        verification_evidence: Sequence[str],
        next_actions: Sequence[str],
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        changed_files = reinterpret_paths_for_root(
            self.requested_root, self.repo_root, list(changed_files)
        )
        norm_files = [normalize_repo_path(self.repo_root, f) for f in changed_files]

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            hid = f"ho_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO handoffs (
                    handoff_id, from_agent, to_agent, repo_root, summary,
                    changed_files_json, changed_symbols_json, open_assumptions_json,
                    verification_evidence_json, next_actions_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hid,
                    from_agent.strip(),
                    to_agent.strip(),
                    str(self.repo_root),
                    summary.strip(),
                    json.dumps(norm_files),
                    json.dumps(list(changed_symbols)),
                    json.dumps(list(open_assumptions)),
                    json.dumps(list(verification_evidence)),
                    json.dumps(list(next_actions)),
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM handoffs WHERE handoff_id = ?", (hid,)
            ).fetchone()
            return self._row_to_handoff(row)

        return self._run_immediate_tx(_tx)

    @staticmethod
    def _row_to_handoff(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "handoff_id": row["handoff_id"],
            "from_agent": row["from_agent"],
            "to_agent": row["to_agent"],
            "repo_root": row["repo_root"],
            "summary": row["summary"],
            "changed_files": json.loads(row["changed_files_json"]),
            "changed_symbols": json.loads(row["changed_symbols_json"]),
            "open_assumptions": json.loads(row["open_assumptions_json"]),
            "verification_evidence": json.loads(row["verification_evidence_json"]),
            "next_actions": json.loads(row["next_actions_json"]),
            "created_at": float(row["created_at"]),
        }

    def query_handoffs(
        self,
        handoff_id: Optional[str] = None,
        to_agent: Optional[str] = None,
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if handoff_id:
                rows = conn.execute(
                    "SELECT * FROM handoffs WHERE handoff_id = ? AND repo_root = ?",
                    (handoff_id, str(self.repo_root)),
                ).fetchall()
            elif to_agent:
                rows = conn.execute(
                    """
                    SELECT * FROM handoffs
                    WHERE repo_root = ? AND (to_agent = ? OR to_agent = '*' OR to_agent = 'any')
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (str(self.repo_root), to_agent.strip(), max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM handoffs WHERE repo_root = ? ORDER BY created_at DESC LIMIT ?",
                    (str(self.repo_root), max(1, int(limit))),
                ).fetchall()
            return [self._row_to_handoff(r) for r in rows]
        finally:
            conn.close()
