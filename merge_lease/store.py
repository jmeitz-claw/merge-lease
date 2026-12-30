"""Crash-proof atomic SQLite WAL lease and handoff store."""

from __future__ import annotations

import json
import tempfile
import shutil
import hashlib
import zlib
import os
import unicodedata
import math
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



MAX_TTL_SEC = 7 * 24 * 3600.0  # leases longer than 7 days are rejected; use heartbeat to extend


def _check_ttl(value: float, name: str) -> float:
    """Reject NaN, infinite, and absurdly long TTLs so a lease can always expire."""
    try:
        v = float(value)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"{name} must be a finite positive number") from exc
    if not math.isfinite(v):
        raise LeaseError(f"{name} must be a finite positive number")
    if v <= 0:
        raise LeaseError(f"{name} must be positive")
    if v > MAX_TTL_SEC:
        raise LeaseError(f"{name} must be at most {int(MAX_TTL_SEC)} seconds (7 days)")
    return v



KEY_MODES = ("auto", "exact", "fold")


def fold_key(path: str) -> str:
    """Comparison key for case-insensitive / normalization-insensitive filesystems."""
    return unicodedata.normalize("NFC", path).casefold()


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def probe_filesystem(directory: Path) -> Dict[str, bool]:
    """Probe with temp files whether directory folds case or Unicode normalization."""
    import uuid as _uuid
    tag = _uuid.uuid4().hex[:10]
    res = {"case_insensitive": False, "normalization_insensitive": False}
    created = []
    try:
        a = directory / f".mlprobe-{tag}-A"
        a.write_text("x"); created.append(a)
        res["case_insensitive"] = (directory / f".mlprobe-{tag}-a").exists()
        n = directory / f".mlprobe-{tag}-é"
        n.write_text("x"); created.append(n)
        res["normalization_insensitive"] = (directory / f".mlprobe-{tag}-é").exists()
    except OSError:
        # Cannot probe (read-only directory): assume folding, the safer comparison.
        res["case_insensitive"] = True
    finally:
        for c in created:
            try:
                c.unlink()
            except OSError:
                pass
    return res


def _scope_get(scope: Dict[str, Set[str]], f: str, fold: bool):
    """Return (found, symbols) for file f in scope, comparing folded keys when fold."""
    if not fold:
        return (f in scope), scope.get(f, set())
    fk = fold_key(f)
    found = False
    merged: Set[str] = set()
    whole = False
    for k, syms in scope.items():
        if fold_key(k) == fk:
            found = True
            if not syms:
                whole = True
            merged |= syms
    if found and whole:
        return True, set()
    return found, merged


class LeaseError(ValueError):
    """Raised on invalid lease operations or fencing-token violations."""


class StoreEmptiedError(LeaseError):
    """The lease DB is missing or empty although leases were recorded before."""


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



HW_REF = "refs/mergelease/hw"


def _git(repo: Path, *args: str, input_bytes: Optional[bytes] = None) -> Optional[bytes]:
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], input=input_bytes, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return p.stdout


_GITDIR_CACHE: Dict[str, Optional[Path]] = {}


def _git_dir(repo: Path) -> Optional[Path]:
    k = str(repo)
    if k in _GITDIR_CACHE:
        return _GITDIR_CACHE[k]
    out = _git(repo, "rev-parse", "--absolute-git-dir")
    res = Path(out.decode().strip()) if out else None
    if res is not None and not res.is_dir():
        res = None
    _GITDIR_CACHE[k] = res
    return res


def _read_object(gitdir: Path, sha: str) -> Optional[bytes]:
    try:
        raw = zlib.decompress((gitdir / "objects" / sha[:2] / sha[2:]).read_bytes())
    except (OSError, zlib.error):
        out = _git(gitdir, "cat-file", "-p", sha)
        return out
    nul = raw.index(b"\0")
    if not raw.startswith(b"blob "):
        return None
    return raw[nul + 1:]


def read_hw_ref(repo: Path) -> Optional[int]:
    gitdir = _git_dir(repo)
    if gitdir is None:
        return None
    data: Optional[bytes] = None
    ref_file = gitdir / HW_REF
    try:
        txt = ref_file.read_text(encoding="utf-8").strip()
        if len(txt) == 40:
            data = _read_object(gitdir, txt)
    except OSError:
        pass
    if data is None:
        data = _git(repo, "cat-file", "-p", HW_REF)
    if data is None:
        return None
    try:
        return int(data.decode("utf-8").strip().split()[0])
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


def write_hw_ref(repo: Path, value: int) -> bool:
    gitdir = _git_dir(repo)
    if gitdir is not None:
        try:
            content = f"{int(value)}\n".encode("utf-8")
            raw = b"blob %d\0" % len(content) + content
            sha = hashlib.sha1(raw).hexdigest()
            obj = gitdir / "objects" / sha[:2] / sha[2:]
            if not obj.exists():
                obj.parent.mkdir(parents=True, exist_ok=True)
                tmp = obj.with_name(obj.name + f".tmp{os.getpid()}")
                tmp.write_bytes(zlib.compress(raw))
                os.replace(tmp, obj)
            ref = gitdir / HW_REF
            ref.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(ref, sha + "\n")
            return True
        except OSError:
            pass
    blob = _git(repo, "hash-object", "-w", "--stdin", input_bytes=f"{int(value)}\n".encode("utf-8"))
    if blob is None:
        return False
    return _git(repo, "update-ref", HW_REF, blob.decode().strip()) is not None


def rename_sources(repo: Path, new_path: str) -> List[str]:
    """Old names that were renamed to new_path, from uncommitted changes and recent history."""
    found: List[str] = []
    outs = [
        _git(repo, "-c", "core.quotepath=false", "diff", "--find-renames", "--name-status", "-z", "HEAD"),
        _git(repo, "-c", "core.quotepath=false", "diff", "--find-renames", "--name-status", "-z", "--cached"),
        _git(repo, "-c", "core.quotepath=false", "log", "--find-renames", "--diff-filter=R", "--name-status", "-z",
             "--format=", "-n", "200"),
    ]
    for out in outs:
        if not out:
            continue
        parts = [x for x in out.decode("utf-8", "replace").split("\0")]
        i = 0
        while i < len(parts):
            st = parts[i].strip()
            if st.startswith("R") and i + 2 < len(parts):
                old, new = parts[i + 1], parts[i + 2]
                if new == new_path and old not in found:
                    found.append(old)
                i += 3
            elif st:
                i += 2
            else:
                i += 1
    return found


class LeaseStore:
    """Atomic SQLite WAL store for multi-agent leases and compact handoffs."""

    def __init__(self, repo_root: str | Path, db_path: Optional[str | Path] = None, key_mode: Optional[str] = None, reinit: bool = False) -> None:
        self.requested_root = Path(repo_root).resolve()
        self.repo_root = resolve_coordination_root(self.requested_root)
        if db_path is not None:
            self.db_path = Path(db_path).resolve()
        else:
            self.db_path = self.repo_root / DEFAULT_DB_REL
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.marker_path = self.db_path.with_name(self.db_path.name + ".hwm")
        self._check_emptied(reinit)
        self.in_git = _git_dir(self.repo_root) is not None
        self._check_high_water(reinit)
        fresh_db = (not self.db_path.exists()) or self.db_path.stat().st_size == 0
        self.read_only = self.db_path.exists() and not os.access(self.db_path.parent, os.W_OK)
        self.stale_read_possible = False
        self._ro_copy = None
        if self.read_only and Path(str(self.db_path) + "-wal").exists():
            try:
                self._ro_copy = Path(tempfile.mkdtemp(prefix="mlro-")) / self.db_path.name
                shutil.copyfile(self.db_path, self._ro_copy)
                shutil.copyfile(str(self.db_path) + "-wal", str(self._ro_copy) + "-wal")
            except OSError:
                self._ro_copy = None
                self.stale_read_possible = True
        elif self.read_only and not os.access(self.db_path, os.R_OK):
            self.stale_read_possible = True
        if self.read_only:
            self._check_schema_readonly()
        else:
            self._init_schema()
        if fresh_db:
            cands = [self._marker_high_water() or 0]
            if getattr(self, "in_git", False):
                cands.append(read_hw_ref(self.repo_root) or 0)
            hw0 = max(cands)
            if hw0:
                def _seed(conn):
                    row = conn.execute("SELECT value FROM meta WHERE key = 'fencing_counter'").fetchone()
                    cur = int(row["value"]) if row else 0
                    if hw0 > cur:
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('fencing_counter', ?)", (str(hw0),))
                self._run_immediate_tx(_seed)
        self.key_mode_requested = (key_mode or os.environ.get("MERGE_LEASE_KEY_MODE") or self._config_key_mode() or "auto").lower()
        if self.key_mode_requested not in KEY_MODES:
            raise LeaseError(f"key mode must be one of {', '.join(KEY_MODES)}")
        self.key_mode = self._effective_key_mode()
        self.fold = self.key_mode == "fold"
        self._sync_marker()

    def _check_schema_readonly(self) -> None:
        """Store directory is not writable: open the existing DB read-only and require the current schema."""
        conn = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        finally:
            conn.close()
        if not {"leases", "meta", "lease_files"}.issubset(tables):
            raise LeaseError(
                f"Lease store {self.db_path} is in a read-only directory and its schema is from an older version; "
                "make the directory writable once so it can be upgraded."
            )

    def _db_counter(self) -> Optional[int]:
        """High-water counter stored in the DB, read from one consistent SQLite snapshot.

        Returns None when the DB is missing, empty, unreadable, or still being initialized
        (schema or counter row not committed yet). Never copies the DB and WAL files: a
        non-atomic copy can pair an old main file with a WAL that was checkpointed and
        reset in between, which reads back a stale counter.
        """
        state, value = self._db_counter_state()
        return value if state == "ok" else None

    def _db_counter_state(self) -> Tuple[str, Optional[int]]:
        """('ok', n) | ('missing', None) | ('initializing', None) | ('unreadable', None)."""
        try:
            if not self.db_path.exists() or self.db_path.stat().st_size == 0:
                return ("missing", None)
        except OSError:
            return ("missing", None)
        tmpdir = None
        target = self.db_path
        readonly_dir = not os.access(self.db_path.parent, os.W_OK)
        if readonly_dir and Path(str(self.db_path) + "-wal").exists() and os.access(self.db_path, os.R_OK):
            # Read-only directory: SQLite cannot create -shm/-wal files, so read a private copy.
            # No other process can be writing (the directory is not writable), but retry the
            # copy if the source files change while they are being copied.
            for _ in range(5):
                tmpdir = tempfile.mkdtemp(prefix="mlhw-")
                target = Path(tmpdir) / "leases.db"
                try:
                    before = self._file_stamp()
                    shutil.copyfile(self.db_path, target)
                    if Path(str(self.db_path) + "-wal").exists():
                        shutil.copyfile(str(self.db_path) + "-wal", str(target) + "-wal")
                    if before == self._file_stamp():
                        break
                except OSError:
                    pass
                shutil.rmtree(tmpdir, ignore_errors=True)
                tmpdir = None
            if tmpdir is None:
                target = self.db_path
        conn = None
        try:
            if target == self.db_path and (readonly_dir or not os.access(self.db_path, os.W_OK)):
                # immutable: a WAL database in a read-only directory cannot create its -shm file.
                conn = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True,
                                       isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000.0)
            else:
                conn = sqlite3.connect(str(target), isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000.0)
            conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            conn.execute("BEGIN")  # read transaction: one consistent snapshot of DB + WAL
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
                if "meta" not in tables:
                    return ("initializing", None)
                row = conn.execute("SELECT value FROM meta WHERE key = 'fencing_counter'").fetchone()
            finally:
                try:
                    conn.execute("COMMIT")
                except sqlite3.Error:
                    pass
            if row is None:
                return ("initializing", None)
            return ("ok", int(row[0]))
        except (sqlite3.Error, ValueError):
            return ("unreadable", None)
        finally:
            if conn is not None:
                conn.close()
            if tmpdir:
                shutil.rmtree(tmpdir, ignore_errors=True)

    def _file_stamp(self) -> Tuple[Any, ...]:
        out = []
        for suffix in ("", "-wal"):
            try:
                st = os.stat(str(self.db_path) + suffix)
                out.append((st.st_size, st.st_mtime_ns))
            except OSError:
                out.append(None)
        return tuple(out)

    def high_water_sources(self) -> Dict[str, Optional[int]]:
        state, value = self._db_counter_state()
        marker = self._marker_high_water()
        ref = read_hw_ref(self.repo_root) if getattr(self, "in_git", False) else None
        return {"db": value if state == "ok" else None, "marker": marker, "git_ref": ref}

    def _high_water_ahead(self) -> Tuple[bool, Dict[str, Optional[int]], str]:
        state, value = self._db_counter_state()
        marker = self._marker_high_water()
        ref = read_hw_ref(self.repo_root) if getattr(self, "in_git", False) else None
        src: Dict[str, Optional[int]] = {"db": value if state == "ok" else None, "marker": marker, "git_ref": ref}
        db = value if state == "ok" and value is not None else 0
        ahead = any(v is not None and v > db for v in (marker, ref))
        return (ahead, src, state)

    def _writer_holds_lock(self) -> Optional[bool]:
        """True if another connection holds the SQLite write lock, False if not, None if unknown."""
        try:
            conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=0)
        except sqlite3.Error:
            return None
        try:
            conn.execute("PRAGMA busy_timeout = 0")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
            return False
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "locked" in msg or "busy" in msg:
                return True
            return None
        finally:
            conn.close()

    def _check_high_water(self, reinit: bool) -> None:
        if reinit:
            return
        ahead, src, state = self._high_water_ahead()
        if not ahead:
            return
        # Something looked behind. Re-check under the write lock so no writer can commit
        # between our reads; if another writer holds the lock, wait for it and re-read.
        confirmed = False
        for attempt in range(MAX_TX_RETRIES):
            verdict = self._recheck_high_water_locked()
            if verdict == "ok":
                return
            if verdict == "emptied":
                confirmed = True
                break
            # "locked": another writer is active. A DB that is still being initialized by
            # that writer is not an emptied store; wait for the writer and look again.
            time.sleep(min(0.005 * (attempt + 1), 0.1))
        if not confirmed:
            ahead, src, state = self._high_water_ahead()
            if not ahead:
                return
            if state in ("initializing", "missing") and self._writer_holds_lock():
                return
            confirmed = True
        ahead_src = {k: v for k, v in src.items() if k != "db" and v is not None}
        db = src["db"] or 0
        raise StoreEmptiedError(
            f"Lease store {self.db_path} is behind its high-water records ({ahead_src}; db counter {db}). "
            "The DB may have been deleted, emptied or rolled back. Refusing to continue so two agents cannot hold "
            "the same scope. Restore the DB from backup, or run again with --reinit after confirming no agent still holds a lease."
        )

    def _recheck_high_water_locked(self) -> str:
        """'ok' | 'emptied' | 'locked'. Holds BEGIN IMMEDIATE while re-reading DB, marker and ref."""
        readonly_dir = not os.access(self.db_path.parent, os.W_OK)
        if readonly_dir or (self.db_path.exists() and not os.access(self.db_path, os.W_OK)):
            ahead, _src, _state = self._high_water_ahead()
            return "emptied" if ahead else "ok"
        try:
            if not self.db_path.exists():
                # Deleted DB: nothing to lock; the marker/ref check already decided.
                ahead, _src, _state = self._high_water_ahead()
                return "emptied" if ahead else "ok"
        except OSError:
            return "emptied"
        try:
            conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=0)
        except sqlite3.Error:
            return "locked"
        try:
            conn.execute("PRAGMA busy_timeout = 0")
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    return "locked"
                # e.g. attempt to write a readonly database
                ahead, _src, _state = self._high_water_ahead()
                return "emptied" if ahead else "ok"
            try:
                try:
                    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
                    row = None
                    if "meta" in tables:
                        row = conn.execute("SELECT value FROM meta WHERE key = 'fencing_counter'").fetchone()
                    db = int(row[0]) if row is not None else 0
                except (sqlite3.Error, ValueError):
                    db = 0
                marker = self._marker_high_water()
                ref = read_hw_ref(self.repo_root) if getattr(self, "in_git", False) else None
                ahead = any(v is not None and v > db for v in (marker, ref))
                return "emptied" if ahead else "ok"
            finally:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
        finally:
            conn.close()

    def _mirror_high_water(self, counter: int) -> None:
        if not getattr(self, "in_git", False) or getattr(self, "read_only", False):
            return
        if getattr(self, "_ref_cached", None) == counter:
            return
        cur = read_hw_ref(self.repo_root)
        if cur is None or counter > cur:
            write_hw_ref(self.repo_root, counter)
        self._ref_cached = counter

    def _config_key_mode(self) -> Optional[str]:
        cfg = self.db_path.parent / "config.json"
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
            v = data.get("key_mode")
            return str(v) if v else None
        except (OSError, ValueError, AttributeError):
            return None

    def _effective_key_mode(self) -> str:
        if self.key_mode_requested in ("exact", "fold"):
            return self.key_mode_requested
        probe = probe_filesystem(self.db_path.parent)
        return "fold" if (probe["case_insensitive"] or probe["normalization_insensitive"]) else "exact"

    def _marker_high_water(self) -> Optional[int]:
        try:
            return int(self.marker_path.read_text(encoding="utf-8").strip().split()[0])
        except (OSError, ValueError, IndexError):
            return None

    def _check_emptied(self, reinit: bool) -> None:
        hw = self._marker_high_water()
        corrupt = self.marker_path.exists() and hw is None
        if reinit or (not corrupt and (hw is None or hw <= 0)):
            return
        if corrupt:
            hw = 0
        missing = not self.db_path.exists()
        empty = (not missing) and self.db_path.stat().st_size == 0
        if missing or empty:
            what = "missing" if missing else "empty (0 bytes)"
            if corrupt:
                head = f"Lease store {self.db_path} is {what}, and {self.marker_path.name} is unreadable or corrupt. "
            else:
                head = f"Lease store {self.db_path} is {what}, but {self.marker_path.name} records {hw} lease(s) issued before. "
            raise StoreEmptiedError(
                head +
                f"Refusing to continue so two agents cannot hold the same scope. Restore the DB from backup, or run again "
                f"with --reinit to start a fresh store after confirming no agent still holds a lease."
            )

    def _sync_marker(self) -> None:
        try:
            conn = self._connect()
            try:
                row = conn.execute("SELECT value FROM meta WHERE key = 'fencing_counter'").fetchone()
                counter = int(row["value"]) if row else 0
            finally:
                conn.close()
        except sqlite3.Error:
            return
        hw = self._marker_high_water() or 0
        if counter > hw or hw == 0 and not self.marker_path.exists():
            try:
                _atomic_write(self.marker_path, f"{max(counter, hw)}\n")
            except OSError:
                pass

    def _sync_marker_after_commit(self) -> None:
        try:
            conn = self._connect()
            try:
                row = conn.execute("SELECT value FROM meta WHERE key = 'fencing_counter'").fetchone()
                counter = int(row["value"]) if row else 0
            finally:
                conn.close()
        except sqlite3.Error:
            return
        hw = getattr(self, "_marker_cached", None)
        if hw is None:
            hw = self._marker_high_water()
        if hw is None or counter > hw:
            try:
                _atomic_write(self.marker_path, f"{counter}\n")
                self._marker_cached = counter
            except OSError:
                pass
            self._mirror_high_water(counter)
            try:
                pass
            except OSError:
                pass

    def _index_lease_files(self, conn: sqlite3.Connection, lease_id: str, files: Sequence[str]) -> None:
        for f in files:
            conn.execute("INSERT INTO lease_files (lease_id, path, fkey) VALUES (?, ?, ?)", (lease_id, f, fold_key(f)))

    def _candidate_active(self, conn: sqlite3.Connection, repo_str: str, paths: Sequence[str], exclude: Optional[str] = None) -> List[Dict[str, Any]]:
        """Active leases of repo_str that share at least one path (folded when fold mode) with paths,
        plus, for idempotent renewal, active leases are filtered by caller. Uses lease_files index."""
        keys = sorted(set(paths))
        if not keys:
            return []
        col = "fkey" if self.fold else "path"
        if self.fold:
            keys = sorted({fold_key(k) for k in keys})
        ids: Set[str] = set()
        for i in range(0, len(keys), 400):
            chunk = keys[i:i + 400]
            q = f"SELECT DISTINCT lease_id FROM lease_files WHERE {col} IN ({','.join('?' * len(chunk))})"
            ids.update(r["lease_id"] for r in conn.execute(q, chunk).fetchall())
        if exclude is not None:
            ids.discard(exclude)
        out = []
        idl = sorted(ids)
        for i in range(0, len(idl), 400):
            chunk = idl[i:i + 400]
            q = (f"SELECT * FROM leases WHERE status = 'active' AND repo_root = ? AND lease_id IN ({','.join('?' * len(chunk))}) "
                 "ORDER BY fencing_token ASC")
            out.extend(self._row_to_lease(r) for r in conn.execute(q, [repo_str, *chunk]).fetchall())
        out.sort(key=lambda l: l["fencing_token"])
        return out

    def fold_collisions(self) -> List[Dict[str, Any]]:
        """Active leases from different holders whose files collide only after folding."""
        def _tx(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            self._reap_in_tx(conn, time.time())
            rows = conn.execute("SELECT * FROM leases WHERE status = 'active'").fetchall()
            leases = [self._row_to_lease(r) for r in rows]
            groups: Dict[str, List[Dict[str, Any]]] = {}
            for l in leases:
                for f in l["files"]:
                    groups.setdefault(fold_key(f), []).append({"lease_id": l["lease_id"], "agent_id": l["agent_id"], "file": f, "fencing_token": l["fencing_token"]})
            out = []
            for k, items in sorted(groups.items()):
                if len({i["file"] for i in items}) > 1 and len({i["lease_id"] for i in items}) > 1:
                    out.append({"folded_key": k, "leases": items})
            return out
        return self._run_immediate_tx(_tx)

    def verify_token(self, token: int, files: Sequence[str], now: Optional[float] = None) -> Dict[str, Any]:
        """Fail if an active lease held under a newer fencing token overlaps files."""
        files = reinterpret_paths_for_root(self.requested_root, self.repo_root, list(files))
        norm_files = sorted({normalize_repo_path(self.repo_root, f) for f in files})
        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            ts = time.time() if now is None else float(now)
            self._reap_in_tx(conn, ts)
            rows = conn.execute("SELECT * FROM leases WHERE status = 'active' AND repo_root = ?", (str(self.repo_root),)).fetchall()
            newer = []
            own = []
            renames: List[Dict[str, Any]] = []
            for r in rows:
                l = self._row_to_lease(r)
                scope = _parse_symbol_scope(l["files"], l["symbols"])
                hit = [f for f in norm_files if _scope_get(scope, f, self.fold)[0]]
                for f in norm_files:
                    if f in hit:
                        continue
                    for old_name in rename_sources(self.repo_root, f):
                        if _scope_get(scope, old_name, self.fold)[0]:
                            hit.append(f)
                            renames.append({"path": f, "renamed_from": old_name})
                            break
                if not hit:
                    continue
                entry = {"lease_id": l["lease_id"], "agent_id": l["agent_id"], "fencing_token": l["fencing_token"], "files": hit}
                if int(l["fencing_token"]) > int(token):
                    newer.append(entry)
                elif int(l["fencing_token"]) == int(token):
                    own.append(entry)
            res = {"ok": not newer, "token": int(token), "files": norm_files, "newer_holders": newer,
                    "current": own, "key_mode": self.key_mode, "renames": renames}
            if getattr(self, "read_only", False):
                res["read_only"] = True
                if getattr(self, "stale_read_possible", False):
                    res["warning"] = "stale-read: store directory is read-only and the WAL could not be read"
            return res
        return self._run_immediate_tx(_tx)

    def _connect(self) -> sqlite3.Connection:
        if getattr(self, "read_only", False) and getattr(self, "_ro_copy", None) is not None:
            conn = sqlite3.connect(
                str(self._ro_copy),
                timeout=BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
            )
        elif getattr(self, "read_only", False):
            conn = sqlite3.connect(
                self.db_path.resolve().as_uri() + "?mode=ro&immutable=1",
                uri=True,
                timeout=BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
            )
        else:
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
                if getattr(self, "marker_path", None) is not None:
                    self._sync_marker_after_commit()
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
                CREATE TABLE IF NOT EXISTS lease_files (
                    lease_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    fkey TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_lease_files_path ON lease_files (path)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_lease_files_fkey ON lease_files (fkey)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_lease_files_lease ON lease_files (lease_id)")
            if conn.execute("SELECT value FROM meta WHERE key = 'lease_files_built'").fetchone() is None:
                for lr in conn.execute("SELECT lease_id, files_json FROM leases").fetchall():
                    try:
                        fl = json.loads(lr["files_json"])
                    except ValueError:
                        fl = []
                    for f in fl:
                        conn.execute("INSERT INTO lease_files (lease_id, path, fkey) VALUES (?, ?, ?)", (lr["lease_id"], f, fold_key(f)))
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('lease_files_built', '1')")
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
        ttl_sec = _check_ttl(ttl_sec, "ttl_sec")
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

            active = self._candidate_active(conn, repo_str, list(norm_files) + sorted(blast_neighbors))
            own_rows = conn.execute(
                "SELECT * FROM leases WHERE status = 'active' AND repo_root = ? AND agent_id = ? ORDER BY fencing_token ASC",
                (repo_str, agent_id.strip()),
            ).fetchall()
            own_active = [self._row_to_lease(r) for r in own_rows]

            conflicts: List[Dict[str, Any]] = []
            blast_warnings: List[Dict[str, Any]] = []

            # Idempotent re-claim: the same agent in the same worktree retrying a claim
            # that an existing active lease already covers renews that lease instead of
            # stacking a duplicate lease that would have to be released separately.
            for own in own_active:
                if own["worktree"] != wt_str:
                    continue
                if not all(any((fold_key(f) == fold_key(o)) if self.fold else (f == o) for o in own["files"]) for f in norm_files):
                    continue
                own_scope = _parse_symbol_scope(own["files"], own["symbols"])
                covered = True
                for f in norm_files:
                    held = _scope_get(own_scope, f, self.fold)[1]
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
                    _found, _osyms = _scope_get(other_scope, f, self.fold)
                    if _found:
                        overlaps, ov_syms = _symbols_overlap(req_scope[f], _osyms)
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
                if self.fold:
                    _of = {fold_key(x) for x in other["files"]}
                    shared_neighbors = sorted(n for n in blast_neighbors if fold_key(n) in _of)
                else:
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
            self._index_lease_files(conn, lease_id, norm_files)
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
        extend_sec = _check_ttl(extend_sec, "extend_sec")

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
        ttl_sec = _check_ttl(ttl_sec, "ttl_sec")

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

            rows = None
            old_scope = _parse_symbol_scope(old["files"], old["symbols"])
            conflicts: List[Dict[str, Any]] = []
            for other in self._candidate_active(conn, str(self.repo_root), list(old["files"]), exclude=lease_id):
                if other["agent_id"] == agent_id.strip() and other["worktree"] == old["worktree"]:
                    continue
                other_scope = _parse_symbol_scope(other["files"], other["symbols"])
                for f in old["files"]:
                    _found, _osyms = _scope_get(other_scope, f, self.fold)
                    if _found:
                        overlaps, ov = _symbols_overlap(old_scope.get(f, set()), _osyms)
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
            self._index_lease_files(conn, new_id, old["files"])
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
