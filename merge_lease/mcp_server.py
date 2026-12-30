"""Pure-stdlib stdio JSON-RPC 2.0 MCP server for MergeLease (merge-lease-mcp)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, BinaryIO, Dict, List, Optional, Sequence, Tuple

from merge_lease import __version__
from merge_lease.conflicts import check_semantic_conflicts
from merge_lease.handoff import publish_handoff, read_handoff
from merge_lease.store import LeaseError, LeaseStore, PathSecurityError
from merge_lease.symbols import compute_blast_radius

MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
PROTOCOL_VERSION = "2024-11-05"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "claim_scope",
        "description": "Atomically claim a file/symbol lease with monotonic fencing token, TTL reaping, and AST blast-radius warnings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "Unique agent identifier"},
                "repo_root": {"type": "string", "description": "Repository root path (optional)"},
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "symbols": {"type": "array", "items": {"type": "string"}},
                "intent": {"type": "string"},
                "ttl_sec": {"type": "number", "default": 900},
                "worktree": {"type": "string"},
                "allow_blast_radius_overlap": {"type": "boolean", "default": True},
                "key_mode": {"type": "string", "enum": ["auto", "exact", "fold"], "description": "Lease key comparison mode"},
                "reinit": {"type": "boolean", "default": False, "description": "Start a fresh store if the DB is missing or empty while the high-water marker says leases existed"},
            },
            "required": ["agent_id", "files"],
        },
    },
    {
        "name": "heartbeat_lease",
        "description": "Extend an active lease TTL and verify fencing token ownership.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lease_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "extend_sec": {"type": "number", "default": 900},
                "fencing_token": {"type": "integer"},
                "repo_root": {"type": "string"},
            },
            "required": ["lease_id", "agent_id"],
        },
    },
    {
        "name": "release_scope",
        "description": "Release an active file/symbol lease once edits are complete.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lease_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "fencing_token": {"type": "integer"},
                "repo_root": {"type": "string"},
            },
            "required": ["lease_id", "agent_id"],
        },
    },
    {
        "name": "force_release_lease",
        "description": "Operator override for a crashed or abandoned agent: force-release its lease so the scope can be claimed again. The old fencing token stops verifying (MC005).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lease_id": {"type": "string"},
                "released_by": {"type": "string", "description": "Human or CI operator identifier"},
                "reason": {"type": "string"},
                "repo_root": {"type": "string"},
            },
            "required": ["lease_id", "released_by"],
        },
    },
    {
        "name": "reclaim_scope",
        "description": "Take over the scope of a stale lease with a new fencing token. Expired leases can always be reclaimed; an active lease requires force=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lease_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "ttl_sec": {"type": "number", "default": 900},
                "force": {"type": "boolean", "default": False},
                "released_by": {"type": "string"},
                "reason": {"type": "string"},
                "repo_root": {"type": "string"},
            },
            "required": ["lease_id", "agent_id"],
        },
    },
    {
        "name": "verify_fencing_token",
        "description": "Check that a fencing token is still current for paths; fails if a newer holder exists.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "integer", "description": "Fencing token returned by claim_scope"},
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "repo_root": {"type": "string"},
                "key_mode": {"type": "string", "enum": ["auto", "exact", "fold"]},
                "reinit": {"type": "boolean", "default": False},
            },
            "required": ["token", "paths"],
        },
    },
    {
        "name": "list_leases",
        "description": "List active (or all) leases in the repository after reaping expired leases.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {"type": "string"},
                "include_expired": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "compute_blast_radius",
        "description": "Compute Python AST and JS/TS direct/transitive importers and symbol callers for target files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "symbols": {"type": "array", "items": {"type": "string"}},
                "max_depth": {"type": "integer", "default": 3},
            },
            "required": ["files"],
        },
    },
    {
        "name": "check_semantic_conflicts",
        "description": "Run MC001-MC005 pre-merge semantic conflict checks across git worktrees and active leases.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {"type": "string"},
                "worktree_paths": {"type": "array", "items": {"type": "string"}},
                "base_ref": {"type": "string"},
                "fail_on": {"type": "string", "enum": ["high", "medium", "low"], "default": "high"},
            },
        },
    },
    {
        "name": "publish_handoff",
        "description": "Publish a compact ~150-350 token structured handoff brief for the next agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {"type": "string"},
                "from_agent": {"type": "string"},
                "to_agent": {"type": "string"},
                "summary": {"type": "string"},
                "changed_files": {"type": "array", "items": {"type": "string"}},
                "changed_symbols": {"type": "array", "items": {"type": "string"}},
                "open_assumptions": {"type": "array", "items": {"type": "string"}},
                "verification_evidence": {"type": "array", "items": {"type": "string"}},
                "next_actions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["from_agent", "to_agent", "summary"],
        },
    },
    {
        "name": "read_handoff",
        "description": "Read compact structured handoff brief(s) by handoff_id, to_agent, or latest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_root": {"type": "string"},
                "handoff_id": {"type": "string"},
                "to_agent": {"type": "string"},
                "limit": {"type": "integer", "default": 5},
            },
        },
    },
]



def _key_mode(args):
    v = args.get("key_mode")
    if v is None:
        return None
    if not isinstance(v, str) or v.lower() not in ("auto", "exact", "fold"):
        raise ValueError("key_mode must be one of auto, exact, fold")
    return v.lower()


def _reinit(args):
    v = args.get("reinit", False)
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes")
    return bool(v)


class FramingError(ValueError):
    """Raised when an incoming MCP stdio frame has invalid headers or exceeds bounds."""


def read_frame(stream: BinaryIO) -> Tuple[Optional[bytes], str]:
    """Read one JSON-RPC message supporting Content-Length (any header order) or NDJSON.

    Returns (payload_bytes, mode) where mode is 'lsp' or 'ndjson', or (None, '') on EOF.
    """
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, ""
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{") or stripped.startswith(b"["):
            if len(stripped) > MAX_MESSAGE_BYTES:
                raise FramingError("NDJSON message exceeds maximum allowed size")
            return stripped, "ndjson"

        # Header-framed (Content-Length in any order, case-insensitive)
        headers: Dict[str, str] = {}
        line = first_line
        header_count = 0
        while True:
            if line in (b"\r\n", b"\n", b""):
                break
            header_count += 1
            if header_count > 32:
                raise FramingError("Too many headers in MCP frame")
            if b":" not in line:
                raise FramingError(f"Malformed MCP header line: {line!r}")
            k, v = line.split(b":", 1)
            headers[k.decode("ascii", errors="replace").strip().lower()] = v.decode(
                "ascii", errors="replace"
            ).strip()
            line = stream.readline()
            if not line:
                raise FramingError("Unexpected EOF while reading MCP headers")

        if "content-length" not in headers:
            raise FramingError("Missing Content-Length header")
        try:
            length = int(headers["content-length"])
        except ValueError as exc:
            raise FramingError(f"Invalid Content-Length: {headers['content-length']!r}") from exc
        if length <= 0 or length > MAX_MESSAGE_BYTES:
            raise FramingError(f"Content-Length out of bounds: {length}")

        body = stream.read(length)
        if len(body) != length:
            raise FramingError(f"Truncated MCP body: expected {length} bytes, got {len(body)}")
        return body, "lsp"


def write_frame(stream: BinaryIO, payload: Dict[str, Any], mode: str = "lsp") -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if mode == "ndjson":
        stream.write(raw + b"\n")
    else:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    stream.flush()


class MergeLeaseMCPServer:
    """In-process JSON-RPC 2.0 dispatcher for MergeLease tools."""

    def __init__(self, default_repo: str = ".", default_db: Optional[str] = None) -> None:
        self.default_repo = default_repo
        self.default_db = default_db

    def _call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        repo = str(args.get("repo_root") or self.default_repo)
        db = args.get("db_path") or self.default_db

        if name == "claim_scope":
            if "agent_id" not in args or "files" not in args:
                raise ValueError("claim_scope requires 'agent_id' and 'files'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.claim_scope(
                agent_id=str(args["agent_id"]),
                files=list(args["files"]),
                symbols=args.get("symbols") or [],
                intent=str(args.get("intent") or ""),
                ttl_sec=float(args.get("ttl_sec", 900.0)),
                worktree=str(args.get("worktree") or ""),
                allow_blast_radius_overlap=bool(args.get("allow_blast_radius_overlap", True)),
            )

        if name == "heartbeat_lease":
            if "lease_id" not in args or "agent_id" not in args:
                raise ValueError("heartbeat_lease requires 'lease_id' and 'agent_id'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.heartbeat_lease(
                lease_id=str(args["lease_id"]),
                agent_id=str(args["agent_id"]),
                extend_sec=float(args.get("extend_sec", 900.0)),
                fencing_token=args.get("fencing_token"),
            )

        if name == "release_scope":
            if "lease_id" not in args or "agent_id" not in args:
                raise ValueError("release_scope requires 'lease_id' and 'agent_id'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.release_scope(
                lease_id=str(args["lease_id"]),
                agent_id=str(args["agent_id"]),
                fencing_token=args.get("fencing_token"),
            )

        if name == "force_release_lease":
            if "lease_id" not in args or not args.get("released_by"):
                raise ValueError("force_release_lease requires 'lease_id' and 'released_by'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.force_release(
                lease_id=str(args["lease_id"]),
                released_by=str(args["released_by"]),
                reason=str(args.get("reason") or ""),
            )

        if name == "reclaim_scope":
            if "lease_id" not in args or "agent_id" not in args:
                raise ValueError("reclaim_scope requires 'lease_id' and 'agent_id'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.reclaim_scope(
                lease_id=str(args["lease_id"]),
                agent_id=str(args["agent_id"]),
                released_by=str(args.get("released_by") or ""),
                reason=str(args.get("reason") or ""),
                ttl_sec=float(args.get("ttl_sec", 900.0)),
                force=bool(args.get("force", False)),
            )

        if name == "verify_fencing_token":
            if "token" not in args or not args.get("paths"):
                raise ValueError("verify_fencing_token requires 'token' and non-empty 'paths'")
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            res = store.verify_token(int(args["token"]), list(args["paths"]))
            res["fencing_token"] = int(args["token"])
            return res

        if name == "list_leases":
            store = LeaseStore(repo, db_path=db, key_mode=_key_mode(args), reinit=_reinit(args))
            return store.list_leases(include_expired=bool(args.get("include_expired", False)))

        if name == "compute_blast_radius":
            if "files" not in args or not args["files"]:
                raise ValueError("compute_blast_radius requires non-empty 'files'")
            return compute_blast_radius(
                repo_root=repo,
                files=list(args["files"]),
                symbols=args.get("symbols") or [],
                max_depth=int(args.get("max_depth", 3)),
            )

        if name == "check_semantic_conflicts":
            return check_semantic_conflicts(
                repo_root=repo,
                worktree_paths=args.get("worktree_paths"),
                base_ref=args.get("base_ref"),
                db_path=db,
                fail_on=str(args.get("fail_on", "high")),
            )

        if name == "publish_handoff":
            for req in ("from_agent", "to_agent", "summary"):
                if not args.get(req):
                    raise ValueError(f"publish_handoff requires '{req}'")
            return publish_handoff(
                repo_root=repo,
                from_agent=str(args["from_agent"]),
                to_agent=str(args["to_agent"]),
                summary=str(args["summary"]),
                changed_files=args.get("changed_files") or [],
                changed_symbols=args.get("changed_symbols") or [],
                open_assumptions=args.get("open_assumptions") or [],
                verification_evidence=args.get("verification_evidence") or [],
                next_actions=args.get("next_actions") or [],
                db_path=db,
            )

        if name == "read_handoff":
            return read_handoff(
                repo_root=repo,
                handoff_id=args.get("handoff_id"),
                to_agent=args.get("to_agent"),
                limit=int(args.get("limit", 5)),
                db_path=db,
            )

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, msg: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # Notifications have no id and expect no response
        if req_id is None and str(method).startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "merge-lease", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing tool name"},
                }
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Tool arguments must be an object"},
                }
            try:
                result = self._call_tool(tool_name, tool_args)
                # A denied claim / failed heartbeat / failed release is a tool-level
                # error: surface it via isError while keeping the structured payload
                # (holder, expiry, overlapping symbols, remediation) intact.
                denied = isinstance(result, dict) and (
                    result.get("granted") is False or result.get("ok") is False
                )
                if denied and isinstance(result, dict):
                    result.setdefault(
                        "error_code",
                        result.get("rule_id")
                        or ("MC001" if result.get("conflicts") else "MC004"),
                    )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result)}],
                        "structuredContent": result,
                        "isError": bool(denied),
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": str(exc)},
                }
            except (PathSecurityError, LeaseError, ValueError, TypeError) as exc:
                code = "PATH_SECURITY" if isinstance(exc, PathSecurityError) else "INVALID_ARGUMENT"
                payload = {"error": str(exc), "error_code": code}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "structuredContent": payload,
                        "isError": True,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": f"Internal error: {exc}"},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_stdio_server(
    default_repo: str = ".",
    default_db: Optional[str] = None,
    in_stream: Optional[BinaryIO] = None,
    out_stream: Optional[BinaryIO] = None,
) -> None:
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    server = MergeLeaseMCPServer(default_repo=default_repo, default_db=default_db)

    while True:
        try:
            raw, mode = read_frame(inp)
        except FramingError as exc:
            write_frame(
                out,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": str(exc)},
                },
                mode="ndjson",
            )
            continue

        if raw is None:
            break

        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            write_frame(
                out,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
                mode=mode,
            )
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            write_frame(out, resp, mode=mode)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="merge-lease-mcp",
        description="MergeLease stdio JSON-RPC 2.0 MCP server",
    )
    parser.add_argument("--repo", default=".", help="Default repository root")
    parser.add_argument("--db", default=None, help="Optional custom SQLite DB path")
    args = parser.parse_args(argv)
    run_stdio_server(default_repo=args.repo, default_db=args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
