"""Command-line interface for MergeLease (merge-lease)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional, Sequence

from merge_lease import __version__
from merge_lease.conflicts import check_semantic_conflicts
from merge_lease.demo import run_demo
from merge_lease.doctor import run_doctor
from merge_lease.store import LeaseError, LeaseStore, PathSecurityError
from merge_lease.symbols import compute_blast_radius


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="merge-lease",
        description="Multi-Agent Symbol Lock & Semantic Conflict CLI (Lite)",
    )
    parser.add_argument("--version", action="version", version=f"merge-lease {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--repo", default=".", help="Path to git repository root")
        p.add_argument("--db", default=None, help="Optional custom SQLite DB path")
        p.add_argument("--key-mode", choices=["auto", "exact", "fold"], default=None, help="Lease key comparison: auto (probe filesystem), exact, or fold case and Unicode normalization")
        p.add_argument("--reinit", action="store_true", help="Start a fresh lease store even if the DB is missing or empty while the high-water marker says leases existed")
        p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # claim
    p_claim = sub.add_parser("claim", help="Atomically claim a file/symbol scope lease")
    add_common(p_claim)
    p_claim.add_argument("--agent", required=True, help="Unique agent identifier")
    p_claim.add_argument("--files", nargs="+", required=True, help="Files to lease")
    p_claim.add_argument("--symbols", nargs="*", default=[], help="Optional symbol scopes")
    p_claim.add_argument("--intent", default="", help="Short description of planned edit")
    p_claim.add_argument("--ttl", type=float, default=900.0, help="Lease TTL in seconds")
    p_claim.add_argument("--worktree", default="", help="Worktree path")
    p_claim.add_argument(
        "--strict-blast-radius",
        action="store_true",
        help="Deny claim if another agent holds a direct import neighbor",
    )

    # heartbeat / renew
    p_hb = sub.add_parser("heartbeat", aliases=["renew"], help="Extend an active lease TTL (never shortens it)")
    add_common(p_hb)
    p_hb.add_argument("--lease-id", required=True, help="Lease ID")
    p_hb.add_argument("--agent", required=True, help="Agent ID")
    p_hb.add_argument("--extend", type=float, default=900.0, help="Extension seconds")
    p_hb.add_argument("--fencing-token", type=int, default=None, help="Expected fencing token")

    # release
    p_rel = sub.add_parser("release", help="Release an active lease")
    add_common(p_rel)
    p_rel.add_argument("--lease-id", required=True, help="Lease ID")
    p_rel.add_argument("--agent", required=True, help="Agent ID")
    p_rel.add_argument("--fencing-token", type=int, default=None, help="Expected fencing token")

    # force-release
    p_fr = sub.add_parser("force-release", help="Operator override: release a lease held by a crashed agent")
    add_common(p_fr)
    p_fr.add_argument("--lease-id", required=True, help="Lease ID to force-release")
    p_fr.add_argument("--by", required=True, dest="released_by", help="Operator identifier (human/CI)")
    p_fr.add_argument("--reason", default="", help="Why the lease is being force-released")

    # reclaim
    p_rc = sub.add_parser("reclaim", help="Take over a stale lease's scope with a new fencing token")
    add_common(p_rc)
    p_rc.add_argument("--lease-id", required=True, help="Stale lease ID")
    p_rc.add_argument("--agent", required=True, help="Agent taking over the scope")
    p_rc.add_argument("--ttl", type=float, default=900.0, help="Lease TTL in seconds")
    p_rc.add_argument("--force", action="store_true", help="Reclaim even if the lease is still active (crashed agent)")
    p_rc.add_argument("--by", default="", dest="released_by", help="Operator identifier")
    p_rc.add_argument("--reason", default="", help="Reason recorded on the old lease")

    # doctor
    p_doc = sub.add_parser("doctor", help="Check git, repo root, lease DB, WAL mode, and setup health")
    add_common(p_doc)

    # status
    p_st = sub.add_parser("status", help="List active (or all) leases")
    add_common(p_st)
    p_st.add_argument("--include-expired", action="store_true", help="Include expired/released")

    # blast-radius
    p_br = sub.add_parser("blast-radius", help="Compute AST import/caller blast radius")
    add_common(p_br)
    p_br.add_argument("--files", nargs="+", required=True, help="Target files")
    p_br.add_argument("--symbols", nargs="*", default=[], help="Optional target symbols")
    p_br.add_argument("--max-depth", type=int, default=3, help="Max transitive depth")

    # check-conflicts
    p_cc = sub.add_parser("check-conflicts", help="Detect pre-merge semantic conflicts")
    add_common(p_cc)
    p_cc.add_argument("--worktrees", nargs="*", default=None, help="Explicit worktree paths")
    p_cc.add_argument("--base", default=None, help="Base git ref for comparison")
    p_cc.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default="high",
        help="Minimum severity that causes exit code 1",
    )

    p_demo = sub.add_parser("demo", help="Run zero-config 2-agent worktree demo")
    p_demo.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # mcp
    p_ver = sub.add_parser("verify", help="Check a fencing token is still current for paths (pre-commit hook)")
    add_common(p_ver)
    p_ver.add_argument("--token", type=int, required=True, help="Fencing token returned by claim")
    p_ver.add_argument("paths", nargs="+", help="Paths about to be committed")

    return parser


LITE_PRO_COMMANDS = ("mcp", "init", "handoff-publish", "handoff-read")
LITE_PRO_OPTIONS = ("--markdown", "--sarif")
LITE_PRO_URL = "https://meitzcraft7.gumroad.com/l/kzzui"


def _lite_pro_refusal(argv):
    """Lite: paid commands/options are names only; explain and exit 2."""
    args = list(sys.argv[1:] if argv is None else argv)
    hit = None
    if args and args[0] in LITE_PRO_COMMANDS:
        hit = "'%s'" % args[0]
    elif args and args[0] == "check-conflicts":
        for a in args[1:]:
            if a.split("=", 1)[0] in LITE_PRO_OPTIONS:
                hit = "check-conflicts %s" % a.split("=", 1)[0]
                break
    if hit is None:
        return None
    sys.stderr.write("merge-lease: %s is part of MergeLease Pro: %s\n" % (hit, LITE_PRO_URL))
    return 2


def _lite_text_report(report):
    """Lite: plain terminal summary of a conflict report (PR Markdown and SARIF are Pro)."""
    summary = report.get("summary", {})
    out = [
        "MergeLease pre-merge check: %s" % str(report.get("status", "pass")).upper(),
        "  worktrees checked: %s (dirty: %s)" % (summary.get("worktrees_checked", 0), summary.get("dirty_worktrees", 0)),
        "  findings: %s (blocking: %s)" % (summary.get("total_findings", 0), summary.get("blocking_findings", 0)),
    ]
    for f in report.get("findings", []):
        sym = (" " + str(f.get("symbol"))) if f.get("symbol") else ""
        out.append("  [%s] %s %s%s: %s" % (f.get("rule_id"), f.get("severity"), f.get("file"), sym, f.get("message")))
    return "\n".join(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    refusal = _lite_pro_refusal(argv)
    if refusal is not None:
        return refusal
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        cmd = args.command

        if cmd == "verify":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.verify_token(args.token, args.paths)
            if args.as_json:
                _print_json(res)
            elif res["ok"]:
                print(f"verify: token {args.token} is current for {', '.join(res['files'])}")
            else:
                for n in res["newer_holders"]:
                    sys.stderr.write(f"verify: newer holder {n['agent_id']} token {n['fencing_token']} on {', '.join(n['files'])} (lease {n['lease_id']})\n")
            return 0 if res["ok"] else 1

        if cmd == "demo":
            res = run_demo()
            if args.as_json:
                _print_json(res)
            else:
                print(f"MergeLease v{__version__} Lite — Zero-Config Multi-Agent Demo")
                print(f"  1. Agent A claim: granted={res['step_1_claim_a_granted']} (token={res['step_1_fencing_token']})")
                print(f"  2. Agent B overlapping claim: granted={res['step_2_overlapping_claim_b_granted']} (blocked by {res['step_2_conflict_rules']})")
                print(f"  3. Agent B neighbor claim: granted={res['step_3_neighbor_claim_b_granted']} (warnings={res['step_3_blast_radius_warnings']})")
                print(f"  4. Pre-merge semantic check: status={res['step_4_pre_merge_status']} (rules={res['step_4_detected_rules']}, findings={res['step_4_findings_count']})")
            return 0

        if cmd == "claim":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.claim_scope(
                agent_id=args.agent,
                files=args.files,
                symbols=args.symbols,
                intent=args.intent,
                ttl_sec=args.ttl,
                worktree=args.worktree,
                allow_blast_radius_overlap=not args.strict_blast_radius,
            )
            if args.as_json:
                _print_json(res)
            else:
                if res["granted"]:
                    ls = res["lease"]
                    print(f"GRANTED lease {ls['lease_id']} (token={ls['fencing_token']}) for {ls['agent_id']}")
                    for w in res["blast_radius_warnings"]:
                        print(f"  WARN [{w['rule_id']}]: {w['message']}")
                else:
                    print(f"BLOCKED claim for {args.agent}:")
                    for c in res["conflicts"]:
                        print(f"  CONFLICT [{c['rule_id']}]: {c['message']}")
                        if c.get("remediation"):
                            print(f"    -> {c['remediation']}")
                    for w in res["blast_radius_warnings"]:
                        print(f"  WARN [{w['rule_id']}]: {w['message']}")
            return 0 if res["granted"] else 1

        if cmd in ("heartbeat", "renew"):
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.heartbeat_lease(
                lease_id=args.lease_id,
                agent_id=args.agent,
                extend_sec=args.extend,
                fencing_token=args.fencing_token,
            )
            if args.as_json:
                _print_json(res)
            else:
                if res["ok"]:
                    print(f"EXTENDED lease {args.lease_id} (expires_at={res['lease']['expires_at']:.1f})")
                else:
                    print(f"FAILED [{res.get('rule_id', 'MC005')}]: {res.get('error')}")
            return 0 if res["ok"] else 1

        if cmd == "release":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.release_scope(
                lease_id=args.lease_id,
                agent_id=args.agent,
                fencing_token=args.fencing_token,
            )
            if args.as_json:
                _print_json(res)
            else:
                if res["ok"]:
                    print(f"RELEASED lease {args.lease_id}")
                else:
                    print(f"FAILED [{res.get('rule_id', 'MC005')}]: {res.get('error')}")
            return 0 if res["ok"] else 1

        if cmd == "force-release":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.force_release(args.lease_id, released_by=args.released_by, reason=args.reason)
            if args.as_json:
                _print_json(res)
            else:
                if res["ok"]:
                    state = "already inactive" if res.get("already_inactive") else "force-released"
                    print(f"{state.upper()} lease {args.lease_id} (status={res['lease']['status']})")
                else:
                    print(f"FAILED [{res.get('rule_id', 'MC005')}]: {res.get('error')}")
            return 0 if res["ok"] else 1

        if cmd == "reclaim":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.reclaim_scope(
                lease_id=args.lease_id,
                agent_id=args.agent,
                released_by=args.released_by,
                reason=args.reason,
                ttl_sec=args.ttl,
                force=args.force,
            )
            if args.as_json:
                _print_json(res)
            else:
                if res["granted"]:
                    ls = res["lease"]
                    print(
                        f"RECLAIMED {args.lease_id} -> lease {ls['lease_id']} "
                        f"(token={ls['fencing_token']}) for {ls['agent_id']}"
                    )
                else:
                    print(f"FAILED [{res.get('error_code', res.get('rule_id', 'MC001'))}]: {res.get('error', '')}")
                    for c in res.get("conflicts", []):
                        print(f"  CONFLICT [{c['rule_id']}]: {c['message']}")
            return 0 if res["granted"] else 1

        if cmd == "doctor":
            res = run_doctor(args.repo, db_path=args.db)
            if args.as_json:
                _print_json(res)
            else:
                print(f"merge-lease {res['version']} doctor: {res['status'].upper()} (root: {res['repo_root']})")
                for c in res["checks"]:
                    print(f"  [{c['status'].upper():4}] {c['check']}: {c['detail']}")
                    if c.get("fix"):
                        print(f"         fix: {c['fix']}")
            return 1 if res["status"] == "fail" else 0

        if cmd == "status":
            store = LeaseStore(args.repo, db_path=args.db, key_mode=getattr(args, "key_mode", None), reinit=getattr(args, "reinit", False))
            res = store.list_leases(include_expired=args.include_expired)
            collisions = store.fold_collisions() if store.fold else []
            if collisions:
                res["fold_collisions"] = collisions
                if not args.as_json:
                    for c in collisions:
                        sys.stderr.write("warning: active leases collide under folded key %s: %s (not merged; release or let expire before relying on fold mode)\n" % (c["folded_key"], ", ".join(i["lease_id"] + " " + i["file"] for i in c["leases"])))
            if args.as_json:
                _print_json(res)
            else:
                print(f"Active leases: {res['active_count']} (repo: {res['repo_root']})")
                for ls in res["leases"]:
                    print(
                        f"  [{ls['status']}] {ls['lease_id']} token={ls['fencing_token']} "
                        f"agent={ls['agent_id']} files={','.join(ls['files'])}"
                        + (f" symbols={','.join(ls['symbols'])}" if ls["symbols"] else "")
                        + (
                            f" expires_in={ls.get('expires_in_sec', 0):.0f}s"
                            if ls["status"] == "active"
                            else ""
                        )
                        + (f" intent={ls['intent']!r}" if ls["intent"] else "")
                    )
            return 0

        if cmd == "blast-radius":
            res = compute_blast_radius(
                repo_root=args.repo,
                files=args.files,
                symbols=args.symbols,
                max_depth=args.max_depth,
            )
            if args.as_json:
                _print_json(res)
            else:
                print(f"Blast radius for {', '.join(res['target_files'])}:")
                print(f"  Direct importers ({len(res['direct_importers'])}): {', '.join(res['direct_importers']) or 'none'}")
                print(f"  Transitive impacted: {res['impacted_file_count']} file(s)")
                print(f"  Direct dependencies ({len(res['direct_dependencies'])}): {', '.join(res['direct_dependencies']) or 'none'}")
            return 0

        if cmd == "check-conflicts":
            report = check_semantic_conflicts(
                repo_root=args.repo,
                worktree_paths=args.worktrees,
                base_ref=args.base,
                db_path=args.db,
                fail_on=args.fail_on,
            )
            if args.as_json:
                _print_json(report)
            else:
                print(_lite_text_report(report))
            return 0 if report["status"] == "pass" else 1

        parser.error(f"Unknown command: {cmd}")
        return 2
    except (PathSecurityError, LeaseError, ValueError) as exc:
        if getattr(args, "as_json", False):
            _print_json({"error": str(exc)})
        else:
            sys.stderr.write(f"error: {exc}\n")
        return 2
    except Exception as exc:
        if getattr(args, "as_json", False):
            _print_json({"error": str(exc)})
        else:
            sys.stderr.write(f"internal error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
