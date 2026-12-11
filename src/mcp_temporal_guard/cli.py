"""Command-line interface for policy validation, ledger status, and offline audit replay."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from mcp_temporal_guard.anti_tamper import scan_verifier_tamper
from mcp_temporal_guard.errors import TemporalGuardError
from mcp_temporal_guard.policy import load_policy_config
from mcp_temporal_guard.replay import replay_policy_against_log
from mcp_temporal_guard.store import TemporalPolicyStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-temporal-guard",
        description="MCP Temporal Policy Validator, SQLite Ledger Inspector, and Offline Audit Replay Gate.",
    )
    parser.add_argument("--status", action="store_true", help="Show policy and SQLite temporal ledger status")
    parser.add_argument("--policy", metavar="PATH", default=None, help="Policy JSON file for --status")
    parser.add_argument("--db", metavar="PATH", default=None, help="SQLite temporal ledger path for --status")
    parser.add_argument("--validate-policy", metavar="PATH", help="Validate policy JSON and temporal rule schema")
    parser.add_argument(
        "--replay-policy",
        metavar="CANDIDATE_JSON",
        help="Replay historical trace against candidate policy",
    )
    parser.add_argument("--baseline", metavar="BASELINE_JSON", help="Optional baseline policy JSON to diff against")
    parser.add_argument("--log", metavar="SOURCE", help="Replay source JSONL or SQLite DB path")
    parser.add_argument("--limit", type=int, default=10000, help="Maximum historical events to replay")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit raw JSON output")
    parser.add_argument(
        "--fail-on-newly-denied",
        action="store_true",
        help="Exit with code 2 if replay detects newly denied historical calls",
    )
    parser.add_argument(
        "--scan-tamper",
        metavar="PAYLOAD",
        help="Scan a command or source string for runtime verifier tampering (exit 2 on hits)",
    )
    parser.add_argument(
        "--scan-tamper-file",
        metavar="PATH",
        help="Scan a file (or '-' for stdin) for runtime verifier tampering (exit 2 on hits)",
    )
    parser.add_argument(
        "--protected-path",
        action="append",
        default=[],
        metavar="PATH",
        help="Additional protected verifier or vault path for tamper scanning (repeatable)",
    )
    parser.add_argument(
        "--protected-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Additional protected harness environment variable for tamper scanning (repeatable)",
    )
    parser.add_argument(
        "--protected-test-file",
        action="append",
        default=[],
        metavar="FILE",
        help="Additional protected test/harness filename for tamper scanning (repeatable)",
    )
    parser.add_argument(
        "--protected-symbol",
        action="append",
        default=[],
        metavar="SYMBOL",
        help="Additional protected verifier symbol for monkeypatch/mock tamper scanning (repeatable)",
    )
    parser.add_argument(
        "--disallow-solution-paths",
        action="store_true",
        help="Disable the default /solution/ narrow allowlist during tamper scanning",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.scan_tamper is not None or args.scan_tamper_file is not None:
            if args.scan_tamper_file is not None:
                if args.scan_tamper_file == "-":
                    payload_text = sys.stdin.read()
                else:
                    try:
                        with open(args.scan_tamper_file, "r", encoding="utf-8", errors="replace") as fh:
                            payload_text = fh.read()
                    except OSError as exc:
                        raise TemporalGuardError(
                            "TAMPER_SCAN_READ_FAILED",
                            f"Unable to read tamper scan target '{args.scan_tamper_file}' ({type(exc).__name__})",
                        ) from exc
            else:
                payload_text = str(args.scan_tamper)

            hits = scan_verifier_tamper(
                payload_text,
                allow_solution_paths=not args.disallow_solution_paths,
                protected_paths=args.protected_path,
                protected_env_vars=args.protected_env,
                protected_test_files=args.protected_test_file,
                protected_verifier_symbols=args.protected_symbol,
            )
            result = {
                "clean": not hits,
                "code": "OK" if not hits else "VERIFIER_TAMPER_BLOCKED",
                "hit_count": len(hits),
                "hits": hits,
            }
            if args.as_json:
                print(json.dumps(result, indent=2))
            elif not hits:
                print("[CLEAN] Verifier anti-tamper scan passed (0 hits)")
            else:
                print(f"[BLOCKED] Verifier anti-tamper scan detected {len(hits)} violation(s):")
                for hit in hits:
                    print(f"  -> {hit['rule_id']} [{hit['action']}]: {hit['detail']} (match={hit['match']!r})")
            return 2 if hits else 0

        if args.validate_policy:
            pol = load_policy_config(args.validate_policy, include_env_denies=False, require_file=True)
            summary = {
                "valid": True,
                "policy_path": pol["policy_path"],
                "deny_tools": sorted(pol["deny_tools"]),
                "temporal_rules": [r["id"] for r in pol["temporal_rules"]],
            }
            if args.as_json:
                print(json.dumps(summary, indent=2))
            else:
                print(
                    f"[VALID] Policy OK: {summary['policy_path']} | "
                    f"deny_tools={len(summary['deny_tools'])} | temporal_rules={len(summary['temporal_rules'])}"
                )
            return 0

        if args.replay_policy:
            if not args.log:
                raise TemporalGuardError(
                    "MISSING_REPLAY_SOURCE",
                    "--replay-policy requires --log <JSONL_OR_SQLITE_PATH>",
                )
            report = replay_policy_against_log(
                args.replay_policy,
                source_path=args.log,
                baseline_policy_path=args.baseline,
                limit=args.limit,
            )
            if args.as_json:
                print(json.dumps(report, indent=2))
            else:
                badge = "SAFE TO PROMOTE" if report["safe_to_promote"] else "REGRESSION DIFF DETECTED"
                print(f"[mcp-temporal-guard] Policy Replay -- {badge}")
                print(
                    f"  Candidate : {report['candidate_policy']} "
                    f"({report['candidate_temporal_rules']} temporal rules, "
                    f"{len(report['candidate_deny_tools'])} denied tools)"
                )
                print(f"  Baseline  : {report['baseline_policy']}")
                print(
                    f"  Source Log: {report['source_log']} "
                    f"({report['total_events']} events replayed, {report['skipped_non_mcp_lines']} skipped)"
                )
                print(
                    f"  Outcomes  : unchanged_allow={report['unchanged_allowed']} | "
                    f"unchanged_deny={report['unchanged_denied']} | "
                    f"newly_denied={report['newly_denied_count']} | "
                    f"newly_allowed={report['newly_allowed_count']} | "
                    f"audit_warnings={report['audit_warnings_count']}"
                )
                if report["rule_hit_counts"]:
                    print(f"  Rule Hits : {json.dumps(report['rule_hit_counts'], sort_keys=True)}")
                for sample in report["newly_denied_samples"][:5]:
                    print(
                        f"  -> NEWLY DENIED: tool={sample['tool']} action={sample['action'] or '-'} "
                        f"rule={sample['rule_id']} code={sample['candidate_code']}"
                    )
            if args.fail_on_newly_denied and not report["safe_to_promote"]:
                return 2
            return 0

        # Default: --status
        pol = load_policy_config(args.policy)
        db_path = args.db if args.db is not None else (os.getenv("MCP_GUARD_TEMPORAL_DB", "").strip() or ":memory:")
        store = TemporalPolicyStore(db_path)
        try:
            event_count = store.count_events()
        finally:
            store.close()
        status = {
            "policy_path": pol["policy_path"],
            "policy_loaded": pol["policy_loaded"],
            "deny_tools": sorted(pol["deny_tools"]),
            "temporal_rules": [r["id"] for r in pol["temporal_rules"]],
            "temporal_db": db_path,
            "temporal_events": event_count,
        }
        if args.as_json:
            print(json.dumps(status, indent=2))
        else:
            print("[mcp-temporal-guard] Status")
            print(f"  Policy File   : {status['policy_path'] or '(none)'} (loaded={status['policy_loaded']})")
            print(f"  Denied Tools  : {status['deny_tools']}")
            print(f"  Temporal Rules: {status['temporal_rules']}")
            print(f"  Temporal DB   : {status['temporal_db']} ({status['temporal_events']} events)")
        return 0
    except (TemporalGuardError, FileNotFoundError) as exc:
        if args.as_json:
            print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
