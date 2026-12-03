"""Offline deterministic policy replay engine over historical JSONL or SQLite traces."""

from __future__ import annotations

import json
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from mcp_temporal_guard.errors import TemporalGuardError
from mcp_temporal_guard.guard import ToolValidator
from mcp_temporal_guard.policy import load_policy_config
from mcp_temporal_guard.store import TemporalPolicyStore
from mcp_temporal_guard.validators import ToolSchema

AUDIT_REJECTION_TOPICS = frozenset({"mcp.security.ingress_rejected", "mcp.security.temporal_audit"})


def _parse_event_timestamp(raw_ts: Any, fallback_ts: float) -> float:
    if isinstance(raw_ts, (int, float)):
        return float(raw_ts)
    if isinstance(raw_ts, str) and raw_ts.strip():
        txt = raw_ts.strip()
        try:
            return float(txt)
        except ValueError:
            pass
        try:
            return datetime.fromisoformat(txt.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return fallback_ts


def load_replay_events(
    source_path: str,
    *,
    limit: int = 10000,
    tail_bytes: int = 8 * 1024 * 1024,
) -> Tuple[List[Dict[str, Any]], int]:
    """Loads historical MCP tool invocation records from SQLite or JSONL logs.

    Supported formats:
      - SQLite temporal ledger (``.db``, ``.sqlite``, ``.sqlite3``)
      - Structured governance JSONL (records containing ``tool`` and ``decision``)
      - Security audit JSONL (records with ``topic`` in ``AUDIT_REJECTION_TOPICS``)

    Returns ``(chronological_events, skipped_lines)``.
    """
    p = Path(source_path)
    if not p.exists():
        raise FileNotFoundError(f"Replay source not found: {source_path}")

    if p.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        store = TemporalPolicyStore(str(p))
        return store.query_events(limit=limit), 0

    events: List[Dict[str, Any]] = []
    skipped = 0
    size = p.stat().st_size
    with open(p, "rb") as fh:
        if tail_bytes > 0 and size > tail_bytes:
            fh.seek(size - tail_bytes)
            fh.readline()
        raw_lines = fh.read().decode("utf-8", errors="ignore").splitlines()

    base_ts = time.time() - len(raw_lines)
    for idx, line in enumerate(raw_lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(rec, dict):
            skipped += 1
            continue

        if "tool" in rec and "decision" in rec:
            decision = str(rec.get("decision", "")).strip()
            args_dict = rec.get("args") if isinstance(rec.get("args"), dict) else None
            action = str(rec.get("action") or (args_dict.get("action") if args_dict else "") or "").strip().lower()
            events.append(
                {
                    "ts": _parse_event_timestamp(rec.get("ts", rec.get("timestamp")), base_ts + idx),
                    "principal": str(rec.get("principal", "local-agent"))[:64],
                    "tool": str(rec["tool"]).strip(),
                    "action": action,
                    "decision": decision,
                    "args": args_dict,
                }
            )
            continue

        if rec.get("topic") in AUDIT_REJECTION_TOPICS and isinstance(rec.get("data"), dict):
            data = rec["data"]
            tool = str(data.get("tool", "")).strip()
            if tool:
                code = str(data.get("code", "rejected")).lower()
                events.append(
                    {
                        "ts": _parse_event_timestamp(rec.get("timestamp"), base_ts + idx),
                        "principal": str(data.get("principal", "local-agent"))[:64],
                        "tool": tool,
                        "action": str(data.get("action", "")).strip().lower(),
                        "decision": f"deny:{code}",
                        "args": None,
                    }
                )
                continue

        skipped += 1

    events.sort(key=lambda e: e["ts"])
    if limit > 0 and len(events) > limit:
        events = events[-limit:]
    return events, skipped


def simulate_policy_on_events(
    events: Sequence[Dict[str, Any]],
    policy: Dict[str, Any],
    *,
    validators: Optional[Mapping[str, ToolValidator]] = None,
) -> Tuple[List[Dict[str, Any]], Counter[str]]:
    """Deterministic in-memory SQLite replay of a policy over chronological events."""
    sim_store = TemporalPolicyStore(":memory:")
    rule_hits: Counter[str] = Counter()
    outcomes: List[Dict[str, Any]] = []
    deny_tools = policy.get("deny_tools", set())
    temporal_rules = policy.get("temporal_rules", [])
    validator_map = validators or {}

    try:
        for ev in events:
            tool = ev["tool"]
            action = ev.get("action", "")
            principal = ev.get("principal", "local-agent")
            ts = float(ev["ts"])
            hist_dec = str(ev.get("decision", "allow"))
            hist_was_allow = hist_dec in {"allow", "allow_redacted"}

            # 1. Policy tool denylist
            if tool in deny_tools:
                rule_hits[f"deny_tool:{tool}"] += 1
                outcomes.append(
                    {
                        "event": ev,
                        "allowed": False,
                        "code": "POLICY_DENIED",
                        "rule_id": f"deny_tool:{tool}",
                        "proof": None,
                        "audit_violations": [],
                    }
                )
                sim_store.record_event(
                    tool=tool, action=action, principal=principal, decision="deny", code="POLICY_DENIED", ts=ts
                )
                continue

            # 2. Optional static argument validation when args are present in trace
            if isinstance(ev.get("args"), dict):
                validator = validator_map.get(tool)
                if validator is not None:
                    try:
                        if isinstance(validator, ToolSchema):
                            validator.validate(ev["args"])
                        else:
                            validator(ev["args"])
                    except TemporalGuardError as exc:
                        outcomes.append(
                            {
                                "event": ev,
                                "allowed": False,
                                "code": exc.code,
                                "rule_id": f"validator:{exc.code.lower()}",
                                "proof": None,
                                "audit_violations": [],
                            }
                        )
                        sim_store.record_event(
                            tool=tool, action=action, principal=principal, decision="deny", code=exc.code, ts=ts
                        )
                        continue
            elif (
                not hist_was_allow
                and not hist_dec.startswith("deny:policy_denied")
                and not hist_dec.startswith("deny:temporal_policy_denied")
            ):
                code = hist_dec.split(":", 1)[1].upper() if ":" in hist_dec else "DENIED"
                outcomes.append(
                    {
                        "event": ev,
                        "allowed": False,
                        "code": code,
                        "rule_id": f"historical:{code.lower()}",
                        "proof": None,
                        "audit_violations": [],
                    }
                )
                sim_store.record_event(tool=tool, action=action, principal=principal, decision="deny", code=code, ts=ts)
                continue

            # 3. Declarative first-order temporal rules compiled to SQL
            t_allowed, blocking_proof, all_proofs = sim_store.evaluate_rules(
                temporal_rules,
                tool=tool,
                action=action,
                principal=principal,
                now=ts,
            )
            audit_violations = [p for p in all_proofs if not p["satisfied"] and p["mode"] == "audit"]
            for ap in audit_violations:
                rule_hits[f"audit:{ap['rule_id']}"] += 1

            if not t_allowed and blocking_proof is not None:
                rule_hits[blocking_proof["rule_id"]] += 1
                outcomes.append(
                    {
                        "event": ev,
                        "allowed": False,
                        "code": "TEMPORAL_POLICY_DENIED",
                        "rule_id": blocking_proof["rule_id"],
                        "proof": blocking_proof,
                        "audit_violations": audit_violations,
                    }
                )
                sim_store.record_event(
                    tool=tool,
                    action=action,
                    principal=principal,
                    decision="deny",
                    code="TEMPORAL_POLICY_DENIED",
                    rule_id=blocking_proof["rule_id"],
                    ts=ts,
                )
                continue

            outcomes.append(
                {
                    "event": ev,
                    "allowed": True,
                    "code": "ALLOW",
                    "rule_id": "",
                    "proof": all_proofs[-1] if all_proofs else None,
                    "audit_violations": audit_violations,
                }
            )
            sim_store.record_event(tool=tool, action=action, principal=principal, decision="allow", ts=ts)
    finally:
        sim_store.close()

    return outcomes, rule_hits


def replay_policy_against_log(
    candidate_policy_path: str,
    source_path: str,
    *,
    baseline_policy_path: Optional[str] = None,
    validators: Optional[Mapping[str, ToolValidator]] = None,
    limit: int = 10000,
    max_diff_samples: int = 20,
) -> Dict[str, Any]:
    """Offline deterministic policy replay gate against historical logs.

    Simulates ``candidate_policy_path`` inside an isolated ``':memory:'`` SQLite
    temporal engine and reports newly denied / newly allowed regressions along
    with structured SQL evaluation proofs.
    """
    candidate_policy = load_policy_config(
        candidate_policy_path,
        include_env_denies=False,
        require_file=True,
    )
    events, skipped = load_replay_events(source_path, limit=limit)
    cand_outcomes, rule_hits = simulate_policy_on_events(events, candidate_policy, validators=validators)

    base_outcomes: Optional[List[Dict[str, Any]]] = None
    if baseline_policy_path:
        baseline_policy = load_policy_config(
            baseline_policy_path,
            include_env_denies=False,
            require_file=True,
        )
        base_outcomes, _ = simulate_policy_on_events(events, baseline_policy, validators=validators)

    newly_denied: List[Dict[str, Any]] = []
    newly_allowed: List[Dict[str, Any]] = []
    unchanged_allowed = 0
    unchanged_denied = 0
    audit_warnings = 0

    for idx, c_out in enumerate(cand_outcomes):
        ev = c_out["event"]
        if base_outcomes is not None:
            prev_allowed = base_outcomes[idx]["allowed"]
            prev_decision = base_outcomes[idx]["code"]
        else:
            prev_decision = str(ev.get("decision", "allow"))
            prev_allowed = prev_decision in {"allow", "allow_redacted"}

        audit_warnings += len(c_out["audit_violations"])
        if prev_allowed and not c_out["allowed"]:
            newly_denied.append(
                {
                    "ts": ev["ts"],
                    "principal": ev["principal"],
                    "tool": ev["tool"],
                    "action": ev.get("action", ""),
                    "previous_decision": prev_decision,
                    "candidate_code": c_out["code"],
                    "rule_id": c_out["rule_id"],
                    "proof": c_out["proof"],
                }
            )
        elif not prev_allowed and c_out["allowed"]:
            newly_allowed.append(
                {
                    "ts": ev["ts"],
                    "principal": ev["principal"],
                    "tool": ev["tool"],
                    "action": ev.get("action", ""),
                    "previous_decision": prev_decision,
                    "candidate_code": c_out["code"],
                }
            )
        elif prev_allowed:
            unchanged_allowed += 1
        else:
            unchanged_denied += 1

    return {
        "candidate_policy": candidate_policy_path,
        "baseline_policy": baseline_policy_path or "historical_log_decisions",
        "source_log": source_path,
        "total_events": len(events),
        "skipped_non_mcp_lines": skipped,
        "candidate_deny_tools": sorted(candidate_policy["deny_tools"]),
        "candidate_temporal_rules": len(candidate_policy["temporal_rules"]),
        "unchanged_allowed": unchanged_allowed,
        "unchanged_denied": unchanged_denied,
        "newly_denied_count": len(newly_denied),
        "newly_allowed_count": len(newly_allowed),
        "audit_warnings_count": audit_warnings,
        "rule_hit_counts": dict(rule_hits),
        "newly_denied_samples": newly_denied[:max_diff_samples],
        "newly_allowed_samples": newly_allowed[:max_diff_samples],
        "safe_to_promote": len(newly_denied) == 0,
    }
