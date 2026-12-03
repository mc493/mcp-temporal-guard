"""Fail-closed JSON policy loader and First-Order Temporal Logic (FOTL) rule validator."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from mcp_temporal_guard.errors import TemporalGuardError

ALLOWED_TEMPORAL_RULE_TYPES = frozenset({"max_calls_window", "require_prior", "cooldown_after"})
ALLOWED_RULE_MODES = frozenset({"enforce", "audit"})
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def _validate_string_list(
    raw: Any,
    field_name: str,
    policy_path: str,
    *,
    lowercase: bool = False,
) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': '{field_name}' must be a list; failing closed",
        )
    out: List[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': '{field_name}' items must be non-empty strings",
            )
        val = item.strip()
        out.append(val.lower() if lowercase else val)
    return out


def validate_temporal_rule(rule: Any, idx: int, seen_ids: set[str], policy_path: str) -> Dict[str, Any]:
    """Validates and normalizes a single declarative temporal policy rule."""
    if not isinstance(rule, dict):
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': temporal_rules[{idx}] must be an object; failing closed",
        )

    rule_id = str(rule.get("id", "")).strip()
    if not rule_id or not SAFE_IDENT_RE.fullmatch(rule_id):
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': temporal_rules[{idx}].id invalid; failing closed",
        )
    if rule_id in seen_ids:
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': duplicate temporal rule id '{rule_id}'; failing closed",
        )
    seen_ids.add(rule_id)

    rule_type = str(rule.get("type", "")).strip().lower()
    if rule_type not in ALLOWED_TEMPORAL_RULE_TYPES:
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': unsupported temporal rule type '{rule_type}'; failing closed",
        )

    tool = str(rule.get("tool", "")).strip()
    if not tool or not SAFE_IDENT_RE.fullmatch(tool):
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': temporal_rules[{idx}].tool invalid; failing closed",
        )

    mode = str(rule.get("mode", "enforce")).strip().lower()
    if mode not in ALLOWED_RULE_MODES:
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': temporal_rules[{idx}].mode must be enforce|audit",
        )

    per_principal = rule.get("per_principal", False)
    if not isinstance(per_principal, bool):
        raise TemporalGuardError(
            "POLICY_LOAD_FAILED",
            f"Malformed MCP tool policy '{policy_path}': temporal_rules[{idx}].per_principal must be bool",
        )

    actions = _validate_string_list(rule.get("actions"), f"temporal_rules[{idx}].actions", policy_path, lowercase=True)
    normalized: Dict[str, Any] = {
        "id": rule_id,
        "type": rule_type,
        "tool": tool,
        "actions": actions,
        "mode": mode,
        "per_principal": per_principal,
    }

    if rule_type == "max_calls_window":
        max_calls = rule.get("max_calls")
        window_s = rule.get("window_s")
        if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls < 1:
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' max_calls must be int >= 1",
            )
        if not isinstance(window_s, (int, float)) or isinstance(window_s, bool) or float(window_s) <= 0:
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' window_s must be > 0; failing closed",
            )
        normalized["max_calls"] = int(max_calls)
        normalized["window_s"] = float(window_s)

    elif rule_type == "require_prior":
        req_tool = str(rule.get("required_tool", "")).strip()
        if not req_tool or not SAFE_IDENT_RE.fullmatch(req_tool):
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' required_tool invalid; failing closed",
            )
        within_s = rule.get("within_s")
        if not isinstance(within_s, (int, float)) or isinstance(within_s, bool) or float(within_s) <= 0:
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' within_s must be > 0; failing closed",
            )
        req_actions = _validate_string_list(
            rule.get("required_actions"), f"temporal_rules[{idx}].required_actions", policy_path, lowercase=True
        )
        normalized["required_tool"] = req_tool
        normalized["required_actions"] = req_actions
        normalized["within_s"] = float(within_s)

    elif rule_type == "cooldown_after":
        after_tool = str(rule.get("after_tool") or tool).strip()
        if not after_tool or not SAFE_IDENT_RE.fullmatch(after_tool):
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' after_tool invalid; failing closed",
            )
        cooldown_s = rule.get("cooldown_s")
        if not isinstance(cooldown_s, (int, float)) or isinstance(cooldown_s, bool) or float(cooldown_s) <= 0:
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{policy_path}': rule '{rule_id}' cooldown_s must be > 0; failing closed",
            )
        after_actions = _validate_string_list(
            rule.get("after_actions"), f"temporal_rules[{idx}].after_actions", policy_path, lowercase=True
        )
        normalized["after_tool"] = after_tool
        normalized["after_actions"] = after_actions
        normalized["cooldown_s"] = float(cooldown_s)

    return normalized


def load_policy_config(
    policy_path: Optional[str] = None,
    *,
    include_env_denies: bool = True,
    require_file: bool = False,
) -> Dict[str, Any]:
    """Loads deny-lists and declarative temporal rules from env + JSON policy file.

    Fail-closed invariant (EMFILE / Fail2Install defense):
      - When ``require_file=False``, ``FileNotFoundError`` indicates no file policy
        is configured.
      - ANY read error (``OSError`` such as ``EMFILE`` or ``EACCES``), malformed
        JSON, or invalid schema raises ``TemporalGuardError('POLICY_LOAD_FAILED')``
        so policy guardrails never silently fail open.
    """
    denied: set[str] = set()
    if include_env_denies:
        denied.update(
            t.strip()
            for t in os.getenv("MCP_GUARD_DENY_TOOLS", "").split(",")
            if t.strip()
        )

    effective_path = policy_path if policy_path is not None else os.getenv("MCP_GUARD_POLICY_FILE", "").strip()
    temporal_rules: List[Dict[str, Any]] = []
    policy_loaded = False

    if effective_path:
        try:
            with open(effective_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError as exc:
            if require_file:
                raise TemporalGuardError(
                    "POLICY_LOAD_FAILED",
                    f"Policy file not found: '{effective_path}'; failing closed",
                ) from exc
            return {
                "deny_tools": denied,
                "temporal_rules": [],
                "policy_path": effective_path,
                "policy_loaded": False,
            }
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Failed to load MCP tool policy '{effective_path}' ({type(exc).__name__}); failing closed",
            ) from exc

        if not isinstance(data, dict):
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{effective_path}': expected JSON object; failing closed",
            )

        deny_list = data.get("deny_tools", [])
        if not isinstance(deny_list, list):
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{effective_path}': 'deny_tools' must be a list; failing closed",
            )
        for item in deny_list:
            if not isinstance(item, str) or not item.strip():
                raise TemporalGuardError(
                    "POLICY_LOAD_FAILED",
                    f"Malformed MCP tool policy '{effective_path}': 'deny_tools' items must be non-empty strings",
                )
            denied.add(item.strip())

        raw_rules = data.get("temporal_rules", [])
        if not isinstance(raw_rules, list):
            raise TemporalGuardError(
                "POLICY_LOAD_FAILED",
                f"Malformed MCP tool policy '{effective_path}': 'temporal_rules' must be a list; failing closed",
            )
        seen_ids: set[str] = set()
        for idx, rule in enumerate(raw_rules):
            temporal_rules.append(validate_temporal_rule(rule, idx, seen_ids, effective_path))
        policy_loaded = True

    return {
        "deny_tools": denied,
        "temporal_rules": temporal_rules,
        "policy_path": effective_path,
        "policy_loaded": policy_loaded,
    }
