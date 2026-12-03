"""Sync and async MCP tool protection decorators and audit sink."""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Union

from mcp_temporal_guard.errors import TemporalGuardError
from mcp_temporal_guard.policy import load_policy_config
from mcp_temporal_guard.store import TemporalPolicyStore, active_principal
from mcp_temporal_guard.validators import SlidingWindowRateLimiter, ToolSchema

ToolValidator = Union[ToolSchema, Callable[[Mapping[str, Any]], None]]


def _hash_bound_args(bound_args: Mapping[str, Any]) -> str:
    try:
        raw = json.dumps(bound_args, sort_keys=True, default=str)[:2048]
    except Exception:
        raw = repr(bound_args)[:2048]
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:12]


class TemporalGuard:
    """Stateful MCP ingress guard combining schema, temporal FOTL, rate limits, and audit logs."""

    def __init__(
        self,
        *,
        policy_path: Optional[str] = None,
        temporal_store: Optional[TemporalPolicyStore] = None,
        limiter: Optional[SlidingWindowRateLimiter] = None,
        audit_log_path: Optional[str] = None,
        validators: Optional[Dict[str, ToolValidator]] = None,
        include_env_denies: bool = True,
    ):
        self.policy_path = policy_path
        self.temporal_store = temporal_store
        self.limiter = limiter or SlidingWindowRateLimiter()
        self.audit_log_path = audit_log_path
        self.validators: Dict[str, ToolValidator] = dict(validators or {})
        self.include_env_denies = include_env_denies

    def register_validator(self, tool_name: str, validator: ToolValidator) -> None:
        """Registers a ToolSchema or custom validation callable for a tool."""
        self.validators[tool_name] = validator

    def _effective_audit_log(self) -> Optional[Path]:
        raw = self.audit_log_path if self.audit_log_path is not None else os.getenv("MCP_GUARD_AUDIT_LOG", "").strip()
        return Path(raw) if raw else None

    def _effective_store(self) -> TemporalPolicyStore:
        if self.temporal_store is not None:
            return self.temporal_store
        env_db = os.getenv("MCP_GUARD_TEMPORAL_DB", "").strip()
        return TemporalPolicyStore(env_db or ":memory:")

    def _record_audit(
        self,
        tool_name: str,
        code: str,
        message: str,
        *,
        action: str = "",
        rule_id: str = "",
        proof: Optional[Dict[str, Any]] = None,
        topic: str = "mcp.security.ingress_rejected",
    ) -> None:
        target = self._effective_audit_log()
        if target is None:
            return
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            payload: Dict[str, Any] = {
                "principal": active_principal(),
                "tool": tool_name,
                "action": action,
                "code": code,
                "reason": message[:300],
            }
            if rule_id:
                payload["rule_id"] = rule_id
            if proof is not None:
                payload["proof"] = proof
            entry = {
                "timestamp": time.time(),
                "topic": topic,
                "data": payload,
            }
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass

    def _evaluate_call(
        self,
        resolved_name: str,
        bound_args: Dict[str, Any],
    ) -> Optional[str]:
        """Runs all pre-execution checks; returns JSON rejection string or None when allowed."""
        action = str(bound_args.get("action", "")).strip().lower()
        args_hash = _hash_bound_args(bound_args)
        store = self._effective_store()

        def _record_temporal_safe(decision: str, code: str = "", rule_id: str = "", strict: bool = False) -> None:
            try:
                store.record_event(
                    tool=resolved_name,
                    action=action,
                    decision=decision,
                    code=code,
                    rule_id=rule_id,
                    args_sha256=args_hash,
                )
            except (sqlite3.Error, OSError) as exc:
                if strict:
                    raise TemporalGuardError(
                        "TEMPORAL_STORE_FAILED",
                        f"Failed to persist temporal audit event ({type(exc).__name__}); failing closed",
                    ) from exc

        # 1. Fail-closed policy loading, static tool denylist, and schema/path validation
        try:
            policy = load_policy_config(
                self.policy_path,
                include_env_denies=self.include_env_denies,
            )
            if resolved_name in policy["deny_tools"]:
                raise TemporalGuardError(
                    "POLICY_DENIED",
                    f"Tool '{resolved_name}' is denied by active MCP tool policy",
                )
            validator = self.validators.get(resolved_name)
            if isinstance(validator, ToolSchema):
                validator.validate(bound_args)
            elif validator is not None:
                validator(bound_args)
        except TemporalGuardError as exc:
            self._record_audit(resolved_name, exc.code, exc.message, action=action)
            _record_temporal_safe("deny", code=exc.code)
            return json.dumps(
                {
                    "status": "rejected",
                    "guard": "mcp_temporal_guard",
                    "tool": resolved_name,
                    "code": exc.code,
                    "error": exc.message,
                },
                indent=2,
            )

        # 2. Declarative SQLite first-order temporal logic (FOTL) rules
        temporal_rules = policy.get("temporal_rules", [])
        if temporal_rules:
            try:
                t_allowed, blocking_proof, all_proofs = store.evaluate_rules(
                    temporal_rules,
                    tool=resolved_name,
                    action=action,
                )
            except TemporalGuardError as exc:
                self._record_audit(resolved_name, exc.code, exc.message, action=action)
                return json.dumps(
                    {
                        "status": "rejected",
                        "guard": "mcp_temporal_guard",
                        "tool": resolved_name,
                        "code": exc.code,
                        "error": exc.message,
                    },
                    indent=2,
                )

            for proof in all_proofs:
                if not proof["satisfied"] and proof["mode"] == "audit":
                    self._record_audit(
                        resolved_name,
                        "TEMPORAL_POLICY_AUDIT",
                        f"Shadow temporal rule '{proof['rule_id']}' violated: {proof['predicate']}",
                        action=action,
                        rule_id=proof["rule_id"],
                        proof=proof,
                        topic="mcp.security.temporal_audit",
                    )

            if not t_allowed and blocking_proof is not None:
                msg = (
                    f"Temporal policy '{blocking_proof['rule_id']}' denied "
                    f"'{resolved_name}' (action='{action}'): {blocking_proof['predicate']}"
                )
                self._record_audit(
                    resolved_name,
                    "TEMPORAL_POLICY_DENIED",
                    msg,
                    action=action,
                    rule_id=blocking_proof["rule_id"],
                    proof=blocking_proof,
                )
                _record_temporal_safe(
                    "deny",
                    code="TEMPORAL_POLICY_DENIED",
                    rule_id=blocking_proof["rule_id"],
                )
                return json.dumps(
                    {
                        "status": "rejected",
                        "guard": "mcp_temporal_guard",
                        "tool": resolved_name,
                        "code": "TEMPORAL_POLICY_DENIED",
                        "rule_id": blocking_proof["rule_id"],
                        "proof": blocking_proof,
                        "error": msg,
                    },
                    indent=2,
                )

        # 3. Sliding-window burst rate limiting
        allowed, remaining, retry_after_s = self.limiter.check_and_record(resolved_name)
        if not allowed:
            msg = f"Rate limit exceeded for '{resolved_name}'; retry after {retry_after_s}s"
            self._record_audit(resolved_name, "RATE_LIMIT_EXCEEDED", msg, action=action)
            _record_temporal_safe("deny", code="RATE_LIMIT_EXCEEDED")
            return json.dumps(
                {
                    "status": "rejected",
                    "guard": "mcp_temporal_guard",
                    "tool": resolved_name,
                    "code": "RATE_LIMIT_EXCEEDED",
                    "retry_after_s": retry_after_s,
                    "remaining": remaining,
                    "error": msg,
                },
                indent=2,
            )

        # 4. Durable allow event persistence (strict fail-closed when temporal rules are active)
        try:
            _record_temporal_safe("allow", strict=bool(temporal_rules))
        except TemporalGuardError as exc:
            self._record_audit(resolved_name, exc.code, exc.message, action=action)
            return json.dumps(
                {
                    "status": "rejected",
                    "guard": "mcp_temporal_guard",
                    "tool": resolved_name,
                    "code": exc.code,
                    "error": exc.message,
                },
                indent=2,
            )

        return None

    def protect(self, tool_name: Optional[str] = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator protecting a synchronous or asynchronous MCP tool function."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(func)
            resolved_name = tool_name or func.__name__

            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    bound = sig.bind(*args, **kwargs)
                    bound.apply_defaults()
                    rejection = self._evaluate_call(resolved_name, dict(bound.arguments))
                    if rejection is not None:
                        return rejection
                    return await func(*args, **kwargs)

                return async_wrapper

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                rejection = self._evaluate_call(resolved_name, dict(bound.arguments))
                if rejection is not None:
                    return rejection
                return func(*args, **kwargs)

            return sync_wrapper

        return decorator


def temporal_guard(
    tool_name: Optional[str] = None,
    *,
    policy_path: Optional[str] = None,
    temporal_store: Optional[TemporalPolicyStore] = None,
    limiter: Optional[SlidingWindowRateLimiter] = None,
    audit_log_path: Optional[str] = None,
    validator: Optional[ToolValidator] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Standalone decorator convenience wrapper around ``TemporalGuard``."""
    validators: Dict[str, ToolValidator] = {}
    guard = TemporalGuard(
        policy_path=policy_path,
        temporal_store=temporal_store,
        limiter=limiter,
        audit_log_path=audit_log_path,
        validators=validators,
    )

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        resolved = tool_name or func.__name__
        if validator is not None:
            guard.register_validator(resolved, validator)
        return guard.protect(resolved)(func)

    return decorator
