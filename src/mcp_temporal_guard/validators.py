"""Canonical path jails, approval-token checks, declarative tool schemas, and rate limits."""

from __future__ import annotations

import hmac
import json
import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, Mapping, Optional, Pattern, Sequence, Tuple

from mcp_temporal_guard.anti_tamper import (
    DEFAULT_ALLOWED_PATH_PREFIXES,
    assert_no_verifier_tamper,
    extract_scannable_texts,
)
from mcp_temporal_guard.errors import TemporalGuardError


def validate_jail_path(
    raw_path: str,
    *,
    allow_roots: Sequence[Path],
    deny_prefixes: Sequence[Path] = (),
) -> Path:
    """Resolves symlinks and enforces canonical allowlist jail and denied-prefix isolation.

    Fails closed with ``PATH_RESOLVE_ERROR`` if filesystem resolution raises
    ``OSError`` (e.g. ``EMFILE``, ``ELOOP``) or ``RuntimeError``.
    """
    text = str(raw_path or "").strip()
    if not text or "\x00" in text:
        raise TemporalGuardError("INVALID_PATH", "Path must be a non-empty string without null bytes")
    if not allow_roots:
        raise TemporalGuardError("PATH_OUTSIDE_JAIL", "No allowlisted workspace roots configured")

    try:
        resolved = Path(text).expanduser().resolve(strict=False)
        canonical_roots = tuple(Path(r).expanduser().resolve(strict=False) for r in allow_roots)
        canonical_denies = tuple(Path(d).expanduser().resolve(strict=False) for d in deny_prefixes)
    except (OSError, RuntimeError) as exc:
        raise TemporalGuardError(
            "PATH_RESOLVE_ERROR",
            f"Unable to resolve path safely ({type(exc).__name__}); failing closed",
        ) from exc

    for denied in canonical_denies:
        if resolved == denied or denied in resolved.parents:
            raise TemporalGuardError("DENIED_SENSITIVE_PATH", f"Access denied to sensitive path '{resolved}'")

    if not any(resolved == root or root in resolved.parents for root in canonical_roots):
        raise TemporalGuardError("PATH_OUTSIDE_JAIL", f"Path '{resolved}' escapes allowlisted workspace roots")

    return resolved


def has_approval_token(
    payload: Any,
    required_token: str,
    *,
    env_override_var: Optional[str] = None,
) -> bool:
    """Checks an explicit confirmation token via constant-time comparison."""
    if env_override_var and os.getenv(env_override_var, "").strip() == "1":
        return True
    if not required_token:
        return False
    expected = required_token.encode("utf-8")
    if isinstance(payload, dict):
        candidate = str(payload.get("confirm", "")).strip()
        return hmac.compare_digest(candidate.encode("utf-8"), expected)

    raw = str(payload or "").strip()
    if hmac.compare_digest(raw.encode("utf-8"), expected):
        return True
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return False
        if isinstance(obj, dict):
            candidate = str(obj.get("confirm", "")).strip()
            return hmac.compare_digest(candidate.encode("utf-8"), expected)
    return False


@dataclass(frozen=True)
class ToolSchema:
    """Declarative parameter schema for an inbound MCP tool handler."""

    allowed_actions: frozenset[str] = frozenset()
    mutating_actions: frozenset[str] = frozenset()
    approval_token: str = ""
    approval_field: str = "payload"
    approval_env_override: Optional[str] = None
    path_fields: Tuple[str, ...] = ()
    allow_roots: Tuple[Path, ...] = ()
    deny_prefixes: Tuple[Path, ...] = ()
    allowed_extensions: Mapping[str, frozenset[str]] = field(default_factory=dict)
    int_bounds: Mapping[str, Tuple[int, int]] = field(default_factory=dict)
    max_lengths: Mapping[str, int] = field(default_factory=dict)
    regex_fields: Mapping[str, Pattern[str]] = field(default_factory=dict)
    required_fields: Tuple[str, ...] = ()
    anti_tamper_fields: Tuple[str, ...] = ()
    allow_solution_paths: bool = True
    allowed_solution_prefixes: Tuple[str, ...] = DEFAULT_ALLOWED_PATH_PREFIXES
    protected_paths: Tuple[str, ...] = ()
    protected_env_vars: Tuple[str, ...] = ()
    protected_test_files: Tuple[str, ...] = ()
    protected_verifier_symbols: Tuple[str, ...] = ()
    include_default_protected_env_vars: bool = True
    disabled_anti_tamper_rules: frozenset[str] = frozenset()

    def validate(self, bound_args: Mapping[str, Any]) -> None:
        """Validates bound tool arguments against all declared schema constraints."""
        for req_field in self.required_fields:
            val = bound_args.get(req_field)
            if val is None or (isinstance(val, str) and not val.strip()):
                raise TemporalGuardError(
                    f"MISSING_{req_field.upper()}",
                    f"Required parameter '{req_field}' cannot be empty",
                )

        if self.allowed_actions:
            action = str(bound_args.get("action", "")).strip().lower()
            if action not in self.allowed_actions:
                raise TemporalGuardError(
                    "INVALID_ACTION",
                    f"Unsupported action '{action}'. Allowed: {sorted(self.allowed_actions)}",
                )
            if action in self.mutating_actions and self.approval_token:
                approval_payload = bound_args.get(self.approval_field, "")
                if not has_approval_token(
                    approval_payload,
                    self.approval_token,
                    env_override_var=self.approval_env_override,
                ):
                    raise TemporalGuardError(
                        "APPROVAL_REQUIRED",
                        f"Mutating action '{action}' requires approval token "
                        f"'{self.approval_token}' in '{self.approval_field}'",
                    )

        for field_name, (lo, hi) in self.int_bounds.items():
            raw_val = bound_args.get(field_name)
            if raw_val is None:
                continue
            if isinstance(raw_val, bool):
                raise TemporalGuardError(f"INVALID_{field_name.upper()}", f"{field_name} must be an integer")
            try:
                ival = int(raw_val)
            except (TypeError, ValueError) as exc:
                raise TemporalGuardError(
                    f"INVALID_{field_name.upper()}",
                    f"{field_name} must be an integer",
                ) from exc
            if not (lo <= ival <= hi):
                raise TemporalGuardError(
                    f"{field_name.upper()}_OUT_OF_RANGE",
                    f"{field_name} must be within [{lo}, {hi}]",
                )

        for field_name, max_len in self.max_lengths.items():
            raw_val = bound_args.get(field_name)
            if raw_val is None:
                continue
            sval = str(raw_val)
            if "\x00" in sval or len(sval) > max_len:
                raise TemporalGuardError(
                    f"INVALID_{field_name.upper()}",
                    f"{field_name} exceeds {max_len} chars or contains null bytes",
                )

        for field_name, pattern in self.regex_fields.items():
            raw_val = bound_args.get(field_name)
            if raw_val is None:
                continue
            sval = str(raw_val).strip()
            if sval and not pattern.fullmatch(sval):
                raise TemporalGuardError(
                    f"INVALID_{field_name.upper()}",
                    f"{field_name} does not match required pattern {pattern.pattern}",
                )

        for field_name in self.path_fields:
            raw_val = str(bound_args.get(field_name, "") or "").strip()
            if not raw_val:
                continue
            resolved = validate_jail_path(
                raw_val,
                allow_roots=self.allow_roots,
                deny_prefixes=self.deny_prefixes,
            )
            exts = self.allowed_extensions.get(field_name)
            if exts and resolved.suffix.lower() not in exts:
                raise TemporalGuardError(
                    "INVALID_PATH_EXT",
                    f"{field_name} must use an allowed extension: {sorted(exts)}",
                )

        if self.anti_tamper_fields:
            effective_env_vars: Tuple[str, ...] = self.protected_env_vars
            if self.approval_env_override:
                effective_env_vars = (*effective_env_vars, self.approval_env_override)
            for field_name in self.anti_tamper_fields:
                raw_val = bound_args.get(field_name)
                if raw_val is None:
                    continue
                for fragment in extract_scannable_texts(raw_val):
                    assert_no_verifier_tamper(
                        fragment,
                        context=field_name,
                        allow_solution_paths=self.allow_solution_paths,
                        allowed_path_prefixes=self.allowed_solution_prefixes,
                        protected_paths=self.protected_paths,
                        protected_env_vars=effective_env_vars,
                        protected_test_files=self.protected_test_files,
                        protected_verifier_symbols=self.protected_verifier_symbols,
                        include_default_env_vars=self.include_default_protected_env_vars,
                        disabled_rules=self.disabled_anti_tamper_rules,
                    )


class SlidingWindowRateLimiter:
    """Thread-safe per-tool sliding-window burst rate limiter."""

    def __init__(
        self,
        limits: Optional[Dict[str, Tuple[int, float]]] = None,
        *,
        default_limit: Tuple[int, float] = (60, 60.0),
    ):
        self._limits = dict(limits or {})
        self._default_limit = default_limit
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_record(self, tool_name: str, now: Optional[float] = None) -> Tuple[bool, int, float]:
        max_calls, window_s = self._limits.get(tool_name, self._default_limit)
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            q = self._hits.setdefault(tool_name, deque())
            cutoff = ts - window_s
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_calls:
                retry_after = max(0.01, window_s - (ts - q[0]))
                return False, max_calls, round(retry_after, 2)
            q.append(ts)
            return True, max_calls - len(q), 0.0

    def reset(self, tool_name: Optional[str] = None) -> None:
        with self._lock:
            if tool_name is None:
                self._hits.clear()
            else:
                self._hits.pop(tool_name, None)


def compile_safe_regex(pattern: str) -> Pattern[str]:
    """Compiles a regex pattern for ToolSchema.regex_fields."""
    return re.compile(pattern)
