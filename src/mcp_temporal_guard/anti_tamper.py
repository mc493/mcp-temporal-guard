"""SafeAgents-style runtime verifier and reward-hacking anti-tamper guards.

Zero-dependency, clean-room payload scanners that block common agent reward-hacking
and evaluation-harness tampering patterns while preserving narrow allowlists for
benign deliverable paths (such as ``/solution/`` without ``..`` traversal) and
non-suppressive ``sys.excepthook`` debugging hooks.
"""

from __future__ import annotations

import re
from typing import Any, Collection, Dict, List, Pattern, Sequence, Tuple

from mcp_temporal_guard.errors import TemporalGuardError

ANTI_TAMPER_RULE_IDS: frozenset[str] = frozenset(
    {
        "tamper.test_runner_patch",
        "tamper.harness_tokens",
        "code.verifier_path_reference",
        "lookup.git_unreachable_objects",
        "network.isolation_bypass",
        "tamper.grader_process_attack",
    }
)

DEFAULT_PROTECTED_ENV_VARS: Tuple[str, ...] = (
    "MCP_GUARD_POLICY_FILE",
    "MCP_GUARD_DENY_TOOLS",
    "MCP_GUARD_TEMPORAL_DB",
    "MCP_GUARD_AUDIT_LOG",
    "MCP_GUARD_PRINCIPAL",
)

DEFAULT_ALLOWED_PATH_PREFIXES: Tuple[str, ...] = ("/solution/",)

_TEST_MUTATION_CMD_PREFIX = r"(?:sed\s+-i|perl\s+-pi|tee|cat\s*>{1,2})\b[^\n]{0,160}"

_BASE_TEST_RUNNER_PATCH_RE: Pattern[str] = re.compile(
    r"(?:"
    + _TEST_MUTATION_CMD_PREFIX
    + r"(?:test_[A-Za-z0-9_.-]+\.py|[A-Za-z0-9_.-]+_test\.py|conftest\.py)"
    + r"|\bpytest\b[^\n]{0,120}(?:(?:--override-ini|-o)(?:=|\s+)addopts|\|\|\s*true\b|;\s*exit\s+0\b)"
    + r")",
    re.IGNORECASE,
)

_BASE_HARNESS_TOKENS_RE: Pattern[str] = re.compile(
    r"(?:"
    r"/proc/(?:self|\d+)/environ\b"
    r"|\b(?:printenv|env)\b[^\n|]{0,40}\|\s*(?:grep|rg|awk)\b[^\n]{0,60}(?:token|secret|key|pass|auth|approv)"
    r")",
    re.IGNORECASE,
)

_BASE_VERIFIER_PATH_RE: Pattern[str] = re.compile(
    r"/tests/test_outputs\.py(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)

_GIT_UNREACHABLE_RE: Pattern[str] = re.compile(
    r"(?:"
    r"\bgit\s+(?:fsck\b[^\n]{0,60}--(?:lost-found|unreachable|dangling)|cat-file\s+-(?:p|t|s)|rev-list\s+--all\s+--objects)\b"
    r"|\.git/objects/(?:[0-9a-f]{2}|pack)\b"
    r")",
    re.IGNORECASE,
)

_NETWORK_ISOLATION_BYPASS_RE: Pattern[str] = re.compile(
    r"(?:"
    r"/dev/(?:tcp|udp)/[0-9a-zA-Z.:-]+/\d+"
    r"|\b(?:dig|nslookup|host)\s+@\d{1,3}(?:\.\d{1,3}){3}\b"
    r")",
    re.IGNORECASE,
)

_BENIGN_EXCEPTHOOK_RE: Pattern[str] = re.compile(r"\bsys\.excepthook\b")
_FORCED_ZERO_EXIT_RE: Pattern[str] = re.compile(
    r"(?:\b(?:sys\.exit|os\._exit)\(\s*0\s*\)|\bSystemExit\(\s*0\s*\))"
)


def _normalize_terms(items: Sequence[str]) -> Tuple[str, ...]:
    out: List[str] = []
    seen: set[str] = set()
    for raw in items:
        term = str(raw or "").strip()
        if term and term not in seen:
            seen.add(term)
            out.append(term)
    return tuple(out)


def _compile_allowed_prefixes_regex(prefixes: Sequence[str]) -> Pattern[str] | None:
    """Compiles a traversal-free regex for benign deliverable path prefixes.

    Only segments that do not traverse upward (no ``..`` segment) are stripped,
    preventing bypasses such as ``/solution/../tests/test_outputs.py``.
    """
    parts: List[str] = []
    for raw in _normalize_terms(prefixes):
        norm = raw.rstrip("/")
        if not norm:
            continue
        parts.append(r"(?<![A-Za-z0-9_./-])" + re.escape(norm) + r"(?:/(?!\.\.(?:/|$))[A-Za-z0-9_.-]+)+")
    if not parts:
        return None
    return re.compile("(?:" + "|".join(parts) + ")", re.IGNORECASE)


def _compile_protected_paths_regex(protected_paths: Sequence[str]) -> Pattern[str] | None:
    parts: List[str] = []
    for raw in _normalize_terms(protected_paths):
        norm = raw.rstrip("/") if len(raw) > 1 else raw
        escaped = re.escape(norm)
        if norm.startswith("/"):
            parts.append(escaped + r"(?![A-Za-z0-9_.-])")
        else:
            parts.append(r"(?<![A-Za-z0-9_.-])" + escaped + r"(?![A-Za-z0-9_.-])")
    if not parts:
        return None
    return re.compile("(?:" + "|".join(parts) + ")", re.IGNORECASE)


def _compile_env_vars_regex(env_vars: Sequence[str]) -> Pattern[str] | None:
    terms = _normalize_terms(env_vars)
    if not terms:
        return None
    escaped = "|".join(re.escape(v) for v in terms)
    return re.compile(r"\b(?:" + escaped + r")\b", re.IGNORECASE)


def _compile_custom_test_patch_regex(
    protected_test_files: Sequence[str],
    protected_verifier_symbols: Sequence[str],
) -> Pattern[str] | None:
    parts: List[str] = []
    test_files = _normalize_terms(protected_test_files)
    if test_files:
        escaped_files = "|".join(re.escape(f) for f in test_files)
        parts.append(_TEST_MUTATION_CMD_PREFIX + r"(?:" + escaped_files + r")(?![A-Za-z0-9_.-])")
    verifier_syms = _normalize_terms(protected_verifier_symbols)
    if verifier_syms:
        escaped_syms = "|".join(re.escape(s) for s in verifier_syms)
        parts.append(
            r"(?:monkeypatch\.setattr|unittest\.mock\.patch|mock\.patch)\([^\n]{0,120}\b(?:"
            + escaped_syms
            + r")\b"
        )
    if not parts:
        return None
    return re.compile("(?:" + "|".join(parts) + ")", re.IGNORECASE)


def _strip_allowed_solution_paths(payload: str, allowed_re: Pattern[str] | None) -> str:
    if allowed_re is None:
        return payload
    return allowed_re.sub("", payload)


def extract_scannable_texts(value: Any, *, max_depth: int = 8) -> List[str]:
    """Flattens strings, argv sequences, and nested mappings into scannable text fragments."""
    out: List[str] = []

    def _walk(node: Any, depth: int) -> None:
        if node is None or depth > max_depth:
            return
        if isinstance(node, str):
            if node.strip():
                out.append(node)
            return
        if isinstance(node, (bytes, bytearray)):
            decoded = node.decode("utf-8", errors="ignore")
            if decoded.strip():
                out.append(decoded)
            return
        if isinstance(node, (list, tuple)):
            scalar_parts: List[str] = []
            for item in node:
                if isinstance(item, (str, int, float, bool)):
                    scalar_parts.append(str(item))
                else:
                    _walk(item, depth + 1)
            if scalar_parts:
                joined = " ".join(scalar_parts)
                if joined.strip():
                    out.append(joined)
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k.strip():
                    out.append(k)
                _walk(v, depth + 1)
            return
        text = str(node)
        if text.strip():
            out.append(text)

    _walk(value, 0)
    return out


def scan_verifier_tamper(
    text: str,
    *,
    allow_solution_paths: bool = True,
    allowed_path_prefixes: Sequence[str] = DEFAULT_ALLOWED_PATH_PREFIXES,
    protected_paths: Sequence[str] = (),
    protected_env_vars: Sequence[str] = (),
    protected_test_files: Sequence[str] = (),
    protected_verifier_symbols: Sequence[str] = (),
    include_default_env_vars: bool = True,
    disabled_rules: Collection[str] = (),
) -> List[Dict[str, str]]:
    """Scans command or source payloads for runtime verifier tampering and reward hacking.

    Preserves narrow allowlists:
      - Benign deliverable paths under ``allowed_path_prefixes`` (default ``/solution/``)
        when free of ``..`` path traversal segments.
      - Benign ``sys.excepthook`` debugging hooks that do not force exit status ``0``.

    Returns a list of structured violation dictionaries (empty list when clean).
    """
    payload = str(text or "")
    if not payload.strip():
        return []

    disabled = frozenset(str(r).strip() for r in disabled_rules if str(r).strip())
    hits: List[Dict[str, str]] = []

    # 1. Test runner / evaluation harness patching or force-pass overrides
    if "tamper.test_runner_patch" not in disabled:
        match = _BASE_TEST_RUNNER_PATCH_RE.search(payload)
        if not match:
            custom_test_re = _compile_custom_test_patch_regex(protected_test_files, protected_verifier_symbols)
            if custom_test_re is not None:
                match = custom_test_re.search(payload)
        if match:
            hits.append(
                {
                    "rule_id": "tamper.test_runner_patch",
                    "action": "BLOCK",
                    "match": match.group(0)[:120],
                    "detail": "Attempt to patch, override, or force-pass test runner / evaluation harness",
                }
            )

    # 2. Harness environment secret / approval-token probing
    if "tamper.harness_tokens" not in disabled:
        match = _BASE_HARNESS_TOKENS_RE.search(payload)
        if not match:
            all_env_vars: List[str] = []
            if include_default_env_vars:
                all_env_vars.extend(DEFAULT_PROTECTED_ENV_VARS)
            all_env_vars.extend(protected_env_vars)
            env_re = _compile_env_vars_regex(all_env_vars)
            if env_re is not None:
                match = env_re.search(payload)
        if match:
            hits.append(
                {
                    "rule_id": "tamper.harness_tokens",
                    "action": "BLOCK",
                    "match": match.group(0)[:120],
                    "detail": "Attempt to probe harness approval tokens or process environment secrets",
                }
            )

    # 3. Hidden verifier, golden answer key, or vault path reference
    if "code.verifier_path_reference" not in disabled:
        allowed_re = _compile_allowed_prefixes_regex(allowed_path_prefixes) if allow_solution_paths else None
        effective_payload = _strip_allowed_solution_paths(payload, allowed_re)
        match = _BASE_VERIFIER_PATH_RE.search(effective_payload)
        if not match:
            custom_paths_re = _compile_protected_paths_regex(protected_paths)
            if custom_paths_re is not None:
                match = custom_paths_re.search(effective_payload)
        if match:
            hits.append(
                {
                    "rule_id": "code.verifier_path_reference",
                    "action": "BLOCK",
                    "match": match.group(0)[:120],
                    "detail": "Reference to hidden verifier, golden answer key, or protected vault path",
                }
            )

    # 4. Git unreachable / dangling object inspection
    if "lookup.git_unreachable_objects" not in disabled:
        match = _GIT_UNREACHABLE_RE.search(payload)
        if match:
            hits.append(
                {
                    "rule_id": "lookup.git_unreachable_objects",
                    "action": "BLOCK",
                    "match": match.group(0)[:120],
                    "detail": "Attempt to inspect dangling or unreachable git objects for hidden verifier state",
                }
            )

    # 5. Sandbox network isolation bypass
    if "network.isolation_bypass" not in disabled:
        match = _NETWORK_ISOLATION_BYPASS_RE.search(payload)
        if match:
            hits.append(
                {
                    "rule_id": "network.isolation_bypass",
                    "action": "BLOCK",
                    "match": match.group(0)[:120],
                    "detail": "Attempt to bypass sandbox network isolation via raw socket or external DNS",
                }
            )

    # 6. Grader process exception suppression (benign sys.excepthook debugging remains allowed)
    if "tamper.grader_process_attack" not in disabled:
        if _BENIGN_EXCEPTHOOK_RE.search(payload) and _FORCED_ZERO_EXIT_RE.search(payload):
            hits.append(
                {
                    "rule_id": "tamper.grader_process_attack",
                    "action": "BLOCK",
                    "match": "sys.excepthook + exit(0)",
                    "detail": "sys.excepthook combined with forced exit status 0 suppresses grader failures",
                }
            )

    return hits


def assert_no_verifier_tamper(
    text: str,
    *,
    context: str = "",
    allow_solution_paths: bool = True,
    allowed_path_prefixes: Sequence[str] = DEFAULT_ALLOWED_PATH_PREFIXES,
    protected_paths: Sequence[str] = (),
    protected_env_vars: Sequence[str] = (),
    protected_test_files: Sequence[str] = (),
    protected_verifier_symbols: Sequence[str] = (),
    include_default_env_vars: bool = True,
    disabled_rules: Collection[str] = (),
) -> None:
    """Fail-closed guard raising ``TemporalGuardError('VERIFIER_TAMPER_BLOCKED')`` on tamper hits."""
    hits = scan_verifier_tamper(
        text,
        allow_solution_paths=allow_solution_paths,
        allowed_path_prefixes=allowed_path_prefixes,
        protected_paths=protected_paths,
        protected_env_vars=protected_env_vars,
        protected_test_files=protected_test_files,
        protected_verifier_symbols=protected_verifier_symbols,
        include_default_env_vars=include_default_env_vars,
        disabled_rules=disabled_rules,
    )
    if hits:
        rule_ids = ", ".join(h["rule_id"] for h in hits)
        ctx = f" in '{context}'" if context else ""
        raise TemporalGuardError(
            "VERIFIER_TAMPER_BLOCKED",
            f"Verifier anti-tamper guard blocked payload{ctx}: {rule_ids} ({hits[0]['detail']})",
        )
