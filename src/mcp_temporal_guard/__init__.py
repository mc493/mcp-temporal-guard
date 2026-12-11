"""Zero-dependency MCP security guard with SQLite FOTL temporal rules, anti-tamper guards, and audit replay."""

from mcp_temporal_guard.anti_tamper import (
    ANTI_TAMPER_RULE_IDS,
    DEFAULT_ALLOWED_PATH_PREFIXES,
    DEFAULT_PROTECTED_ENV_VARS,
    assert_no_verifier_tamper,
    scan_verifier_tamper,
)
from mcp_temporal_guard.errors import TemporalGuardError
from mcp_temporal_guard.guard import TemporalGuard, temporal_guard
from mcp_temporal_guard.policy import (
    ALLOWED_RULE_MODES,
    ALLOWED_TEMPORAL_RULE_TYPES,
    load_policy_config,
    validate_temporal_rule,
)
from mcp_temporal_guard.replay import (
    load_replay_events,
    replay_policy_against_log,
    simulate_policy_on_events,
)
from mcp_temporal_guard.store import TemporalPolicyStore
from mcp_temporal_guard.validators import (
    SlidingWindowRateLimiter,
    ToolSchema,
    compile_safe_regex,
    has_approval_token,
    validate_jail_path,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ALLOWED_RULE_MODES",
    "ALLOWED_TEMPORAL_RULE_TYPES",
    "ANTI_TAMPER_RULE_IDS",
    "DEFAULT_ALLOWED_PATH_PREFIXES",
    "DEFAULT_PROTECTED_ENV_VARS",
    "SlidingWindowRateLimiter",
    "TemporalGuard",
    "TemporalGuardError",
    "TemporalPolicyStore",
    "ToolSchema",
    "assert_no_verifier_tamper",
    "compile_safe_regex",
    "has_approval_token",
    "load_policy_config",
    "load_replay_events",
    "replay_policy_against_log",
    "scan_verifier_tamper",
    "simulate_policy_on_events",
    "temporal_guard",
    "validate_jail_path",
    "validate_temporal_rule",
]
