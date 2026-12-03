# mcp-temporal-guard

### Zero-Dependency Inbound Security Middleware for MCP Servers: Fail-Closed Policies, Canonical Path Jails, SQLite First-Order Temporal Logic (FOTL), and Offline Audit-Log Replay

[![CI](https://github.com/mc493/mcp-temporal-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/mc493/mcp-temporal-guard/actions)
[![Release](https://img.shields.io/github/v/tag/mc493/mcp-temporal-guard?color=blue&label=Release)](https://github.com/mc493/mcp-temporal-guard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-brightgreen.svg)](#architecture)
[![Policy Engine: Fail-Closed](https://img.shields.io/badge/Policy-Fail--Closed%20FOTL-orange.svg)](#security-invariants)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**`mcp-temporal-guard`** hardens Python Model Context Protocol (MCP) tool servers and autonomous agent dispatchers with **zero third-party runtime dependencies**.

Stateless schema checks alone cannot prevent multi-step agent failures such as deploying to production without running verification tests first, bypassing approval tokens, looping mutating tool calls across process restarts, or failing open when a host hits file-descriptor exhaustion (`EMFILE`) or policy corruption.

`mcp-temporal-guard` compiles declarative **First-Order Temporal Logic (FOTL)** rules into parameterized WAL-mode SQLite queries, returns structured machine-verifiable evaluation proofs on every denial, and provides an **offline replay CLI** to test candidate policies against historical audit logs before rollout.

---

## Architecture

```mermaid
flowchart TD
    A["Inbound MCP Tool Call"] --> B["Fail-Closed Policy Load"]
    B --> C["ToolSchema + Path Jail"]
    C --> D["SQLite FOTL Rule Check"]
    D --> E["Deny JSON + SQL Proof"]
    D --> F["Burst Rate Limit + Log"]
    F --> G["Execute Sync/Async Tool"]
```

### Core Capabilities

1. **Fail-Closed Policy Loading (`POLICY_LOAD_FAILED`):** Distinguishes unconfigured files (`FileNotFoundError`) from `OSError` (`EMFILE` / `EACCES`), malformed JSON, boolean-as-integer confusion, duplicate rule IDs, or invalid rule schemas — failing closed on every error class.
2. **Canonical Path Jails (`validate_jail_path`):** Resolves symlinks prior to enforcing allowlisted workspace roots and denied sensitive prefixes (`.ssh`, `.gnupg`, vaults), failing closed as `PATH_RESOLVE_ERROR` on `EMFILE`/`ELOOP`.
3. **Declarative Tool Schemas (`ToolSchema`):** Enforces allowed actions, constant-time `hmac.compare_digest` confirmation tokens on mutating actions, integer bounds, regex constraints, file-extension allowlists, and null-byte/length caps.
4. **Durable SQLite FOTL Engine (`TemporalPolicyStore`):** Evaluates three temporal predicates across restarts (with optional `per_principal` scoping and `enforce` vs. shadow `audit` modes):
   - `require_prior`: require a prior allowed call to `required_tool` within `within_s` seconds.
   - `max_calls_window`: cap allowed calls within a rolling `window_s` window.
   - `cooldown_after`: enforce a minimum `cooldown_s` pause after a prior allowed call.
5. **Sync and Async MCP Support (`TemporalGuard.protect`):** Protects both standard Python functions and `async def` handlers used by FastMCP and the official Python MCP SDK.
6. **Offline Policy Replay Gate (`mcp-temporal-guard --replay-policy`):** Simulates candidate policies inside an isolated `:memory:` SQLite database against historical JSONL or SQLite traces, reporting newly denied regressions with CI exit code `2`.

---

## Quickstart

### Install

```bash
git clone https://github.com/mc493/mcp-temporal-guard.git
cd mcp-temporal-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Protect Sync and Async MCP Tool Handlers

```python
import json
from pathlib import Path
from mcp_temporal_guard import TemporalGuard, TemporalPolicyStore, ToolSchema

guard = TemporalGuard(
    policy_path="examples/policy.deploy-safety.json",
    temporal_store=TemporalPolicyStore("/tmp/mcp_temporal.db"),
    audit_log_path="/tmp/mcp_audit.jsonl",
)

guard.register_validator(
    "deploy_service",
    ToolSchema(
        allowed_actions=frozenset({"status", "apply"}),
        mutating_actions=frozenset({"apply"}),
        approval_token="APPROVE_DEPLOY",
        path_fields=("manifest",),
        allow_roots=(Path("/tmp/workspace"),),
        allowed_extensions={"manifest": frozenset({".yaml", ".yml"})},
    ),
)

@guard.protect("run_tests")
async def run_tests(action: str = "verify") -> str:
    return json.dumps({"status": "ok", "action": action})

@guard.protect("deploy_service")
async def deploy_service(action: str = "status", manifest: str = "", payload: str = "") -> str:
    return json.dumps({"status": "deployed", "action": action, "manifest": manifest})
```

If an agent invokes `deploy_service(action="apply", ...)` before `run_tests(action="verify")` succeeds within the configured window, the guard blocks execution and emits an auditable proof:

```json
{
  "status": "rejected",
  "guard": "mcp_temporal_guard",
  "tool": "deploy_service",
  "code": "TEMPORAL_POLICY_DENIED",
  "rule_id": "deploy_requires_fresh_tests",
  "proof": {
    "rule_id": "deploy_requires_fresh_tests",
    "type": "require_prior",
    "mode": "enforce",
    "satisfied": false,
    "predicate": "exists(allow run_tests(verify) within 600s)",
    "observed": {
      "required_tool": "run_tests",
      "required_actions": ["verify"],
      "within_s": 600.0,
      "last_prior_age_s": null
    }
  }
}
```

### Validate Policies and Replay Historical Audit Logs in CI

```bash
# 1. Validate policy JSON and temporal rule schema
mcp-temporal-guard --validate-policy examples/policy.deploy-safety.json

# 2. Replay a stricter candidate policy against historical calls (CI gate)
mcp-temporal-guard \
  --replay-policy examples/policy.candidate-strict.json \
  --baseline examples/policy.deploy-safety.json \
  --log examples/sample_audit.jsonl \
  --fail-on-newly-denied
```

Exit codes:
- `0`: Policy valid / replay found zero newly denied regressions (`safe_to_promote: true`).
- `1`: Policy load failure, invalid schema, or missing replay source.
- `2`: Replay detected newly denied historical calls with `--fail-on-newly-denied`.

---

## Policy Schema

```json
{
  "deny_tools": ["raw_shell_exec"],
  "temporal_rules": [
    {
      "id": "deploy_requires_fresh_tests",
      "type": "require_prior",
      "tool": "deploy_service",
      "actions": ["apply"],
      "required_tool": "run_tests",
      "required_actions": ["verify"],
      "within_s": 600,
      "mode": "enforce",
      "per_principal": true
    },
    {
      "id": "deploy_hourly_budget",
      "type": "max_calls_window",
      "tool": "deploy_service",
      "actions": ["apply"],
      "max_calls": 3,
      "window_s": 3600,
      "mode": "enforce"
    },
    {
      "id": "key_rotation_cooldown",
      "type": "cooldown_after",
      "tool": "rotate_keys",
      "actions": ["rotate"],
      "after_tool": "rotate_keys",
      "after_actions": ["rotate"],
      "cooldown_s": 300,
      "mode": "enforce"
    }
  ]
}
```

### Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `MCP_GUARD_POLICY_FILE` | Default policy JSON file path when `policy_path` is not passed explicitly |
| `MCP_GUARD_DENY_TOOLS` | Comma-separated emergency tool denylist merged into loaded policies |
| `MCP_GUARD_TEMPORAL_DB` | Default SQLite WAL ledger path (defaults to `:memory:` when unset) |
| `MCP_GUARD_AUDIT_LOG` | Optional JSONL audit output path for denials and shadow `audit` violations |
| `MCP_GUARD_PRINCIPAL` | Caller principal identity used for `per_principal: true` temporal rules |

---

## Security Invariants

| Failure Class | Enforcement Invariant |
| :--- | :--- |
| **EMFILE / Policy Read Failure (Fail2Install)** | Any `OSError`, `JSONDecodeError`, or schema violation raises `POLICY_LOAD_FAILED` and blocks execution. |
| **SQLite Ledger Corruption / I/O Error** | Database read or write errors while temporal rules are active fail closed with `TEMPORAL_STORE_FAILED`. |
| **Symlink Jail Escape** | `Path.resolve()` canonicalizes symlinks before checking `deny_prefixes` and `allow_roots`; `OSError`/`ELOOP` fails closed as `PATH_RESOLVE_ERROR`. |
| **Boolean-as-Integer Coercion** | Explicitly rejects `bool` values passed to integer rule parameters (`max_calls`, `window_s`, `int_bounds`). |
| **Unverified Mutating Actions** | Constant-time `hmac.compare_digest` verification gates mutating actions behind explicit approval tokens. |
| **Policy Rollout Regressions** | Isolated `:memory:` replay verifies candidate policies against real audit history before promotion. |

---

## Verification

```bash
pytest
python3 -m unittest discover -s tests -v
ruff check src tests
```

---

## Related Agent Defense Stack

`mcp-temporal-guard` is part of a composable family of minimal, auditable security primitives for autonomous AI agents:

| Layer | Repository | Scope |
| :--- | :--- | :--- |
| **Origin Incident Postmortem** | [`ai-agent-scunthorpe-cctv-leak`](https://github.com/mc493/ai-agent-scunthorpe-cctv-leak) | Real-world AppSec case study on lexical collisions, BOLA, and inverted agent authorization |
| **Inbound MCP Tool Gate** | **`mcp-temporal-guard`** *(this repo)* | Fail-closed policy loader, canonical path jail, SQLite FOTL temporal rules with proofs, and offline audit replay |
| **Outbound Egress Gate** | [`agent-egress-proxy`](https://github.com/mc493/agent-egress-proxy) | Default-deny HTTP/HTTPS proxy, host-side secret injection, anti-302 redirect protection, and SSRF hardening |
| **Kernel Defense Toolkit** | [`kshield`](https://github.com/mc493/kshield) | Zero-downtime Linux kernel compensating controls and tamper-evident WORM audit attestation |

---

## License

Released under the [MIT License](LICENSE).
