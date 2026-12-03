"""Comprehensive verification suite for mcp-temporal-guard."""

from __future__ import annotations

import asyncio
import builtins
import errno
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from mcp_temporal_guard import (  # noqa: E402
    SlidingWindowRateLimiter,
    TemporalGuard,
    TemporalGuardError,
    TemporalPolicyStore,
    ToolSchema,
    compile_safe_regex,
    has_approval_token,
    load_policy_config,
    replay_policy_against_log,
    temporal_guard,
    validate_jail_path,
)


class TestFailClosedPolicyAndValidators(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_emfile_and_corrupt_policy_fail_closed(self) -> None:
        policy_file = self.tmp / "policy.json"
        policy_file.write_text(json.dumps({"deny_tools": ["drop_db"]}), encoding="utf-8")

        # 1. Valid policy loads cleanly
        cfg = load_policy_config(str(policy_file), include_env_denies=False)
        self.assertIn("drop_db", cfg["deny_tools"])
        self.assertTrue(cfg["policy_loaded"])

        # 2. EMFILE during open() MUST fail closed with POLICY_LOAD_FAILED
        real_open = builtins.open

        def emfile_open(file, *args, **kwargs):
            if str(file) == str(policy_file):
                raise OSError(errno.EMFILE, "Too many open files")
            return real_open(file, *args, **kwargs)

        guard = TemporalGuard(policy_path=str(policy_file), include_env_denies=False)

        @guard.protect("query_tool")
        def query_tool(q: str = "ok") -> str:
            return json.dumps({"status": "ok", "q": q})

        with patch("builtins.open", side_effect=emfile_open):
            res_emfile = json.loads(query_tool("hello"))
        self.assertEqual(res_emfile["status"], "rejected")
        self.assertEqual(res_emfile["code"], "POLICY_LOAD_FAILED")

        # 3. Corrupt JSON MUST fail closed with POLICY_LOAD_FAILED
        policy_file.write_text("{corrupt-json", encoding="utf-8")
        res_corrupt = json.loads(query_tool("hello"))
        self.assertEqual(res_corrupt["status"], "rejected")
        self.assertEqual(res_corrupt["code"], "POLICY_LOAD_FAILED")

        # 4. Malformed deny_tools / temporal_rules schemas MUST fail closed
        bad_payloads = [
            ["not-an-object"],
            {"deny_tools": "not-a-list"},
            {"deny_tools": [""]},
            {"temporal_rules": "not-a-list"},
            {"temporal_rules": [{"id": "r1", "type": "unknown", "tool": "deploy"}]},
            {
                "temporal_rules": [
                    {"id": "r1", "type": "max_calls_window", "tool": "deploy", "max_calls": True, "window_s": 60}
                ]
            },
            {
                "temporal_rules": [
                    {"id": "r1", "type": "max_calls_window", "tool": "deploy", "max_calls": 2, "window_s": -1}
                ]
            },
            {
                "temporal_rules": [
                    {"id": "r1", "type": "require_prior", "tool": "deploy", "required_tool": "tests", "within_s": 0}
                ]
            },
            {
                "temporal_rules": [
                    {"id": "r1", "type": "cooldown_after", "tool": "deploy", "cooldown_s": 10, "mode": "invalid"}
                ]
            },
            {
                "temporal_rules": [
                    {"id": "dup", "type": "cooldown_after", "tool": "deploy", "cooldown_s": 10},
                    {"id": "dup", "type": "cooldown_after", "tool": "deploy", "cooldown_s": 20},
                ]
            },
        ]
        for idx, bad in enumerate(bad_payloads):
            policy_file.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(TemporalGuardError, msg=f"Bad payload #{idx} should fail closed") as ctx:
                load_policy_config(str(policy_file), include_env_denies=False)
            self.assertEqual(ctx.exception.code, "POLICY_LOAD_FAILED")

    def test_canonical_path_jail_symlink_escape_and_emfile_resolve(self) -> None:
        workspace = self.tmp / "workspace"
        secret_dir = workspace / "vault"
        outside = self.tmp / "outside"
        workspace.mkdir()
        secret_dir.mkdir()
        outside.mkdir()
        safe_file = workspace / "notes.yaml"
        safe_file.write_text("ok: true\n", encoding="utf-8")
        outside_file = outside / "escape.txt"
        outside_file.write_text("secret\n", encoding="utf-8")
        escape_link = workspace / "escape_link"
        escape_link.symlink_to(outside_file)

        # Allowed canonical path passes
        resolved = validate_jail_path(str(safe_file), allow_roots=[workspace], deny_prefixes=[secret_dir])
        self.assertEqual(resolved, safe_file.resolve())

        # Symlink escaping workspace fails closed
        with self.assertRaises(TemporalGuardError) as ctx_esc:
            validate_jail_path(str(escape_link), allow_roots=[workspace], deny_prefixes=[secret_dir])
        self.assertEqual(ctx_esc.exception.code, "PATH_OUTSIDE_JAIL")

        # Sensitive prefix inside workspace fails closed
        with self.assertRaises(TemporalGuardError) as ctx_deny:
            validate_jail_path(str(secret_dir / "key.pem"), allow_roots=[workspace], deny_prefixes=[secret_dir])
        self.assertEqual(ctx_deny.exception.code, "DENIED_SENSITIVE_PATH")

        # Null byte rejected
        with self.assertRaises(TemporalGuardError) as ctx_null:
            validate_jail_path(f"{safe_file}\x00.yaml", allow_roots=[workspace])
        self.assertEqual(ctx_null.exception.code, "INVALID_PATH")

        # EMFILE during Path.resolve() fails closed as PATH_RESOLVE_ERROR
        with patch.object(Path, "resolve", side_effect=OSError(errno.EMFILE, "Too many open files")):
            with self.assertRaises(TemporalGuardError) as ctx_res:
                validate_jail_path(str(safe_file), allow_roots=[workspace])
        self.assertEqual(ctx_res.exception.code, "PATH_RESOLVE_ERROR")

    def test_tool_schema_approval_tokens_and_rate_limiter(self) -> None:
        workspace = self.tmp / "ws"
        workspace.mkdir()
        manifest = workspace / "deploy.yaml"
        manifest.write_text("kind: Demo\n", encoding="utf-8")

        schema = ToolSchema(
            allowed_actions=frozenset({"status", "deploy"}),
            mutating_actions=frozenset({"deploy"}),
            approval_token="APPROVE_PROD_DEPLOY",
            path_fields=("manifest",),
            allow_roots=(workspace,),
            allowed_extensions={"manifest": frozenset({".yaml", ".yml"})},
            int_bounds={"replicas": (1, 10)},
            max_lengths={"note": 64},
            regex_fields={"env": compile_safe_regex(r"^[a-z0-9-]{2,16}$")},
            required_fields=("action",),
        )

        # Read-only status passes without approval token
        schema.validate({"action": "status", "manifest": str(manifest), "replicas": 2, "env": "staging"})

        # Mutating deploy without approval token rejected
        with self.assertRaises(TemporalGuardError) as ctx_app:
            schema.validate({"action": "deploy", "payload": "", "manifest": str(manifest)})
        self.assertEqual(ctx_app.exception.code, "APPROVAL_REQUIRED")

        # Mutating deploy with JSON approval token passes
        schema.validate(
            {
                "action": "deploy",
                "payload": json.dumps({"confirm": "APPROVE_PROD_DEPLOY"}),
                "manifest": str(manifest),
                "replicas": 3,
                "env": "prod-eu",
            }
        )
        self.assertTrue(has_approval_token("APPROVE_PROD_DEPLOY", "APPROVE_PROD_DEPLOY"))
        self.assertFalse(has_approval_token("wrong", "APPROVE_PROD_DEPLOY"))

        # Bool masquerading as int rejected
        with self.assertRaises(TemporalGuardError) as ctx_bool:
            schema.validate({"action": "status", "replicas": True})
        self.assertEqual(ctx_bool.exception.code, "INVALID_REPLICAS")

        # Disallowed file extension rejected
        bad_ext = workspace / "deploy.sh"
        bad_ext.write_text("echo hi\n", encoding="utf-8")
        with self.assertRaises(TemporalGuardError) as ctx_ext:
            schema.validate({"action": "status", "manifest": str(bad_ext)})
        self.assertEqual(ctx_ext.exception.code, "INVALID_PATH_EXT")

        # Sliding-window burst rate limiter
        limiter = SlidingWindowRateLimiter({"deploy": (2, 10.0)})
        ok1, rem1, _ = limiter.check_and_record("deploy", now=100.0)
        ok2, rem2, _ = limiter.check_and_record("deploy", now=101.0)
        ok3, _, retry3 = limiter.check_and_record("deploy", now=102.0)
        ok4, _, _ = limiter.check_and_record("deploy", now=111.0)
        self.assertTrue(ok1 and ok2 and ok4)
        self.assertEqual((rem1, rem2), (1, 0))
        self.assertFalse(ok3)
        self.assertGreater(retry3, 0.0)


class TestTemporalFOTLStoreGuardAndReplay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_durable_fotl_rules_sync_async_per_principal_and_audit_mode(self) -> None:
        db_path = str(self.tmp / "temporal.db")
        audit_path = str(self.tmp / "audit.jsonl")
        policy_file = self.tmp / "policy.json"
        policy_file.write_text(
            json.dumps(
                {
                    "deny_tools": ["legacy_shell"],
                    "temporal_rules": [
                        {
                            "id": "deploy_requires_tests",
                            "type": "require_prior",
                            "tool": "deploy_service",
                            "actions": ["apply"],
                            "required_tool": "run_tests",
                            "required_actions": ["verify"],
                            "within_s": 300,
                            "mode": "enforce",
                            "per_principal": True,
                        },
                        {
                            "id": "deploy_budget",
                            "type": "max_calls_window",
                            "tool": "deploy_service",
                            "actions": ["apply"],
                            "max_calls": 2,
                            "window_s": 3600,
                            "mode": "enforce",
                        },
                        {
                            "id": "rotate_cooldown",
                            "type": "cooldown_after",
                            "tool": "rotate_keys",
                            "actions": ["rotate"],
                            "after_tool": "rotate_keys",
                            "after_actions": ["rotate"],
                            "cooldown_s": 120,
                            "mode": "enforce",
                        },
                        {
                            "id": "shadow_read_watch",
                            "type": "max_calls_window",
                            "tool": "read_config",
                            "max_calls": 1,
                            "window_s": 60,
                            "mode": "audit",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        store = TemporalPolicyStore(db_path)
        guard = TemporalGuard(
            policy_path=str(policy_file),
            temporal_store=store,
            audit_log_path=audit_path,
            include_env_denies=False,
        )

        @guard.protect("run_tests")
        def run_tests(action: str = "verify") -> str:
            return json.dumps({"status": "ok", "tool": "run_tests", "action": action})

        @guard.protect("deploy_service")
        async def deploy_service(action: str = "apply") -> str:
            return json.dumps({"status": "ok", "tool": "deploy_service", "action": action})

        @guard.protect("rotate_keys")
        def rotate_keys(action: str = "rotate") -> str:
            return json.dumps({"status": "ok", "tool": "rotate_keys"})

        @guard.protect("read_config")
        def read_config() -> str:
            return json.dumps({"status": "ok", "tool": "read_config"})

        with patch.dict(os.environ, {"MCP_GUARD_PRINCIPAL": "agent-alpha"}):
            # 1. Async deploy blocked before run_tests with structured SQL proof
            rej_prior = json.loads(asyncio.run(deploy_service("apply")))
            self.assertEqual(rej_prior["code"], "TEMPORAL_POLICY_DENIED")
            self.assertEqual(rej_prior["rule_id"], "deploy_requires_tests")
            self.assertFalse(rej_prior["proof"]["satisfied"])

            # 2. Run tests, then two deploys succeed
            self.assertEqual(json.loads(run_tests("verify"))["status"], "ok")
            self.assertEqual(json.loads(asyncio.run(deploy_service("apply")))["status"], "ok")
            self.assertEqual(json.loads(asyncio.run(deploy_service("apply")))["status"], "ok")

            # 3. Third deploy hits durable max_calls_window even via a fresh store instance
            guard_reopened = TemporalGuard(
                policy_path=str(policy_file),
                temporal_store=TemporalPolicyStore(db_path),
                audit_log_path=audit_path,
                include_env_denies=False,
            )

            @guard_reopened.protect("deploy_service")
            def deploy_sync(action: str = "apply") -> str:
                return json.dumps({"status": "ok"})

            rej_budget = json.loads(deploy_sync("apply"))
            self.assertEqual(rej_budget["code"], "TEMPORAL_POLICY_DENIED")
            self.assertEqual(rej_budget["rule_id"], "deploy_budget")
            self.assertEqual(rej_budget["proof"]["observed"]["count"], 2)

            # 4. Cooldown blocks second immediate rotation, allows after cooldown expires
            self.assertEqual(json.loads(rotate_keys("rotate"))["status"], "ok")
            rej_cd = json.loads(rotate_keys("rotate"))
            self.assertEqual(rej_cd["code"], "TEMPORAL_POLICY_DENIED")
            self.assertEqual(rej_cd["rule_id"], "rotate_cooldown")

            reopened = TemporalPolicyStore(db_path)
            rules = load_policy_config(str(policy_file), include_env_denies=False)["temporal_rules"]
            ok_after, _, _ = reopened.evaluate_rules(
                rules,
                tool="rotate_keys",
                action="rotate",
                principal="agent-alpha",
                now=9_999_999_999.0,
            )
            self.assertTrue(ok_after)

            # 5. Shadow audit mode allows call while logging proof to audit JSONL
            self.assertEqual(json.loads(read_config())["status"], "ok")
            self.assertEqual(json.loads(read_config())["status"], "ok")
            audit_lines = [json.loads(line) for line in Path(audit_path).read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(rec["data"]["code"] == "TEMPORAL_POLICY_AUDIT" for rec in audit_lines))

        # 6. per_principal isolation: agent-beta has no prior run_tests and is denied
        with patch.dict(os.environ, {"MCP_GUARD_PRINCIPAL": "agent-beta"}):
            rej_beta = json.loads(asyncio.run(deploy_service("apply")))
            self.assertEqual(rej_beta["rule_id"], "deploy_requires_tests")

    def test_temporal_store_failure_fails_closed(self) -> None:
        policy_file = self.tmp / "pol.json"
        policy_file.write_text(
            json.dumps(
                {
                    "temporal_rules": [
                        {
                            "id": "cap_one",
                            "type": "max_calls_window",
                            "tool": "mutate_data",
                            "max_calls": 1,
                            "window_s": 60,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        broken_store = TemporalPolicyStore(str(self.tmp / "broken.db"))

        @temporal_guard("mutate_data", policy_path=str(policy_file), temporal_store=broken_store)
        def mutate_data() -> str:
            return json.dumps({"status": "ok"})

        with patch.object(broken_store, "_connect", side_effect=sqlite3.OperationalError("disk I/O error")):
            res = json.loads(mutate_data())
        self.assertEqual(res["status"], "rejected")
        self.assertEqual(res["code"], "TEMPORAL_STORE_FAILED")

    def test_offline_replay_diff_and_cli_exit_codes(self) -> None:
        trace_log = self.tmp / "governance.jsonl"
        events = [
            {"ts": 1000.0, "principal": "ci-bot", "tool": "run_tests", "action": "verify", "decision": "allow"},
            {"ts": 1010.0, "principal": "ci-bot", "tool": "deploy_service", "action": "apply", "decision": "allow"},
            {"ts": 1020.0, "principal": "ci-bot", "tool": "deploy_service", "action": "apply", "decision": "allow"},
            {"ts": 2000.0, "principal": "ci-bot", "tool": "deploy_service", "action": "apply", "decision": "allow"},
        ]
        trace_log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        permissive_pol = self.tmp / "base.json"
        permissive_pol.write_text(json.dumps({"deny_tools": [], "temporal_rules": []}), encoding="utf-8")

        strict_pol = self.tmp / "candidate.json"
        strict_pol.write_text(
            json.dumps(
                {
                    "deny_tools": [],
                    "temporal_rules": [
                        {
                            "id": "need_fresh_tests",
                            "type": "require_prior",
                            "tool": "deploy_service",
                            "actions": ["apply"],
                            "required_tool": "run_tests",
                            "required_actions": ["verify"],
                            "within_s": 300,
                            "mode": "enforce",
                        },
                        {
                            "id": "deploy_cooldown",
                            "type": "cooldown_after",
                            "tool": "deploy_service",
                            "actions": ["apply"],
                            "cooldown_s": 60,
                            "mode": "enforce",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        # Strict candidate newly denies ts=1020 (cooldown) and ts=2000 (stale tests > 300s)
        report = replay_policy_against_log(
            str(strict_pol),
            str(trace_log),
            baseline_policy_path=str(permissive_pol),
        )
        self.assertEqual(report["total_events"], 4)
        self.assertEqual(report["newly_denied_count"], 2)
        self.assertFalse(report["safe_to_promote"])
        hit_rules = [s["rule_id"] for s in report["newly_denied_samples"]]
        self.assertEqual(hit_rules, ["deploy_cooldown", "need_fresh_tests"])

        # CLI verification: --validate-policy (0), --replay-policy --fail-on-newly-denied (2 on regression, 0 on safe)
        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        r_val = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "mcp_temporal_guard.cli", "--validate-policy", str(strict_pol), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_val.returncode, 0, r_val.stderr)
        self.assertTrue(json.loads(r_val.stdout)["valid"])

        r_reg = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "mcp_temporal_guard.cli",
                "--replay-policy",
                str(strict_pol),
                "--log",
                str(trace_log),
                "--fail-on-newly-denied",
                "--json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_reg.returncode, 2)
        self.assertEqual(json.loads(r_reg.stdout)["newly_denied_count"], 2)

        r_ok = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "mcp_temporal_guard.cli",
                "--replay-policy",
                str(permissive_pol),
                "--log",
                str(trace_log),
                "--fail-on-newly-denied",
                "--json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertTrue(json.loads(r_ok.stdout)["safe_to_promote"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
