"""Durable SQLite temporal event ledger and FOTL policy compiler with auditable proofs."""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from mcp_temporal_guard.errors import TemporalGuardError


def active_principal() -> str:
    """Returns the bounded active caller principal from environment."""
    return (
        os.getenv("MCP_GUARD_PRINCIPAL")
        or os.getenv("USER")
        or "local-agent"
    ).strip()[:64]


class TemporalPolicyStore:
    """Durable WAL-mode SQLite ledger and compiled SQL FOTL policy evaluator.

    Evaluates three first-order temporal logic primitives:
      - ``max_calls_window``: count of prior allows within ``window_s`` < ``max_calls``.
      - ``require_prior``: existence of a prior allow for ``required_tool`` within ``within_s``.
      - ``cooldown_after``: absence of a prior allow for ``after_tool`` within ``cooldown_s``.

    Supports both persistent file-backed SQLite databases and ``':memory:'``
    simulation for offline policy replay.
    """

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._mem_conn: Optional[sqlite3.Connection] = None
        if self.db_path == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._init_schema(self._mem_conn)

    def __enter__(self) -> "TemporalPolicyStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _connect(self) -> Tuple[sqlite3.Connection, bool]:
        if self._mem_conn is not None:
            return self._mem_conn, False
        db_file = Path(self.db_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        created = not db_file.exists()
        conn = sqlite3.connect(str(db_file), timeout=3.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=3000")
        self._init_schema(conn)
        if created:
            try:
                os.chmod(db_file, 0o600)
            except OSError:
                pass
        return conn, True

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_temporal_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                principal TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT '',
                decision TEXT NOT NULL,
                code TEXT NOT NULL DEFAULT '',
                rule_id TEXT NOT NULL DEFAULT '',
                args_sha256 TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp_temp_tool_dec_ts "
            "ON mcp_temporal_events (tool, decision, ts)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp_temp_tool_act_dec_ts "
            "ON mcp_temporal_events (tool, action, decision, ts)"
        )
        conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._mem_conn is not None:
                self._mem_conn.close()
                self._mem_conn = None

    def record_event(
        self,
        *,
        tool: str,
        decision: str,
        principal: Optional[str] = None,
        action: str = "",
        code: str = "",
        rule_id: str = "",
        args_sha256: str = "",
        ts: Optional[float] = None,
    ) -> None:
        if not self.db_path:
            return
        event_ts = time.time() if ts is None else float(ts)
        actor = (principal or active_principal())[:64]
        act = str(action or "").strip().lower()[:64]
        with self._lock:
            conn, should_close = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO mcp_temporal_events
                        (ts, principal, tool, action, decision, code, rule_id, args_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event_ts, actor, tool, act, decision, code, rule_id, args_sha256),
                )
                conn.commit()
            finally:
                if should_close:
                    conn.close()

    def count_events(self) -> int:
        if not self.db_path:
            return 0
        if self.db_path != ":memory:" and not Path(self.db_path).exists():
            return 0
        with self._lock:
            conn, should_close = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) FROM mcp_temporal_events").fetchone()
                return int(row[0]) if row else 0
            finally:
                if should_close:
                    conn.close()

    def query_events(self, limit: int = 5000, since_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        if not self.db_path:
            return []
        if self.db_path != ":memory:" and not Path(self.db_path).exists():
            return []
        with self._lock:
            conn, should_close = self._connect()
            try:
                if since_ts is not None:
                    rows = conn.execute(
                        """
                        SELECT ts, principal, tool, action, decision, code, rule_id, args_sha256
                        FROM mcp_temporal_events
                        WHERE ts >= ?
                        ORDER BY ts ASC, id ASC
                        LIMIT ?
                        """,
                        (float(since_ts), int(limit)),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT ts, principal, tool, action, decision, code, rule_id, args_sha256
                        FROM mcp_temporal_events
                        ORDER BY ts ASC, id ASC
                        LIMIT ?
                        """,
                        (int(limit),),
                    ).fetchall()
            finally:
                if should_close:
                    conn.close()
        return [
            {
                "ts": float(r[0]),
                "principal": r[1],
                "tool": r[2],
                "action": r[3],
                "decision": r[4],
                "code": r[5],
                "rule_id": r[6],
                "args_sha256": r[7],
            }
            for r in rows
        ]

    @staticmethod
    def _build_where_clause(
        tool: str,
        actions: Sequence[str],
        principal: Optional[str],
        ts_op: str,
        ts_bound: float,
    ) -> Tuple[str, List[Any]]:
        if ts_op not in (">", ">="):
            raise ValueError(f"Unsupported timestamp operator: {ts_op!r}")
        clauses = ["decision = 'allow'", "tool = ?", f"ts {ts_op} ?"]
        params: List[Any] = [tool, float(ts_bound)]
        if actions:
            placeholders = ",".join("?" for _ in actions)
            clauses.append(f"action IN ({placeholders})")
            params.extend(actions)
        if principal is not None:
            clauses.append("principal = ?")
            params.append(principal)
        return " AND ".join(clauses), params

    def evaluate_rules(
        self,
        rules: Sequence[Dict[str, Any]],
        *,
        tool: str,
        action: str = "",
        principal: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]], List[Dict[str, Any]]]:
        """Evaluates matching temporal rules against the SQLite event ledger.

        Returns ``(allowed, blocking_proof, all_rule_proofs)``.
        Fails closed with ``TemporalGuardError('TEMPORAL_STORE_FAILED')`` on
        database I/O or corruption errors when matching rules exist.
        """
        act = str(action or "").strip().lower()
        actor = (principal or active_principal())[:64]
        matching = [
            r for r in rules
            if r["tool"] == tool and (not r.get("actions") or act in r["actions"])
        ]
        if not matching:
            return True, None, []

        ts = time.time() if now is None else float(now)
        proofs: List[Dict[str, Any]] = []
        blocking_proof: Optional[Dict[str, Any]] = None

        try:
            with self._lock:
                conn, should_close = self._connect()
                try:
                    for rule in matching:
                        scoped_principal = actor if rule.get("per_principal") else None
                        rtype = rule["type"]

                        if rtype == "max_calls_window":
                            window_s = float(rule["window_s"])
                            max_calls = int(rule["max_calls"])
                            cutoff = ts - window_s
                            where_sql, params = self._build_where_clause(
                                rule["tool"], rule.get("actions", []), scoped_principal, ">", cutoff
                            )
                            row = conn.execute(
                                f"SELECT COUNT(*), MIN(ts) FROM mcp_temporal_events WHERE {where_sql}",
                                params,
                            ).fetchone()
                            count = int(row[0]) if row and row[0] is not None else 0
                            oldest_ts = float(row[1]) if row and row[1] is not None else None
                            satisfied = count < max_calls
                            retry_after = (
                                round(max(0.01, window_s - (ts - oldest_ts)), 2)
                                if (not satisfied and oldest_ts is not None)
                                else 0.0
                            )
                            proof = {
                                "rule_id": rule["id"],
                                "type": rtype,
                                "mode": rule["mode"],
                                "tool": tool,
                                "action": act,
                                "principal": actor,
                                "satisfied": satisfied,
                                "predicate": f"count(allow in {window_s:g}s) < {max_calls}",
                                "observed": {
                                    "count": count,
                                    "max_calls": max_calls,
                                    "window_s": window_s,
                                    "retry_after_s": retry_after,
                                },
                                "evaluated_at": round(ts, 3),
                            }

                        elif rtype == "require_prior":
                            within_s = float(rule["within_s"])
                            req_tool = rule["required_tool"]
                            req_actions = rule.get("required_actions", [])
                            cutoff = ts - within_s
                            where_sql, params = self._build_where_clause(
                                req_tool, req_actions, scoped_principal, ">=", cutoff
                            )
                            row = conn.execute(
                                f"SELECT MAX(ts) FROM mcp_temporal_events WHERE {where_sql}",
                                params,
                            ).fetchone()
                            last_ts = float(row[0]) if row and row[0] is not None else None
                            satisfied = last_ts is not None
                            act_desc = f"({','.join(req_actions)})" if req_actions else ""
                            proof = {
                                "rule_id": rule["id"],
                                "type": rtype,
                                "mode": rule["mode"],
                                "tool": tool,
                                "action": act,
                                "principal": actor,
                                "satisfied": satisfied,
                                "predicate": f"exists(allow {req_tool}{act_desc} within {within_s:g}s)",
                                "observed": {
                                    "required_tool": req_tool,
                                    "required_actions": list(req_actions),
                                    "within_s": within_s,
                                    "last_prior_age_s": round(ts - last_ts, 2) if last_ts is not None else None,
                                },
                                "evaluated_at": round(ts, 3),
                            }

                        else:  # cooldown_after
                            cooldown_s = float(rule["cooldown_s"])
                            after_tool = rule["after_tool"]
                            after_actions = rule.get("after_actions", [])
                            cutoff = ts - cooldown_s
                            where_sql, params = self._build_where_clause(
                                after_tool, after_actions, scoped_principal, ">", cutoff
                            )
                            row = conn.execute(
                                f"SELECT MAX(ts) FROM mcp_temporal_events WHERE {where_sql}",
                                params,
                            ).fetchone()
                            last_ts = float(row[0]) if row and row[0] is not None else None
                            satisfied = last_ts is None
                            retry_after = (
                                round(max(0.01, cooldown_s - (ts - last_ts)), 2)
                                if (not satisfied and last_ts is not None)
                                else 0.0
                            )
                            act_desc = f"({','.join(after_actions)})" if after_actions else ""
                            proof = {
                                "rule_id": rule["id"],
                                "type": rtype,
                                "mode": rule["mode"],
                                "tool": tool,
                                "action": act,
                                "principal": actor,
                                "satisfied": satisfied,
                                "predicate": f"cooldown({cooldown_s:g}s after allow {after_tool}{act_desc})",
                                "observed": {
                                    "after_tool": after_tool,
                                    "after_actions": list(after_actions),
                                    "cooldown_s": cooldown_s,
                                    "retry_after_s": retry_after,
                                },
                                "evaluated_at": round(ts, 3),
                            }

                        proofs.append(proof)
                        if not proof["satisfied"] and rule["mode"] == "enforce" and blocking_proof is None:
                            blocking_proof = proof
                finally:
                    if should_close:
                        conn.close()
        except (sqlite3.Error, OSError) as exc:
            raise TemporalGuardError(
                "TEMPORAL_STORE_FAILED",
                f"Failed to evaluate temporal policy against '{self.db_path}' ({type(exc).__name__}); failing closed",
            ) from exc

        return (blocking_proof is None), blocking_proof, proofs
