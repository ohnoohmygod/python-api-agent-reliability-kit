from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SQLiteReliabilityStore:
    """Thread-safe SQLite store (WAL mode) for idempotency keys, execution traces, and DLQ."""

    def __init__(self, db_path: str | Path = ":memory:", ttl_seconds: int = 3600) -> None:
        self.db_path = str(db_path)
        self.ttl_seconds = ttl_seconds
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    dedupe_key TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS event_traces (
                    trace_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone_e164 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    retry_attempts INTEGER NOT NULL DEFAULT 0,
                    used_fallback INTEGER NOT NULL DEFAULT 0,
                    signature_status TEXT NOT NULL,
                    error_message TEXT,
                    steps_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dead_letter_queue (
                    dlq_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    replayed_at TEXT
                );
                """
            )
            self._conn.commit()

    def clear(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                DELETE FROM idempotency_keys;
                DELETE FROM event_traces;
                DELETE FROM dead_letter_queue;
                """
            )
            self._conn.commit()

    # --- Idempotency ---
    def get_idempotency(self, dedupe_key: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            self._conn.execute("DELETE FROM idempotency_keys WHERE expires_at <= ?", (now,))
            row = self._conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE dedupe_key = ?",
                (dedupe_key,),
            ).fetchone()
            self._conn.commit()
            return json.loads(row["response_json"]) if row else None

    def set_idempotency(self, dedupe_key: str, fingerprint: str, result: dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_keys
                (dedupe_key, fingerprint, response_json, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    dedupe_key,
                    fingerprint,
                    json.dumps(result),
                    now + self.ttl_seconds,
                    _utc_now_iso(),
                ),
            )
            self._conn.commit()

    # --- Traces ---
    def record_trace(
        self,
        *,
        source: str,
        dedupe_key: str,
        email: str,
        phone_e164: str,
        status: str,
        latency_ms: float,
        retry_attempts: int,
        used_fallback: bool,
        signature_status: str,
        steps: list[dict[str, Any]],
        payload: dict[str, Any],
        result: dict[str, Any],
        error_message: str | None = None,
        received_at: str | None = None,
    ) -> str:
        trace_id = f"trc_{uuid.uuid4().hex[:12]}"
        ts = received_at or _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO event_traces (
                    trace_id, received_at, source, dedupe_key, email, phone_e164,
                    status, latency_ms, retry_attempts, used_fallback, signature_status,
                    error_message, steps_json, payload_json, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace_id,
                    ts,
                    source,
                    dedupe_key,
                    email,
                    phone_e164,
                    status,
                    round(latency_ms, 2),
                    retry_attempts,
                    1 if used_fallback else 0,
                    signature_status,
                    error_message,
                    json.dumps(steps),
                    json.dumps(payload),
                    json.dumps(result),
                ),
            )
            self._conn.commit()
        return trace_id

    def list_traces(self, limit: int = 50, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status and status != "all":
                rows = self._conn.execute(
                    "SELECT * FROM event_traces WHERE status = ? ORDER BY received_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM event_traces ORDER BY received_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_trace(r) for r in rows]

    def get_trace(self, trace_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM event_traces WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
        return self._row_to_trace(row) if row else None

    @staticmethod
    def _row_to_trace(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "trace_id": row["trace_id"],
            "received_at": row["received_at"],
            "source": row["source"],
            "dedupe_key": row["dedupe_key"],
            "email": row["email"],
            "phone_e164": row["phone_e164"],
            "status": row["status"],
            "latency_ms": row["latency_ms"],
            "retry_attempts": row["retry_attempts"],
            "used_fallback": bool(row["used_fallback"]),
            "signature_status": row["signature_status"],
            "error_message": row["error_message"],
            "steps": json.loads(row["steps_json"]),
            "payload": json.loads(row["payload_json"]),
            "result": json.loads(row["result_json"]),
        }

    # --- Dead-Letter Queue ---
    def enqueue_dlq(
        self,
        *,
        trace_id: str,
        source: str,
        reason: str,
        payload: dict[str, Any],
        attempts: int,
    ) -> str:
        dlq_id = f"dlq_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dead_letter_queue (
                    dlq_id, trace_id, source, reason, payload_json, attempts, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (dlq_id, trace_id, source, reason, json.dumps(payload), attempts, _utc_now_iso()),
            )
            self._conn.commit()
        return dlq_id

    def list_dlq(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM dead_letter_queue ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "dlq_id": r["dlq_id"],
                "trace_id": r["trace_id"],
                "source": r["source"],
                "reason": r["reason"],
                "payload": json.loads(r["payload_json"]),
                "attempts": r["attempts"],
                "status": r["status"],
                "created_at": r["created_at"],
                "replayed_at": r["replayed_at"],
            }
            for r in rows
        ]

    def get_dlq_item(self, dlq_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dead_letter_queue WHERE dlq_id = ?",
                (dlq_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "dlq_id": row["dlq_id"],
            "trace_id": row["trace_id"],
            "source": row["source"],
            "reason": row["reason"],
            "payload": json.loads(row["payload_json"]),
            "attempts": row["attempts"],
            "status": row["status"],
            "created_at": row["created_at"],
            "replayed_at": row["replayed_at"],
        }

    def mark_dlq_replayed(self, dlq_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE dead_letter_queue SET status = 'replayed', replayed_at = ? WHERE dlq_id = ?",
                (_utc_now_iso(), dlq_id),
            )
            self._conn.commit()

    # --- Metrics ---
    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, latency_ms, retry_attempts, used_fallback FROM event_traces"
            ).fetchall()
            dlq_pending = self._conn.execute(
                "SELECT COUNT(*) AS c FROM dead_letter_queue WHERE status = 'pending'"
            ).fetchone()["c"]
            active_keys = self._conn.execute(
                "SELECT COUNT(*) AS c FROM idempotency_keys WHERE expires_at > ?",
                (time.time(),),
            ).fetchone()["c"]

        total = len(rows)
        processed = sum(1 for r in rows if r["status"] in ("processed", "fallback_used"))
        duplicates = sum(1 for r in rows if r["status"] == "duplicate_ignored")
        fallbacks = sum(1 for r in rows if r["used_fallback"])
        circuit_trips = sum(1 for r in rows if r["status"] == "circuit_tripped")
        total_retries = sum(r["retry_attempts"] for r in rows)
        latencies = sorted(float(r["latency_ms"]) for r in rows)
        p95 = latencies[int(len(latencies) * 0.95)] if latencies else 0.0
        avg = (sum(latencies) / total) if total else 0.0

        return {
            "total_events": total,
            "processed": processed,
            "duplicates_blocked": duplicates,
            "fallbacks_triggered": fallbacks,
            "circuit_trips": circuit_trips,
            "dlq_pending": dlq_pending,
            "active_idempotency_keys": active_keys,
            "total_retries": total_retries,
            "avg_latency_ms": round(avg, 1),
            "p95_latency_ms": round(p95, 1),
        }
