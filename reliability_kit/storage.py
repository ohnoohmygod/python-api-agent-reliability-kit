from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "••••••"
    return f"{val[:4]}…{val[-4:]}"


class SQLiteReliabilityStore:
    """Thread-safe SQLite store (WAL mode) with indexed queries, atomic idempotency, and SQL analytics."""

    def __init__(self, db_path: str | Path = ":memory:", ttl_seconds: int = 3600) -> None:
        self.db_path = str(db_path)
        self.ttl_seconds = ttl_seconds
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self.ensure_default_routes()

    def _init_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS routes (
                    slug TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'generic',
                    destination_url TEXT NOT NULL,
                    auth_header TEXT NOT NULL DEFAULT '',
                    signing_secret TEXT NOT NULL DEFAULT '',
                    idempotency_ttl INTEGER NOT NULL DEFAULT 3600,
                    max_retries INTEGER NOT NULL DEFAULT 3,
                    enable_llm_extract INTEGER NOT NULL DEFAULT 1,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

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
                    route_slug TEXT NOT NULL DEFAULT 'hubspot-leads',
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
                    route_slug TEXT NOT NULL DEFAULT 'hubspot-leads',
                    source TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL DEFAULT '',
                    attempts INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    replayed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_idemp_expires ON idempotency_keys(expires_at);
                CREATE INDEX IF NOT EXISTS idx_traces_received ON event_traces(received_at DESC);
                CREATE INDEX IF NOT EXISTS idx_traces_status ON event_traces(status);
                CREATE INDEX IF NOT EXISTS idx_traces_route ON event_traces(route_slug);
                CREATE INDEX IF NOT EXISTS idx_dlq_status_created ON dead_letter_queue(status, created_at DESC);
                """
            )
            for table, col, ddl in [
                ("event_traces", "route_slug", "ALTER TABLE event_traces ADD COLUMN route_slug TEXT NOT NULL DEFAULT 'hubspot-leads'"),
                ("dead_letter_queue", "route_slug", "ALTER TABLE dead_letter_queue ADD COLUMN route_slug TEXT NOT NULL DEFAULT 'hubspot-leads'"),
                ("dead_letter_queue", "dedupe_key", "ALTER TABLE dead_letter_queue ADD COLUMN dedupe_key TEXT NOT NULL DEFAULT ''"),
            ]:
                cols = {r["name"] for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
                if col not in cols:
                    self._conn.execute(ddl)
            self._conn.commit()

    def ensure_default_routes(self) -> None:
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) AS c FROM routes").fetchone()["c"]
            if count > 0:
                return
            now = _utc_now_iso()
            default_target = os.environ.get("UPSTREAM_TARGET_URL", "internal://sink/ok")
            defaults = [
                (
                    "hubspot-leads",
                    "HubSpot Lead Sync",
                    "hubspot_webhook",
                    default_target,
                    "",
                    os.environ.get("WEBHOOK_SIGNING_SECRET", ""),
                    3600,
                    3,
                    1,
                    1,
                    now,
                    now,
                ),
                (
                    "stripe-billing",
                    "Stripe Billing Alerts",
                    "stripe_webhook",
                    default_target,
                    "",
                    "",
                    3600,
                    4,
                    0,
                    1,
                    now,
                    now,
                ),
                (
                    "n8n-crm-bridge",
                    "n8n CRM Bridge",
                    "n8n_workflow",
                    default_target,
                    "",
                    "",
                    1800,
                    3,
                    1,
                    1,
                    now,
                    now,
                ),
            ]
            self._conn.executemany(
                """
                INSERT INTO routes (
                    slug, name, source_type, destination_url, auth_header, signing_secret,
                    idempotency_ttl, max_retries, enable_llm_extract, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                defaults,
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

    # --- Routes CRUD ---
    def list_routes(self, *, mask_secrets: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM routes ORDER BY created_at ASC").fetchall()
        routes = [self._row_to_route(r) for r in rows]
        return [self.public_route(rt) for rt in routes] if mask_secrets else routes

    def get_route(self, slug: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM routes WHERE slug = ?", (slug,)).fetchone()
        return self._row_to_route(row) if row else None

    @staticmethod
    def public_route(route: dict[str, Any]) -> dict[str, Any]:
        """Return a safe representation of a route without exposing plaintext secrets."""
        return {
            "slug": route["slug"],
            "name": route["name"],
            "source_type": route["source_type"],
            "destination_url": route["destination_url"],
            "has_auth_header": bool(route["auth_header"]),
            "auth_header_masked": mask_secret(route["auth_header"]),
            "has_signing_secret": bool(route["signing_secret"]),
            "signing_secret_masked": mask_secret(route["signing_secret"]),
            "idempotency_ttl": route["idempotency_ttl"],
            "max_retries": route["max_retries"],
            "enable_llm_extract": route["enable_llm_extract"],
            "enabled": route["enabled"],
            "created_at": route["created_at"],
            "updated_at": route["updated_at"],
        }

    def upsert_route(self, data: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now_iso()
        slug = data["slug"].strip().lower()
        existing = self.get_route(slug)
        created_at = existing["created_at"] if existing else now

        auth_val = data.get("auth_header", "")
        if auth_val == "__KEEP__" and existing:
            auth_val = existing["auth_header"]
        secret_val = data.get("signing_secret", "")
        if secret_val == "__KEEP__" and existing:
            secret_val = existing["signing_secret"]

        settings = self.get_settings()
        default_ttl = int(settings.get("default_ttl_seconds", "3600") or 3600)
        default_retries = int(settings.get("default_max_retries", "3") or 3)

        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO routes (
                    slug, name, source_type, destination_url, auth_header, signing_secret,
                    idempotency_ttl, max_retries, enable_llm_extract, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    slug,
                    data["name"].strip(),
                    data.get("source_type", "generic").strip() or "generic",
                    data["destination_url"].strip(),
                    (auth_val or "").strip(),
                    (secret_val or "").strip(),
                    int(data.get("idempotency_ttl") or default_ttl),
                    int(data.get("max_retries") or default_retries),
                    1 if data.get("enable_llm_extract", True) else 0,
                    1 if data.get("enabled", True) else 0,
                    created_at,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_route(slug)  # type: ignore[return-value]

    def delete_route(self, slug: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM routes WHERE slug = ?", (slug,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def generate_secret() -> str:
        return f"whsec_{secrets.token_hex(16)}"

    @staticmethod
    def _row_to_route(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "slug": row["slug"],
            "name": row["name"],
            "source_type": row["source_type"],
            "destination_url": row["destination_url"],
            "auth_header": row["auth_header"],
            "signing_secret": row["signing_secret"],
            "idempotency_ttl": row["idempotency_ttl"],
            "max_retries": row["max_retries"],
            "enable_llm_extract": bool(row["enable_llm_extract"]),
            "enabled": bool(row["enabled"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- Settings ---
    def get_settings(self) -> dict[str, str]:
        defaults = {
            "llm_base_url": os.environ.get("LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai"),
            "llm_model": os.environ.get("LLM_MODEL", "models/gemini-flash-lite-latest"),
            "llm_api_key": os.environ.get("LLM_API_KEY", ""),
            "llm_timeout_seconds": os.environ.get("LLM_TIMEOUT_SECONDS", "10"),
            "alert_webhook_url": os.environ.get("ALERT_WEBHOOK_URL", ""),
            "default_max_retries": os.environ.get("DEFAULT_MAX_RETRIES", "3"),
            "default_ttl_seconds": os.environ.get("DEFAULT_TTL_SECONDS", "3600"),
        }
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM app_settings").fetchall()
        for r in rows:
            defaults[r["key"]] = r["value"]
        return defaults

    def update_settings(self, updates: dict[str, str]) -> dict[str, str]:
        now = _utc_now_iso()
        with self._lock:
            for k, v in updates.items():
                if v is None:
                    continue
                self._conn.execute(
                    "INSERT OR REPLACE INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (k, str(v), now),
                )
            self._conn.commit()
        return self.get_settings()

    # --- Atomic Idempotency (Eliminates TOCTOU race condition) ---
    def reserve_idempotency(
        self,
        dedupe_key: str,
        fingerprint: str,
        ttl_seconds: int | None = None,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Atomically claim dedupe_key using INSERT OR IGNORE. Returns (acquired, existing_result)."""
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else self.ttl_seconds
        with self._lock:
            # Evict only if this specific key is expired (indexed lookup, O(log n))
            self._conn.execute(
                "DELETE FROM idempotency_keys WHERE dedupe_key = ? AND expires_at <= ?",
                (dedupe_key, now),
            )
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO idempotency_keys
                (dedupe_key, fingerprint, response_json, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    dedupe_key,
                    fingerprint,
                    json.dumps({"status": "in_flight"}),
                    now + ttl,
                    _utc_now_iso(),
                ),
            )
            if cur.rowcount == 1:
                self._conn.commit()
                return True, None
            row = self._conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE dedupe_key = ?",
                (dedupe_key,),
            ).fetchone()
            self._conn.commit()
            return False, (json.loads(row["response_json"]) if row else {"status": "in_flight"})

    def finalize_idempotency(self, dedupe_key: str, result: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE idempotency_keys SET response_json = ? WHERE dedupe_key = ?",
                (json.dumps(result), dedupe_key),
            )
            self._conn.commit()

    def release_idempotency(self, dedupe_key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM idempotency_keys WHERE dedupe_key = ?", (dedupe_key,))
            self._conn.commit()

    # Backwards-compatible helpers
    def get_idempotency(self, dedupe_key: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE dedupe_key = ? AND expires_at > ?",
                (dedupe_key, now),
            ).fetchone()
            return json.loads(row["response_json"]) if row else None

    def set_idempotency(
        self,
        dedupe_key: str,
        fingerprint: str,
        result: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None:
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else self.ttl_seconds
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_keys
                (dedupe_key, fingerprint, response_json, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (dedupe_key, fingerprint, json.dumps(result), now + ttl, _utc_now_iso()),
            )
            self._conn.commit()

    # --- Traces ---
    def record_trace(
        self,
        *,
        route_slug: str,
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
        payload: Any,
        result: dict[str, Any],
        error_message: str | None = None,
        received_at: str | None = None,
        trace_id: str | None = None,
    ) -> str:
        tid = trace_id or f"trc_{uuid.uuid4().hex[:12]}"
        ts = received_at or _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO event_traces (
                    trace_id, received_at, route_slug, source, dedupe_key, email, phone_e164,
                    status, latency_ms, retry_attempts, used_fallback, signature_status,
                    error_message, steps_json, payload_json, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid,
                    ts,
                    route_slug,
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
        return tid

    def list_traces(
        self,
        limit: int = 100,
        status: str | None = None,
        route_slug: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if route_slug and route_slug != "all":
            clauses.append("route_slug = ?")
            params.append(route_slug)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM event_traces {where} ORDER BY received_at DESC LIMIT ?",
                params,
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
            "route_slug": row["route_slug"],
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
        route_slug: str,
        source: str,
        reason: str,
        payload: Any,
        attempts: int,
        dedupe_key: str = "",
    ) -> str:
        dlq_id = f"dlq_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dead_letter_queue (
                    dlq_id, trace_id, route_slug, source, reason, payload_json, dedupe_key, attempts, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (dlq_id, trace_id, route_slug, source, reason, json.dumps(payload), dedupe_key, attempts, _utc_now_iso()),
            )
            self._conn.commit()
        return dlq_id

    def list_dlq(self, limit: int = 200, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status and status != "all":
                rows = self._conn.execute(
                    "SELECT * FROM dead_letter_queue WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM dead_letter_queue ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_dlq(r) for r in rows]

    def get_dlq_item(self, dlq_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dead_letter_queue WHERE dlq_id = ?",
                (dlq_id,),
            ).fetchone()
        return self._row_to_dlq(row) if row else None

    def mark_dlq_replayed(self, dlq_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE dead_letter_queue SET status = 'replayed', replayed_at = ? WHERE dlq_id = ?",
                (_utc_now_iso(), dlq_id),
            )
            self._conn.commit()

    def update_dlq_failure(self, dlq_id: str, *, reason: str, extra_attempts: int, payload: Any) -> None:
        """Update an existing DLQ item in place on failed replay instead of spawning duplicate rows."""
        with self._lock:
            self._conn.execute(
                """
                UPDATE dead_letter_queue
                SET reason = ?, attempts = attempts + ?, payload_json = ?, status = 'pending'
                WHERE dlq_id = ?
                """,
                (reason, extra_attempts, json.dumps(payload), dlq_id),
            )
            self._conn.commit()

    def delete_dlq_item(self, dlq_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM dead_letter_queue WHERE dlq_id = ?", (dlq_id,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_dlq(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "dlq_id": row["dlq_id"],
            "trace_id": row["trace_id"],
            "route_slug": row["route_slug"],
            "source": row["source"],
            "reason": row["reason"],
            "payload": json.loads(row["payload_json"]),
            "dedupe_key": row["dedupe_key"],
            "attempts": row["attempts"],
            "status": row["status"],
            "created_at": row["created_at"],
            "replayed_at": row["replayed_at"],
        }

    # --- SQL-Aggregated Metrics & Executive Analytics (No full-table Python scan) ---
    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            agg = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'processed' THEN 1 ELSE 0 END) AS delivered_direct,
                    SUM(CASE WHEN status IN ('processed', 'fallback_used') THEN 1 ELSE 0 END) AS processed,
                    SUM(CASE WHEN status = 'duplicate_ignored' THEN 1 ELSE 0 END) AS duplicates,
                    SUM(CASE WHEN status = 'fallback_used' THEN 1 ELSE 0 END) AS fallbacks,
                    SUM(CASE WHEN status = 'dlq' THEN 1 ELSE 0 END) AS failed,
                    COALESCE(SUM(CASE WHEN status IN ('processed', 'fallback_used') THEN retry_attempts ELSE 0 END), 0) AS recovered_retries,
                    COALESCE(AVG(latency_ms), 0) AS avg_lat
                FROM event_traces
                """
            ).fetchone()
            total = int(agg["total"] or 0)
            p95 = 0.0
            if total > 0:
                offset = max(0, int(total * 0.95) - 1)
                p95_row = self._conn.execute(
                    "SELECT latency_ms FROM event_traces ORDER BY latency_ms ASC LIMIT 1 OFFSET ?",
                    (offset,),
                ).fetchone()
                p95 = float(p95_row["latency_ms"]) if p95_row else 0.0

            dlq_pending = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM dead_letter_queue WHERE status = 'pending'").fetchone()["c"]
            )
            active_keys = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM idempotency_keys WHERE expires_at > ?",
                    (time.time(),),
                ).fetchone()["c"]
            )
            active_routes = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM routes WHERE enabled = 1").fetchone()["c"]
            )

        delivered_direct = int(agg["delivered_direct"] or 0)
        processed = int(agg["processed"] or 0)
        duplicates = int(agg["duplicates"] or 0)
        failed = int(agg["failed"] or 0)
        deliverable = processed + failed
        success_rate = round((processed / deliverable) * 100, 1) if deliverable > 0 else 100.0

        return {
            "total_events": total,
            "delivered_direct": delivered_direct,
            "processed": processed,
            "duplicates_blocked": duplicates,
            "fallbacks_triggered": int(agg["fallbacks"] or 0),
            "failed_events": failed,
            "dlq_pending": dlq_pending,
            "active_idempotency_keys": active_keys,
            "active_routes": active_routes,
            "total_retries": int(agg["recovered_retries"] or 0),
            "success_rate_pct": success_rate,
            "avg_latency_ms": round(float(agg["avg_lat"] or 0.0), 1),
            "p95_latency_ms": round(p95, 1),
        }

    def get_analytics(self) -> dict[str, Any]:
        """Return per-connection health breakdown, cross-day safe timeline, and unfiltered recent traces."""
        with self._lock:
            routes = self._conn.execute("SELECT slug, name, enabled, source_type FROM routes ORDER BY created_at ASC").fetchall()
            per_route_rows = self._conn.execute(
                """
                SELECT
                    route_slug,
                    COUNT(*) AS total,
                    SUM(CASE WHEN status IN ('processed', 'fallback_used') THEN 1 ELSE 0 END) AS delivered,
                    SUM(CASE WHEN status = 'duplicate_ignored' THEN 1 ELSE 0 END) AS duplicates,
                    SUM(CASE WHEN status = 'dlq' THEN 1 ELSE 0 END) AS failed,
                    COALESCE(SUM(CASE WHEN status IN ('processed', 'fallback_used') THEN retry_attempts ELSE 0 END), 0) AS retries
                FROM event_traces
                GROUP BY route_slug
                """
            ).fetchall()
            recent_rows = self._conn.execute(
                """
                SELECT substr(received_at, 1, 16) AS full_bucket,
                       SUM(CASE WHEN status = 'processed' THEN 1 ELSE 0 END) AS delivered,
                       SUM(CASE WHEN status = 'duplicate_ignored' THEN 1 ELSE 0 END) AS duplicates,
                       SUM(CASE WHEN status = 'fallback_used' THEN 1 ELSE 0 END) AS recovered,
                       SUM(CASE WHEN status = 'dlq' THEN 1 ELSE 0 END) AS failed
                FROM event_traces
                GROUP BY full_bucket
                ORDER BY full_bucket DESC
                LIMIT 10
                """
            ).fetchall()

        stats_map = {r["route_slug"]: r for r in per_route_rows}
        connections = []
        for rt in routes:
            st = stats_map.get(rt["slug"])
            total = int(st["total"]) if st else 0
            delivered = int(st["delivered"]) if st else 0
            duplicates = int(st["duplicates"]) if st else 0
            failed = int(st["failed"]) if st else 0
            retries = int(st["retries"]) if st else 0
            denom = delivered + failed
            rate = round((delivered / denom) * 100, 1) if denom > 0 else 100.0
            connections.append(
                {
                    "slug": rt["slug"],
                    "name": rt["name"],
                    "source_type": rt["source_type"],
                    "enabled": bool(rt["enabled"]),
                    "total": total,
                    "delivered": delivered,
                    "duplicates": duplicates,
                    "failed": failed,
                    "retries": retries,
                    "success_rate_pct": rate,
                }
            )

        timeline = [
            {
                "label": r["full_bucket"][11:16],
                "full_bucket": r["full_bucket"],
                "delivered": int(r["delivered"] or 0),
                "duplicates": int(r["duplicates"] or 0),
                "recovered": int(r["recovered"] or 0),
                "failed": int(r["failed"] or 0),
            }
            for r in reversed(recent_rows)
        ]

        return {
            "metrics": self.get_metrics(),
            "connections": connections,
            "timeline": timeline,
            "recent_traces": self.list_traces(limit=4),
        }
