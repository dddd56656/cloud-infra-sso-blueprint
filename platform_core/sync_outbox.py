"""SQLite Transactional Outbox + Idempotency Key + Exponential Backoff + Order State Machine.

Guarantees:
1. Order creation and outbox event insertion occur atomically in one SQLite transaction.
2. Duplicate webhook / message deliveries carrying the same `idempotency_key` never double-apply.
3. Failed deliveries retry with deterministic exponential backoff until `max_attempts`, then
   move cleanly to `DEAD_LETTER`.
4. Order workflow state transitions are strictly guarded against illegal jumps and stale versions.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable

ORDER_STATES: frozenset[str] = frozenset(
    {"PENDING", "PROCESSING", "COMPLETED", "CANCELLED", "FAILED"}
)

ORDER_TRANSITIONS: dict[str, frozenset[str]] = {
    "PENDING": frozenset({"PROCESSING", "CANCELLED"}),
    "PROCESSING": frozenset({"COMPLETED", "FAILED", "CANCELLED"}),
    "FAILED": frozenset({"PROCESSING", "CANCELLED"}),
    "COMPLETED": frozenset(),
    "CANCELLED": frozenset(),
}


class SyncOutboxError(Exception):
    """Base error for transactional outbox and order workflow operations."""


class OrderNotFoundError(SyncOutboxError):
    """Order ID does not exist (or is outside tenant scope)."""


class InvalidStateTransitionError(SyncOutboxError):
    """Requested order status transition violates the state machine."""


class ConflictError(SyncOutboxError):
    """Optimistic-lock version conflict or mismatched idempotency request."""


def compute_backoff_seconds(
    attempts: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
) -> float:
    """Compute exponential backoff delay: min(max_seconds, base_seconds * 2^(attempts - 1))."""
    if attempts < 1:
        return 0.0
    delay = float(base_seconds) * (2 ** (attempts - 1))
    return min(float(max_seconds), delay)


class SyncOutboxService:
    """Transactional outbox, idempotent inbox consumer, and order state-machine engine."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    department TEXT NOT NULL,
                    customer_name TEXT NOT NULL,
                    item_code TEXT NOT NULL,
                    quantity INTEGER NOT NULL CHECK (quantity > 0),
                    amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
                    status TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS order_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    order_id TEXT NOT NULL,
                    from_state TEXT,
                    to_state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (order_id) REFERENCES orders (order_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS outbox_events (
                    event_id TEXT PRIMARY KEY,
                    aggregate_type TEXT NOT NULL,
                    aggregate_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 4,
                    next_retry_at REAL NOT NULL,
                    last_error TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    delivered_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_outbox_status_retry
                    ON outbox_events (status, next_retry_at);

                CREATE TABLE IF NOT EXISTS processed_inbox (
                    idempotency_key TEXT PRIMARY KEY,
                    event_id TEXT,
                    source TEXT NOT NULL,
                    handler_result TEXT NOT NULL,
                    processed_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sync_apply_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    aggregate_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    applied_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "SyncOutboxService":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _order_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "order_id": row["order_id"],
            "idempotency_key": row["idempotency_key"],
            "tenant_id": row["tenant_id"],
            "department": row["department"],
            "customer_name": row["customer_name"],
            "item_code": row["item_code"],
            "quantity": row["quantity"],
            "amount_cents": row["amount_cents"],
            "status": row["status"],
            "version": row["version"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _event_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": row["event_id"],
            "aggregate_type": row["aggregate_type"],
            "aggregate_id": row["aggregate_id"],
            "event_type": row["event_type"],
            "idempotency_key": row["idempotency_key"],
            "source": row["source"],
            "tenant_id": row["tenant_id"],
            "payload": json.loads(row["payload_json"]),
            "status": row["status"],
            "attempts": row["attempts"],
            "max_attempts": row["max_attempts"],
            "next_retry_at": row["next_retry_at"],
            "last_error": row["last_error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "delivered_at": row["delivered_at"],
        }

    def create_order(
        self,
        *,
        idempotency_key: str,
        tenant_id: str,
        department: str,
        customer_name: str,
        item_code: str,
        quantity: int,
        amount_cents: int,
        actor: str,
        max_attempts: int = 4,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically create an order and enqueue its `order.created` outbox event."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        if int(quantity) <= 0:
            raise ValueError("quantity must be > 0")
        if int(amount_cents) < 0:
            raise ValueError("amount_cents must be >= 0")

        ts = time.time() if now is None else float(now)
        order_id = f"ord_{secrets.token_hex(8)}"
        event_id = f"evt_{secrets.token_hex(8)}"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT * FROM orders WHERE idempotency_key = ?", (key,)
                ).fetchone()
                if existing is not None:
                    self._conn.execute("COMMIT")
                    return {
                        "order": self._order_dict(existing),
                        "deduplicated": True,
                        "event_id": None,
                    }

                self._conn.execute(
                    """
                    INSERT INTO orders
                        (order_id, idempotency_key, tenant_id, department, customer_name,
                         item_code, quantity, amount_cents, status, version, created_by,
                         created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 1, ?, ?, ?)
                    """,
                    (
                        order_id,
                        key,
                        tenant_id,
                        department,
                        customer_name,
                        item_code,
                        int(quantity),
                        int(amount_cents),
                        actor,
                        ts,
                        ts,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO order_history (order_id, from_state, to_state, actor, reason, created_at)
                    VALUES (?, NULL, 'PENDING', ?, 'order_created', ?)
                    """,
                    (order_id, actor, ts),
                )
                payload = {
                    "order_id": order_id,
                    "tenant_id": tenant_id,
                    "department": department,
                    "customer_name": customer_name,
                    "item_code": item_code,
                    "quantity": int(quantity),
                    "amount_cents": int(amount_cents),
                    "status": "PENDING",
                    "version": 1,
                }
                self._conn.execute(
                    """
                    INSERT INTO outbox_events
                        (event_id, aggregate_type, aggregate_id, event_type, idempotency_key,
                         source, tenant_id, payload_json, status, attempts, max_attempts,
                         next_retry_at, last_error, created_at, updated_at, delivered_at)
                    VALUES (?, 'order', ?, 'order.created', ?, 'order-service', ?, ?, 'PENDING',
                            0, ?, ?, NULL, ?, ?, NULL)
                    """,
                    (
                        event_id,
                        order_id,
                        f"outbox:{key}:v1",
                        tenant_id,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        int(max_attempts),
                        ts,
                        ts,
                        ts,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?", (order_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return {"order": self._order_dict(row), "deduplicated": False, "event_id": event_id}

    def get_order(self, order_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM orders WHERE order_id = ?", (order_id,)
            ).fetchone()
            if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
                raise OrderNotFoundError(f"Order '{order_id}' not found")
            history_rows = self._conn.execute(
                "SELECT from_state, to_state, actor, reason, created_at FROM order_history WHERE order_id = ? ORDER BY id ASC",
                (order_id,),
            ).fetchall()
        order = self._order_dict(row)
        order["history"] = [dict(h) for h in history_rows]
        return order

    def list_orders(self, *, tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM orders WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM orders ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._order_dict(r) for r in rows]

    def transition_order(
        self,
        order_id: str,
        to_state: str,
        *,
        actor: str,
        tenant_id: str | None = None,
        expected_version: int | None = None,
        reason: str = "",
        max_attempts: int = 4,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Transition an order state atomically with outbox emission and version guard."""
        target = to_state.strip().upper()
        if target not in ORDER_STATES:
            raise InvalidStateTransitionError(f"Unknown target order state: {target}")
        ts = time.time() if now is None else float(now)
        event_id = f"evt_{secrets.token_hex(8)}"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?", (order_id,)
                ).fetchone()
                if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
                    raise OrderNotFoundError(f"Order '{order_id}' not found")

                current_state = row["status"]
                current_version = int(row["version"])
                if expected_version is not None and current_version != int(expected_version):
                    raise ConflictError(
                        f"Version conflict: expected {expected_version}, actual {current_version}"
                    )

                allowed = ORDER_TRANSITIONS[current_state]
                if target not in allowed:
                    raise InvalidStateTransitionError(
                        f"Cannot transition order from {current_state} to {target}"
                    )

                new_version = current_version + 1
                self._conn.execute(
                    """
                    UPDATE orders
                    SET status = ?, version = ?, updated_at = ?
                    WHERE order_id = ? AND version = ?
                    """,
                    (target, new_version, ts, order_id, current_version),
                )
                self._conn.execute(
                    """
                    INSERT INTO order_history (order_id, from_state, to_state, actor, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (order_id, current_state, target, actor, reason or f"transition_to_{target.lower()}", ts),
                )
                payload = {
                    "order_id": order_id,
                    "tenant_id": row["tenant_id"],
                    "from_state": current_state,
                    "to_state": target,
                    "version": new_version,
                    "actor": actor,
                    "reason": reason,
                }
                self._conn.execute(
                    """
                    INSERT INTO outbox_events
                        (event_id, aggregate_type, aggregate_id, event_type, idempotency_key,
                         source, tenant_id, payload_json, status, attempts, max_attempts,
                         next_retry_at, last_error, created_at, updated_at, delivered_at)
                    VALUES (?, 'order', ?, ?, ?, 'order-service', ?, ?, 'PENDING',
                            0, ?, ?, NULL, ?, ?, NULL)
                    """,
                    (
                        event_id,
                        order_id,
                        f"order.{target.lower()}",
                        f"outbox:{order_id}:v{new_version}:{target}",
                        row["tenant_id"],
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        int(max_attempts),
                        ts,
                        ts,
                        ts,
                    ),
                )
                updated = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?", (order_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return {"order": self._order_dict(updated), "event_id": event_id}

    def ingest_webhook_event(
        self,
        *,
        source: str,
        idempotency_key: str,
        event_type: str,
        aggregate_id: str,
        tenant_id: str,
        payload: dict[str, Any],
        max_attempts: int = 4,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Enqueue a multi-source webhook event idempotently into the outbox."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        ts = time.time() if now is None else float(now)
        event_id = f"evt_{secrets.token_hex(8)}"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing_outbox = self._conn.execute(
                    "SELECT event_id, status FROM outbox_events WHERE idempotency_key = ?", (key,)
                ).fetchone()
                if existing_outbox is not None:
                    self._conn.execute("COMMIT")
                    return {
                        "accepted": False,
                        "deduplicated": True,
                        "event_id": existing_outbox["event_id"],
                        "status": existing_outbox["status"],
                    }
                existing_inbox = self._conn.execute(
                    "SELECT event_id FROM processed_inbox WHERE idempotency_key = ?", (key,)
                ).fetchone()
                if existing_inbox is not None:
                    self._conn.execute("COMMIT")
                    return {
                        "accepted": False,
                        "deduplicated": True,
                        "event_id": existing_inbox["event_id"],
                        "status": "DELIVERED",
                    }

                self._conn.execute(
                    """
                    INSERT INTO outbox_events
                        (event_id, aggregate_type, aggregate_id, event_type, idempotency_key,
                         source, tenant_id, payload_json, status, attempts, max_attempts,
                         next_retry_at, last_error, created_at, updated_at, delivered_at)
                    VALUES (?, 'external_sync', ?, ?, ?, ?, ?, ?, 'PENDING',
                            0, ?, ?, NULL, ?, ?, NULL)
                    """,
                    (
                        event_id,
                        aggregate_id,
                        event_type,
                        key,
                        source,
                        tenant_id,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        int(max_attempts),
                        ts,
                        ts,
                        ts,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return {"accepted": True, "deduplicated": False, "event_id": event_id, "status": "PENDING"}

    def deliver_event_direct(
        self,
        *,
        source: str,
        idempotency_key: str,
        event_type: str,
        aggregate_id: str,
        tenant_id: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Apply an incoming webhook directly with an idempotent inbox guard."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        ts = time.time() if now is None else float(now)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT event_id FROM processed_inbox WHERE idempotency_key = ?", (key,)
                ).fetchone()
                if existing is not None:
                    self._conn.execute("COMMIT")
                    return {"applied": False, "deduplicated": True, "idempotency_key": key}

                event_id = f"dir_{secrets.token_hex(8)}"
                self._conn.execute(
                    """
                    INSERT INTO processed_inbox (idempotency_key, event_id, source, handler_result, processed_at)
                    VALUES (?, ?, ?, 'applied_direct', ?)
                    """,
                    (key, event_id, source, ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO sync_apply_log
                        (source, idempotency_key, event_type, aggregate_id, tenant_id, payload_json, applied_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source,
                        key,
                        event_type,
                        aggregate_id,
                        tenant_id,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        ts,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"applied": True, "deduplicated": False, "idempotency_key": key, "event_id": event_id}

    def process_outbox_batch(
        self,
        handler: Callable[[dict[str, Any]], Any] | None = None,
        *,
        now: float | None = None,
        limit: int = 20,
        base_backoff: float = 1.0,
        max_backoff: float = 60.0,
    ) -> dict[str, int]:
        """Claim and dispatch ready outbox events with idempotency check and exponential backoff."""
        ts = time.time() if now is None else float(now)
        stats = {
            "claimed": 0,
            "delivered": 0,
            "skipped_duplicate": 0,
            "retried": 0,
            "dead_lettered": 0,
        }

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    """
                    SELECT * FROM outbox_events
                    WHERE status = 'PENDING' AND next_retry_at <= ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (ts, limit),
                ).fetchall()
                claimed_events: list[dict[str, Any]] = []
                for row in rows:
                    new_attempts = int(row["attempts"]) + 1
                    self._conn.execute(
                        """
                        UPDATE outbox_events
                        SET status = 'PROCESSING', attempts = ?, updated_at = ?
                        WHERE event_id = ?
                        """,
                        (new_attempts, ts, row["event_id"]),
                    )
                    ev = self._event_dict(row)
                    ev["attempts"] = new_attempts
                    ev["status"] = "PROCESSING"
                    claimed_events.append(ev)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        stats["claimed"] = len(claimed_events)

        for ev in claimed_events:
            # Check idempotency ledger BEFORE invoking external handler.
            with self._lock:
                already_done = self._conn.execute(
                    "SELECT 1 FROM processed_inbox WHERE idempotency_key = ?",
                    (ev["idempotency_key"],),
                ).fetchone()
                if already_done is not None:
                    self._conn.execute("BEGIN IMMEDIATE")
                    self._conn.execute(
                        """
                        UPDATE outbox_events
                        SET status = 'DELIVERED', delivered_at = ?, updated_at = ?, last_error = NULL
                        WHERE event_id = ?
                        """,
                        (ts, ts, ev["event_id"]),
                    )
                    self._conn.execute("COMMIT")
                    stats["skipped_duplicate"] += 1
                    continue

            try:
                result = handler(ev) if handler is not None else "ok"
                result_str = json.dumps(result, ensure_ascii=False) if result is not None else "ok"
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                with self._lock:
                    self._conn.execute("BEGIN IMMEDIATE")
                    try:
                        if ev["attempts"] >= ev["max_attempts"]:
                            self._conn.execute(
                                """
                                UPDATE outbox_events
                                SET status = 'DEAD_LETTER', last_error = ?, updated_at = ?
                                WHERE event_id = ?
                                """,
                                (err_msg, ts, ev["event_id"]),
                            )
                            stats["dead_lettered"] += 1
                        else:
                            delay = compute_backoff_seconds(
                                ev["attempts"],
                                base_seconds=base_backoff,
                                max_seconds=max_backoff,
                            )
                            self._conn.execute(
                                """
                                UPDATE outbox_events
                                SET status = 'PENDING', next_retry_at = ?, last_error = ?, updated_at = ?
                                WHERE event_id = ?
                                """,
                                (ts + delay, err_msg, ts, ev["event_id"]),
                            )
                            stats["retried"] += 1
                        self._conn.execute("COMMIT")
                    except Exception:
                        self._conn.execute("ROLLBACK")
                        raise
                continue

            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO processed_inbox
                            (idempotency_key, event_id, source, handler_result, processed_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (ev["idempotency_key"], ev["event_id"], ev["source"], result_str, ts),
                    )
                    if cur.rowcount == 1:
                        self._conn.execute(
                            """
                            INSERT OR IGNORE INTO sync_apply_log
                                (source, idempotency_key, event_type, aggregate_id,
                                 tenant_id, payload_json, applied_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ev["source"],
                                ev["idempotency_key"],
                                ev["event_type"],
                                ev["aggregate_id"],
                                ev["tenant_id"],
                                json.dumps(ev["payload"], ensure_ascii=False, sort_keys=True),
                                ts,
                            ),
                        )
                        stats["delivered"] += 1
                    else:
                        stats["skipped_duplicate"] += 1

                    self._conn.execute(
                        """
                        UPDATE outbox_events
                        SET status = 'DELIVERED', delivered_at = ?, updated_at = ?, last_error = NULL
                        WHERE event_id = ?
                        """,
                        (ts, ts, ev["event_id"]),
                    )
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

        return stats

    def list_outbox_events(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM outbox_events {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._event_dict(r) for r in rows]

    def get_sync_metrics(self, *, tenant_id: str | None = None) -> dict[str, int]:
        with self._lock:
            if tenant_id is not None:
                applied = self._conn.execute(
                    "SELECT COUNT(*) FROM sync_apply_log WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()[0]
                rows = self._conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM outbox_events WHERE tenant_id = ? GROUP BY status",
                    (tenant_id,),
                ).fetchall()
            else:
                applied = self._conn.execute("SELECT COUNT(*) FROM sync_apply_log").fetchone()[0]
                rows = self._conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM outbox_events GROUP BY status"
                ).fetchall()
        by_status = {r["status"]: r["cnt"] for r in rows}
        return {
            "applied_total": int(applied),
            "pending": int(by_status.get("PENDING", 0)),
            "processing": int(by_status.get("PROCESSING", 0)),
            "delivered": int(by_status.get("DELIVERED", 0)),
            "dead_letter": int(by_status.get("DEAD_LETTER", 0)),
        }

    def list_apply_log(self, *, tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT source, idempotency_key, event_type, aggregate_id, tenant_id, applied_at FROM sync_apply_log WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT source, idempotency_key, event_type, aggregate_id, tenant_id, applied_at FROM sync_apply_log ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]
