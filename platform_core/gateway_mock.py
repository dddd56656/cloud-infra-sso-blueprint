"""Pure-stdlib `http.server` API gateway enforcing Bearer JWT + multi-tenant RBAC.

Endpoints:
- GET    /health                        (public)
- POST   /auth/login                    (public)
- POST   /auth/refresh                  (public; rotates refresh token)
- POST   /auth/logout                   (revokes Bearer access and/or body refresh token)
- GET    /auth/me                       (JWT required)
- GET    /api/orders                    (orders:read, tenant-scoped)
- POST   /api/orders                    (orders:write, Idempotency-Key supported)
- GET    /api/orders/<order_id>         (orders:read, tenant-scoped)
- PATCH  /api/orders/<order_id>/status  (orders:transition or orders:cancel)
- GET    /api/sync/events               (sync:read, tenant-scoped)
- POST   /api/sync/events               (sync:write, Idempotency-Key supported)
- POST   /api/sync/process              (sync:process)
- GET    /api/nasa/apod                 (nasa:read, offline mock for 知远 client contract)
"""

from __future__ import annotations

import json
import re
import secrets
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .sso_auth import (
    AuthError,
    AuthenticationError,
    AuthorizationError,
    InvalidTokenError,
    SSOAuthService,
    expand_permissions,
    has_permission,
)
from .sync_outbox import (
    ConflictError,
    InvalidStateTransitionError,
    OrderNotFoundError,
    SyncOutboxService,
)

MAX_BODY_BYTES = 1024 * 1024  # 1 MiB

# Deterministic offline dataset matching NASA APOD API fields used by the 知远 Web/Flutter client.
OFFLINE_APOD_CATALOG: list[dict[str, str]] = [
    {
        "date": "2026-12-18",
        "title": "Carina Nebula Cosmic Cliffs (Offline Mock)",
        "explanation": (
            "Synthetic offline APOD record matching the 知远 multi-platform client contract "
            "for repeatable local integration testing without external internet access."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/carina-nebula.jpg",
        "hdurl": "https://offline.local/assets/apod/carina-nebula-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-17",
        "title": "Jezero Crater Delta Stratigraphy (Offline Mock)",
        "explanation": (
            "Mock Mars exploration frame providing deterministic image URL, date, and narrative "
            "fields for React Web and Flutter go-router detail views."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/jezero-delta.jpg",
        "hdurl": "https://offline.local/assets/apod/jezero-delta-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-16",
        "title": "Pillars of Creation Infrared Study (Offline Mock)",
        "explanation": (
            "Offline astronomical metadata fixture validating Bearer JWT protection and "
            "RBAC scoping for external client applications."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/pillars-ir.jpg",
        "hdurl": "https://offline.local/assets/apod/pillars-ir-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-15",
        "title": "Saturn Ring Plane Crossing (Offline Mock)",
        "explanation": (
            "Deterministic planetary catalog entry for offline unit tests and CI smoke checks."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/saturn-rings.jpg",
        "hdurl": "https://offline.local/assets/apod/saturn-rings-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-14",
        "title": "Andromeda Galaxy Dust Lanes (Offline Mock)",
        "explanation": (
            "Deterministic deep-sky sample entry supporting list/detail contract verification."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/andromeda-dust.jpg",
        "hdurl": "https://offline.local/assets/apod/andromeda-dust-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
]

_ORDER_ITEM_RE = re.compile(r"^/api/orders/([A-Za-z0-9_-]+)$")
_ORDER_STATUS_RE = re.compile(r"^/api/orders/([A-Za-z0-9_-]+)/status$")


@dataclass
class GatewayContext:
    """Shared services backing an API gateway instance."""

    auth: SSOAuthService
    outbox: SyncOutboxService
    quiet: bool = True
    demo_passwords: dict[str, str] | None = None

    def close(self) -> None:
        self.outbox.close()
        self.auth.close()


class _GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], context: GatewayContext) -> None:
        self.context = context
        super().__init__(server_address, GatewayRequestHandler)


class GatewayRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler implementing JWT authentication, RBAC checks, and JSON REST routes."""

    protocol_version = "HTTP/1.1"

    @property
    def ctx(self) -> GatewayContext:
        return self.server.context  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not self.ctx.quiet:
            super().log_message(format, *args)

    def _request_id(self) -> str:
        incoming = self.headers.get("X-Correlation-Id") or self.headers.get("X-Request-Id")
        return incoming.strip() if incoming and incoming.strip() else f"req_{secrets.token_hex(6)}"

    def _send_json(self, status: int, body: Any, *, request_id: str | None = None) -> None:
        raw = json.dumps(body, ensure_ascii=False, sort_keys=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", request_id or self._request_id())
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_error_json(
        self,
        status: int,
        error_code: str,
        message: str,
        *,
        request_id: str,
    ) -> None:
        self._send_json(
            status,
            {"error": error_code, "message": message, "request_id": request_id},
            request_id=request_id,
        )

    def _read_json_body(self, *, allow_empty: bool = False) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            if allow_empty:
                return {}
            raise ValueError("Missing request body")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body size out of bounds")
        if length == 0:
            if allow_empty:
                return {}
            raise ValueError("Empty request body")
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Malformed JSON body") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _extract_bearer_token(self) -> str | None:
        auth_header = self.headers.get("Authorization", "")
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise InvalidTokenError("Authorization header must use Bearer <token>")
        return parts[1].strip()

    def _authenticate_request(self) -> dict[str, Any]:
        token = self._extract_bearer_token()
        if not token:
            raise InvalidTokenError("Missing Bearer token")
        return self.ctx.auth.verify_access_token(token)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def _dispatch(self, method: str) -> None:
        req_id = self._request_id()
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        try:
            if method == "GET" and path == "/health":
                metrics = self.ctx.outbox.get_sync_metrics()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "cloud-infra-sso-gateway-mock",
                        "timestamp": int(time.time()),
                        "sync_metrics": metrics,
                    },
                    request_id=req_id,
                )
                return

            if method == "POST" and path == "/auth/login":
                body = self._read_json_body()
                username = str(body.get("username", ""))
                password = str(body.get("password", ""))
                pair = self.ctx.auth.authenticate(username, password)
                self._send_json(HTTPStatus.OK, pair.to_dict(), request_id=req_id)
                return

            if method == "POST" and path == "/auth/refresh":
                body = self._read_json_body()
                refresh_token = body.get("refresh_token")
                if not isinstance(refresh_token, str) or not refresh_token:
                    raise ValueError("refresh_token is required")
                pair = self.ctx.auth.refresh_tokens(refresh_token)
                self._send_json(HTTPStatus.OK, pair.to_dict(), request_id=req_id)
                return

            if method == "POST" and path == "/auth/logout":
                body = self._read_json_body(allow_empty=True)
                access_token = self._extract_bearer_token()
                refresh_token = body.get("refresh_token")
                if refresh_token is not None and not isinstance(refresh_token, str):
                    raise ValueError("refresh_token must be a string")
                result = self.ctx.auth.logout(
                    access_token=access_token,
                    refresh_token=refresh_token,
                )
                self._send_json(HTTPStatus.OK, {"status": "logged_out", **result}, request_id=req_id)
                return

            # All remaining endpoints require a valid Bearer access JWT.
            claims = self._authenticate_request()

            if method == "GET" and path == "/auth/me":
                perms = sorted(expand_permissions(claims.get("roles", []), self.ctx.auth.role_matrix))
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "user_id": claims["sub"],
                        "username": claims["username"],
                        "tenant_id": claims["tenant_id"],
                        "department": claims["department"],
                        "roles": claims["roles"],
                        "permissions": perms,
                    },
                    request_id=req_id,
                )
                return

            if path == "/api/orders" and method == "GET":
                requested_tenant = (query.get("tenant_id") or [None])[0]
                target_tenant = requested_tenant or claims["tenant_id"]
                self.ctx.auth.require_permission(
                    claims, "orders:read", target_tenant=target_tenant
                )
                scope_tenant = None if (
                    requested_tenant is None
                    and has_permission(
                        claims.get("roles", []),
                        "tenant:cross",
                        role_matrix=self.ctx.auth.role_matrix,
                    )
                ) else target_tenant
                orders = self.ctx.outbox.list_orders(tenant_id=scope_tenant)
                self._send_json(
                    HTTPStatus.OK,
                    {"orders": orders, "count": len(orders), "tenant_scope": scope_tenant or "ALL"},
                    request_id=req_id,
                )
                return

            if path == "/api/orders" and method == "POST":
                body = self._read_json_body()
                target_tenant = str(body.get("tenant_id") or claims["tenant_id"])
                self.ctx.auth.require_permission(
                    claims, "orders:write", target_tenant=target_tenant
                )
                idem_key = (
                    self.headers.get("Idempotency-Key")
                    or body.get("idempotency_key")
                    or ""
                )
                result = self.ctx.outbox.create_order(
                    idempotency_key=str(idem_key),
                    tenant_id=target_tenant,
                    department=str(body.get("department") or claims["department"]),
                    customer_name=str(body.get("customer_name") or ""),
                    item_code=str(body.get("item_code") or ""),
                    quantity=int(body.get("quantity", 1)),
                    amount_cents=int(body.get("amount_cents", 0)),
                    actor=str(claims["username"]),
                )
                status = HTTPStatus.OK if result["deduplicated"] else HTTPStatus.CREATED
                self._send_json(status, result, request_id=req_id)
                return

            order_match = _ORDER_ITEM_RE.match(path)
            if order_match and method == "GET":
                order_id = order_match.group(1)
                # Note: looks up order to emit explicit 403 on cross-tenant access in this demo.
                # High-sensitivity multi-tenant APIs may mask cross-tenant lookups as 404.
                order = self.ctx.outbox.get_order(order_id)
                self.ctx.auth.require_permission(
                    claims, "orders:read", target_tenant=order["tenant_id"]
                )
                self._send_json(HTTPStatus.OK, {"order": order}, request_id=req_id)
                return

            status_match = _ORDER_STATUS_RE.match(path)
            if status_match and method == "PATCH":
                order_id = status_match.group(1)
                body = self._read_json_body()
                target_state = str(body.get("status", "")).strip().upper()
                order = self.ctx.outbox.get_order(order_id)
                needed_perm = "orders:cancel" if target_state == "CANCELLED" else "orders:transition"
                self.ctx.auth.require_permission(
                    claims, needed_perm, target_tenant=order["tenant_id"]
                )
                expected_version = body.get("expected_version")
                result = self.ctx.outbox.transition_order(
                    order_id,
                    target_state,
                    actor=str(claims["username"]),
                    tenant_id=order["tenant_id"],
                    expected_version=int(expected_version) if expected_version is not None else None,
                    reason=str(body.get("reason") or ""),
                )
                self._send_json(HTTPStatus.OK, result, request_id=req_id)
                return

            if path == "/api/sync/events" and method == "GET":
                requested_tenant = (query.get("tenant_id") or [None])[0]
                target_tenant = requested_tenant or claims["tenant_id"]
                self.ctx.auth.require_permission(
                    claims, "sync:read", target_tenant=target_tenant
                )
                events = self.ctx.outbox.list_outbox_events(tenant_id=target_tenant)
                metrics = self.ctx.outbox.get_sync_metrics(tenant_id=target_tenant)
                self._send_json(
                    HTTPStatus.OK,
                    {"events": events, "metrics": metrics},
                    request_id=req_id,
                )
                return

            if path == "/api/sync/events" and method == "POST":
                body = self._read_json_body()
                target_tenant = str(body.get("tenant_id") or claims["tenant_id"])
                self.ctx.auth.require_permission(
                    claims, "sync:write", target_tenant=target_tenant
                )
                idem_key = (
                    self.headers.get("Idempotency-Key")
                    or body.get("idempotency_key")
                    or ""
                )
                payload = body.get("payload")
                if payload is None:
                    payload = {}
                if not isinstance(payload, dict):
                    raise ValueError("payload must be a JSON object")
                result = self.ctx.outbox.ingest_webhook_event(
                    source=str(body.get("source") or "external-webhook"),
                    idempotency_key=str(idem_key),
                    event_type=str(body.get("event_type") or "sync.updated"),
                    aggregate_id=str(body.get("aggregate_id") or "agg_unknown"),
                    tenant_id=target_tenant,
                    payload=payload,
                    max_attempts=int(body.get("max_attempts", 4)),
                )
                status = HTTPStatus.OK if result["deduplicated"] else HTTPStatus.CREATED
                self._send_json(status, result, request_id=req_id)
                return

            if path == "/api/sync/process" and method == "POST":
                self.ctx.auth.require_permission(claims, "sync:process")
                body = self._read_json_body(allow_empty=True)
                limit = int(body.get("limit", 20))
                stats = self.ctx.outbox.process_outbox_batch(limit=limit)
                self._send_json(HTTPStatus.OK, {"status": "processed", "stats": stats}, request_id=req_id)
                return

            if path == "/api/nasa/apod" and method == "GET":
                self.ctx.auth.require_permission(claims, "nasa:read")
                self._handle_apod(query, req_id)
                return

            self._send_error_json(
                HTTPStatus.NOT_FOUND, "not_found", f"Route {method} {path} not found", request_id=req_id
            )
        except AuthorizationError as exc:
            self._send_error_json(HTTPStatus.FORBIDDEN, "forbidden", str(exc), request_id=req_id)
        except (AuthenticationError, AuthError) as exc:
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "unauthorized", str(exc), request_id=req_id)
        except OrderNotFoundError as exc:
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", str(exc), request_id=req_id)
        except (InvalidStateTransitionError, ConflictError) as exc:
            self._send_error_json(HTTPStatus.CONFLICT, "conflict", str(exc), request_id=req_id)
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "bad_request", str(exc), request_id=req_id)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "internal_error",
                f"Unexpected error: {type(exc).__name__}",
                request_id=req_id,
            )

    def _handle_apod(self, query: dict[str, list[str]], req_id: str) -> None:
        meta = {
            "source": "offline_mock",
            "client_contract": "zhiyuan-apod-v1",
            "note": "Offline mock matching NASA APOD schema for Web (React) and Mobile (Flutter go-router).",
        }
        count_raw = (query.get("count") or [None])[0]
        if count_raw is not None:
            try:
                count = int(count_raw)
            except ValueError as exc:
                raise ValueError("count must be an integer") from exc
            if count < 1 or count > len(OFFLINE_APOD_CATALOG):
                raise ValueError(f"count must be between 1 and {len(OFFLINE_APOD_CATALOG)}")
            items = [{**item, "_meta": meta} for item in OFFLINE_APOD_CATALOG[:count]]
            self._send_json(HTTPStatus.OK, {"items": items, "count": len(items), "_meta": meta}, request_id=req_id)
            return

        date_raw = (query.get("date") or [None])[0]
        selected = OFFLINE_APOD_CATALOG[0]
        if date_raw:
            for item in OFFLINE_APOD_CATALOG:
                if item["date"] == date_raw:
                    selected = item
                    break
            else:
                selected = {**OFFLINE_APOD_CATALOG[0], "date": date_raw}
        self._send_json(HTTPStatus.OK, {**selected, "_meta": meta}, request_id=req_id)


def create_gateway_server(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    db_path: str | Path = ":memory:",
    jwt_secret: str | None = None,
    seed_demo: bool = True,
    quiet: bool = True,
    pbkdf2_iterations: int = 120_000,
) -> tuple[ThreadingHTTPServer, GatewayContext]:
    """Instantiate a ThreadingHTTPServer gateway with SSO + Outbox SQLite stores."""
    db_str = str(db_path)
    if db_str == ":memory:":
        auth_db = ":memory:"
        outbox_db = ":memory:"
    else:
        base = Path(db_str)
        base.parent.mkdir(parents=True, exist_ok=True)
        auth_db = str(base.with_name(f"{base.stem}_auth{base.suffix or '.db'}"))
        outbox_db = str(base.with_name(f"{base.stem}_outbox{base.suffix or '.db'}"))

    auth = SSOAuthService(auth_db, jwt_secret=jwt_secret, pbkdf2_iterations=pbkdf2_iterations)
    outbox = SyncOutboxService(outbox_db)
    demo_passwords = auth.seed_default_users() if seed_demo else None
    context = GatewayContext(auth=auth, outbox=outbox, quiet=quiet, demo_passwords=demo_passwords)
    server = _GatewayHTTPServer((host, port), context)
    return server, context
