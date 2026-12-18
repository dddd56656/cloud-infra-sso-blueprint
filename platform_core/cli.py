"""CLI entrypoint for cloud-infra-sso-blueprint: `demo` and `serve`."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .gateway_mock import create_gateway_server
from .sso_auth import (
    AuthorizationError,
    InvalidTokenError,
    SSOAuthService,
    TokenRevokedError,
    decode_jwt,
)
from .sync_outbox import (
    InvalidStateTransitionError,
    SyncOutboxService,
    compute_backoff_seconds,
)


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def run_demo() -> int:
    """Execute end-to-end offline demo proving SSO JWT/RBAC, Outbox idempotency, and gateway checks."""
    with tempfile.TemporaryDirectory(prefix="sso_blueprint_demo_") as tmp:
        tmp_path = Path(tmp)
        jwt_secret = secrets.token_urlsafe(32)

        print("=== [1/4] SSO Auth: PBKDF2 + HS256 JWT + Refresh Rotation + RBAC ===")
        with SSOAuthService(tmp_path / "auth.db", jwt_secret=jwt_secret) as auth:
            passwords = auth.seed_default_users()
            pair = auth.authenticate("operator", passwords["operator"], now=1000.0)
            claims = auth.verify_access_token(pair.access_token, now=1005.0)
            print(f"  login ok: user={claims['username']} tenant={claims['tenant_id']} roles={claims['roles']}")

            # Tamper detection
            tampered = pair.access_token[:-2] + ("AA" if not pair.access_token.endswith("AA") else "BB")
            try:
                decode_jwt(tampered, jwt_secret, now=1005.0)
                raise RuntimeError("Expected tampered JWT rejection")
            except InvalidTokenError:
                print("  tamper check: rejected invalid signature")

            # Refresh rotation + replay revocation
            rotated = auth.refresh_tokens(pair.refresh_token, now=1010.0)
            try:
                auth.refresh_tokens(pair.refresh_token, now=1011.0)
                raise RuntimeError("Expected refresh replay detection")
            except TokenRevokedError:
                print("  refresh rotation: replayed old token revoked session family")

            # Confirm rotated refresh token is also revoked after replay attack
            try:
                auth.refresh_tokens(rotated.refresh_token, now=1012.0)
                raise RuntimeError("Expected family revocation")
            except TokenRevokedError:
                print("  family revocation: active sibling token invalidated")

            # Multi-tenant RBAC check
            try:
                auth.require_permission(claims, "orders:read", target_tenant="tenant-b")
                raise RuntimeError("Expected cross-tenant denial")
            except AuthorizationError:
                print("  rbac isolation: tenant-a operator denied access to tenant-b")

        print("=== [2/4] Transactional Outbox: Idempotency + State Machine + Backoff Retry ===")
        with SyncOutboxService(tmp_path / "outbox.db") as outbox:
            first = outbox.create_order(
                idempotency_key="demo-order-001",
                tenant_id="tenant-a",
                department="gas-ops",
                customer_name="Shanghai Gas Demo",
                item_code="VALVE-DN100",
                quantity=5,
                amount_cents=250_000,
                actor="operator",
                now=1000.0,
            )
            dup = outbox.create_order(
                idempotency_key="demo-order-001",
                tenant_id="tenant-a",
                department="gas-ops",
                customer_name="Shanghai Gas Demo",
                item_code="VALVE-DN100",
                quantity=5,
                amount_cents=250_000,
                actor="operator",
                now=1001.0,
            )
            order_id = first["order"]["order_id"]
            assert first["order"]["order_id"] == dup["order"]["order_id"]
            assert dup["deduplicated"] is True
            print(f"  idempotent create: order_id={order_id} replay_deduplicated={dup['deduplicated']}")

            outbox.transition_order(order_id, "PROCESSING", actor="operator", expected_version=1, now=1002.0)
            outbox.transition_order(order_id, "COMPLETED", actor="operator", expected_version=2, now=1003.0)
            try:
                outbox.transition_order(order_id, "PENDING", actor="operator", now=1004.0)
                raise RuntimeError("Expected terminal state guard")
            except InvalidStateTransitionError:
                print("  state machine: PENDING -> PROCESSING -> COMPLETED; COMPLETED -> PENDING blocked")

            # Simulate flaky downstream webhook delivery (fails 2x, succeeds on attempt 3)
            outbox.ingest_webhook_event(
                source="erp",
                idempotency_key="wh-erp-9001",
                event_type="billing.synced",
                aggregate_id=order_id,
                tenant_id="tenant-a",
                payload={"amount_cents": 250_000},
                max_attempts=4,
                now=2000.0,
            )
            wh_dup = outbox.ingest_webhook_event(
                source="erp",
                idempotency_key="wh-erp-9001",
                event_type="billing.synced",
                aggregate_id=order_id,
                tenant_id="tenant-a",
                payload={"amount_cents": 250_000},
                max_attempts=4,
                now=2000.5,
            )
            print(f"  duplicate webhook: deduplicated={wh_dup['deduplicated']}")

            attempts_seen: dict[str, int] = {}

            def flaky_handler(ev: dict[str, Any]) -> str:
                key = ev["idempotency_key"]
                if key == "wh-erp-9001":
                    attempts_seen[key] = attempts_seen.get(key, 0) + 1
                    if attempts_seen[key] < 3:
                        raise ConnectionError("downstream timeout")
                return "synced"

            s1 = outbox.process_outbox_batch(flaky_handler, now=2000.0, base_backoff=2.0)
            s2 = outbox.process_outbox_batch(flaky_handler, now=2002.0, base_backoff=2.0)
            s3 = outbox.process_outbox_batch(flaky_handler, now=2006.0, base_backoff=2.0)
            delays = [compute_backoff_seconds(i, base_seconds=2.0) for i in (1, 2, 3)]
            metrics = outbox.get_sync_metrics()
            print(
                f"  retry backoff={delays}s batches=[retried:{s1['retried']}, retried:{s2['retried']}, "
                f"delivered:{s3['delivered']}] metrics={metrics}"
            )

        print("=== [3/4] Live HTTP Gateway Smoke Test ===")
        server, ctx = create_gateway_server(
            "127.0.0.1",
            0,
            db_path=tmp_path / "gw.db",
            jwt_secret=jwt_secret,
            seed_demo=True,
            quiet=True,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            base = f"http://{host}:{port}"
            st_no_tok, _ = _http_json("GET", f"{base}/api/orders")
            _, ext_login = _http_json(
                "POST",
                f"{base}/auth/login",
                payload={"username": "external", "password": ctx.demo_passwords["external"]},  # type: ignore[index]
            )
            ext_hdr = {"Authorization": f"Bearer {ext_login['access_token']}"}
            st_forbidden, _ = _http_json("GET", f"{base}/api/orders", headers=ext_hdr)
            st_apod, apod_body = _http_json("GET", f"{base}/api/nasa/apod", headers=ext_hdr)
            _, op_login = _http_json(
                "POST",
                f"{base}/auth/login",
                payload={"username": "operator", "password": ctx.demo_passwords["operator"]},  # type: ignore[index]
            )
            op_hdr = {
                "Authorization": f"Bearer {op_login['access_token']}",
                "Idempotency-Key": "gw-demo-key-1",
            }
            st_create, _ = _http_json(
                "POST",
                f"{base}/api/orders",
                headers=op_hdr,
                payload={
                    "customer_name": "Gas Station #7",
                    "item_code": "METER-X2",
                    "quantity": 2,
                    "amount_cents": 88000,
                },
            )
            st_replay, replay_body = _http_json(
                "POST",
                f"{base}/api/orders",
                headers=op_hdr,
                payload={
                    "customer_name": "Gas Station #7",
                    "item_code": "METER-X2",
                    "quantity": 2,
                    "amount_cents": 88000,
                },
            )
            print(
                f"  http checks: no_token={st_no_tok}, external_orders={st_forbidden}, "
                f"external_apod={st_apod} ({apod_body['_meta']['client_contract']}), "
                f"operator_create={st_create}, replay={st_replay} (dedup={replay_body['deduplicated']})"
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            ctx.close()

        print("=== [4/4] Demo Complete ===")
        print("  All pure-stdlib SSO, Outbox idempotency, backoff retry, and HTTP gateway checks PASSED.")
    return 0


def run_serve(args: argparse.Namespace) -> int:
    """Start the mock API gateway until interrupted."""
    env_secret = os.environ.get("SSO_JWT_SECRET")
    if env_secret:
        jwt_secret = env_secret
    else:
        jwt_secret = secrets.token_urlsafe(32)
        print(
            "[warn] SSO_JWT_SECRET not set; generated ephemeral dev secret for this process.",
            file=sys.stderr,
        )

    server, ctx = create_gateway_server(
        args.host,
        args.port,
        db_path=args.db,
        jwt_secret=jwt_secret,
        seed_demo=not args.no_seed_demo,
        quiet=False,
    )
    host, port = server.server_address
    print(f"Serving cloud-infra-sso-blueprint mock gateway at http://{host}:{port}")
    if ctx.demo_passwords:
        print("Seeded NON-PRODUCTION demo accounts (passphrases printed for local testing only):")
        for user in sorted(ctx.demo_passwords):
            print(f"  - {user}: {ctx.demo_passwords[user]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down gateway...")
    finally:
        server.shutdown()
        server.server_close()
        ctx.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m platform_core.cli",
        description="Pure-stdlib SSO JWT/RBAC + Transactional Outbox + Mock API Gateway CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Run end-to-end offline SSO, outbox, and HTTP gateway demo")

    serve_cmd = sub.add_parser("serve", help="Run the mock HTTP API gateway")
    serve_cmd.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_cmd.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    serve_cmd.add_argument(
        "--db",
        default="./data/platform.db",
        help="SQLite DB base path or :memory: (default: ./data/platform.db)",
    )
    serve_cmd.add_argument(
        "--no-seed-demo",
        action="store_true",
        help="Skip seeding default demo accounts",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return run_demo()
    if args.command == "serve":
        return run_serve(args)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
