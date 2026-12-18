"""Comprehensive unit, integration, HTTP smoke, and infra YAML validation tests.

Compatible with both `python -m unittest discover -s tests -v` and `pytest`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from platform_core import (
    DEFAULT_ROLE_PERMISSIONS,
    AuthorizationError,
    ConflictError,
    InvalidStateTransitionError,
    InvalidTokenError,
    SSOAuthService,
    SyncOutboxService,
    TokenExpiredError,
    TokenRevokedError,
    compute_backoff_seconds,
    decode_jwt,
    encode_jwt,
    has_permission,
    hash_password,
    verify_password,
)
from platform_core.gateway_mock import create_gateway_server

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_SECRET = "unit-test-secret-key-2026-32bytes!!"
# Use faster iterations inside unit tests to keep test suite crisp; default prod is 120_000.
TEST_PBKDF2_ITERS = 10_000


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8")), dict(err.headers.items())


class TestPasswordAndJWT(unittest.TestCase):
    def test_pbkdf2_salted_hash_and_verify(self) -> None:
        h1 = hash_password("StrongPass#2026!", iterations=TEST_PBKDF2_ITERS)
        h2 = hash_password("StrongPass#2026!", iterations=TEST_PBKDF2_ITERS)
        self.assertTrue(h1.startswith(f"pbkdf2_sha256${TEST_PBKDF2_ITERS}$"))
        self.assertNotEqual(h1, h2, "Same password must produce distinct salted hashes")
        self.assertTrue(verify_password("StrongPass#2026!", h1))
        self.assertTrue(verify_password("StrongPass#2026!", h2))
        self.assertFalse(verify_password("WrongPass!", h1))
        self.assertFalse(verify_password("StrongPass#2026!", "StrongPass#2026!"))
        md5_fake = hashlib.md5(b"StrongPass#2026!").hexdigest()
        self.assertFalse(verify_password("StrongPass#2026!", md5_fake))
        self.assertFalse(verify_password("StrongPass#2026!", "pbkdf2_sha256$100$bad"))

    def test_jwt_sign_verify_and_tamper_reject(self) -> None:
        token = encode_jwt(
            {
                "iss": "test-issuer",
                "sub": "u1",
                "typ": "access",
                "jti": "j1",
                "iat": 1000,
                "nbf": 1000,
                "exp": 1600,
            },
            TEST_SECRET,
        )
        claims = decode_jwt(
            token,
            TEST_SECRET,
            now=1200,
            expected_type="access",
            issuer="test-issuer",
        )
        self.assertEqual(claims["sub"], "u1")

        # Tamper payload while reusing original signature
        h, p, s = token.split(".")
        tampered_payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "iss": "test-issuer",
                    "sub": "admin",
                    "typ": "access",
                    "jti": "j1",
                    "iat": 1000,
                    "exp": 1600,
                }
            ).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{h}.{tampered_payload}.{s}", TEST_SECRET, now=1200)

        # Wrong secret rejected
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, "another-wrong-secret-key-2026-!!", now=1200)

        # Tampered signature rejected
        bad_sig = s[:-1] + ("A" if s[-1] != "A" else "B")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{h}.{p}.{bad_sig}", TEST_SECRET, now=1200)

        # Reject alg=none attack
        none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{none_hdr}.{p}.", TEST_SECRET, now=1200)

    def test_jwt_expiry_nbf_type_and_issuer(self) -> None:
        token = encode_jwt(
            {"iss": "sso", "sub": "u1", "typ": "refresh", "jti": "r1", "nbf": 100, "exp": 200},
            TEST_SECRET,
        )
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, TEST_SECRET, now=50)
        with self.assertRaises(TokenExpiredError):
            decode_jwt(token, TEST_SECRET, now=200)
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, TEST_SECRET, now=150, expected_type="access")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, TEST_SECRET, now=150, issuer="other")

    def test_sso_stores_no_plaintext_and_rotates_refresh_with_replay_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "auth.db"
            with SSOAuthService(
                db_path,
                jwt_secret=TEST_SECRET,
                pbkdf2_iterations=TEST_PBKDF2_ITERS,
            ) as auth:
                auth.register_user(
                    "alice",
                    "AliceSecret#2026",
                    tenant_id="tenant-a",
                    department="ops",
                    roles=["dept_operator"],
                    now=1000,
                )

                # Confirm password is never stored in plaintext inside SQLite
                conn = sqlite3.connect(db_path)
                try:
                    raw_hash = conn.execute(
                        "SELECT password_hash FROM users WHERE username = 'alice'"
                    ).fetchone()[0]
                finally:
                    conn.close()
                self.assertNotIn("AliceSecret#2026", raw_hash)
                self.assertTrue(raw_hash.startswith("pbkdf2_sha256$"))

                pair1 = auth.authenticate("alice", "AliceSecret#2026", now=1000)
                claims = auth.verify_access_token(pair1.access_token, now=1010)
                self.assertEqual(claims["username"], "alice")

                # Rotate refresh token once
                pair2 = auth.refresh_tokens(pair1.refresh_token, now=1020)
                self.assertNotEqual(pair1.refresh_token, pair2.refresh_token)
                self.assertNotEqual(pair1.access_token, pair2.access_token)

                # Replaying old rotated refresh token MUST trigger family revocation
                with self.assertRaises(TokenRevokedError):
                    auth.refresh_tokens(pair1.refresh_token, now=1025)
                with self.assertRaises(TokenRevokedError):
                    auth.refresh_tokens(pair2.refresh_token, now=1026)

                # Fresh login + logout revokes access & refresh tokens
                pair3 = auth.authenticate("alice", "AliceSecret#2026", now=1030)
                logout_res = auth.logout(
                    access_token=pair3.access_token,
                    refresh_token=pair3.refresh_token,
                    now=1035,
                )
                self.assertEqual(logout_res["revoked_access"], 1)
                self.assertEqual(logout_res["revoked_refresh"], 1)
                with self.assertRaises(TokenRevokedError):
                    auth.verify_access_token(pair3.access_token, now=1040)
                with self.assertRaises(TokenRevokedError):
                    auth.refresh_tokens(pair3.refresh_token, now=1040)

                # Expired revocation cleanup works
                purged = auth.purge_expired_revocations(now=10_000_000)
                self.assertGreaterEqual(purged, 2)

    def test_rbac_matrix_and_tenant_isolation(self) -> None:
        self.assertIn("external_client", DEFAULT_ROLE_PERMISSIONS)
        self.assertTrue(
            has_permission(["external_client"], "nasa:read", user_tenant="tenant-a", target_tenant="tenant-a")
        )
        self.assertFalse(
            has_permission(["external_client"], "orders:read", user_tenant="tenant-a", target_tenant="tenant-a")
        )
        self.assertFalse(
            has_permission(["tenant_admin"], "orders:read", user_tenant="tenant-a", target_tenant="tenant-b")
        )
        self.assertTrue(
            has_permission(["platform_admin"], "orders:read", user_tenant="tenant-a", target_tenant="tenant-b")
        )
        self.assertFalse(
            has_permission(
                ["dept_operator"],
                "orders:write",
                user_tenant="tenant-a",
                target_tenant="tenant-a",
                user_department="gas-ops",
                target_department="billing",
                enforce_department=True,
            )
        )
        with SSOAuthService(":memory:", jwt_secret=TEST_SECRET, pbkdf2_iterations=TEST_PBKDF2_ITERS) as auth:
            with self.assertRaises(ValueError):
                auth.register_user("bad", "Pass#1234", roles=["nonexistent_role"])
            with self.assertRaises(AuthorizationError):
                auth.require_permission(
                    {"roles": ["viewer"], "tenant_id": "tenant-a", "department": "gis"},
                    "orders:write",
                    target_tenant="tenant-a",
                )


class TestSyncOutbox(unittest.TestCase):
    def test_idempotent_order_creation_and_state_machine(self) -> None:
        with SyncOutboxService(":memory:") as outbox:
            first = outbox.create_order(
                idempotency_key="ord-key-100",
                tenant_id="tenant-a",
                department="gas-ops",
                customer_name="Acme Gas",
                item_code="PIPE-20",
                quantity=3,
                amount_cents=15000,
                actor="operator",
                now=100,
            )
            replay = outbox.create_order(
                idempotency_key="ord-key-100",
                tenant_id="tenant-a",
                department="gas-ops",
                customer_name="Acme Gas",
                item_code="PIPE-20",
                quantity=3,
                amount_cents=15000,
                actor="operator",
                now=101,
            )
            self.assertFalse(first["deduplicated"])
            self.assertTrue(replay["deduplicated"])
            self.assertEqual(first["order"]["order_id"], replay["order"]["order_id"])
            self.assertEqual(len(outbox.list_orders()), 1)
            self.assertEqual(len(outbox.list_outbox_events()), 1)

            oid = first["order"]["order_id"]
            # Illegal skip PENDING -> COMPLETED
            with self.assertRaises(InvalidStateTransitionError):
                outbox.transition_order(oid, "COMPLETED", actor="operator", now=102)
            # Optimistic-lock conflict
            with self.assertRaises(ConflictError):
                outbox.transition_order(oid, "PROCESSING", actor="operator", expected_version=99, now=102)

            # Valid path: PENDING -> PROCESSING -> FAILED -> PROCESSING -> COMPLETED
            r1 = outbox.transition_order(oid, "PROCESSING", actor="operator", expected_version=1, now=103)
            self.assertEqual(r1["order"]["status"], "PROCESSING")
            r2 = outbox.transition_order(oid, "FAILED", actor="operator", expected_version=2, now=104)
            self.assertEqual(r2["order"]["status"], "FAILED")
            r3 = outbox.transition_order(oid, "PROCESSING", actor="operator", expected_version=3, now=105)
            self.assertEqual(r3["order"]["status"], "PROCESSING")
            r4 = outbox.transition_order(oid, "COMPLETED", actor="operator", expected_version=4, now=106)
            self.assertEqual(r4["order"]["status"], "COMPLETED")
            # Terminal guard
            with self.assertRaises(InvalidStateTransitionError):
                outbox.transition_order(oid, "CANCELLED", actor="operator", now=107)

            detail = outbox.get_order(oid)
            self.assertEqual(len(detail["history"]), 5)

    def test_duplicate_webhook_never_double_applies(self) -> None:
        with SyncOutboxService(":memory:") as outbox:
            r1 = outbox.deliver_event_direct(
                source="erp",
                idempotency_key="wh-direct-1",
                event_type="invoice.paid",
                aggregate_id="ord_1",
                tenant_id="tenant-a",
                payload={"paid": True},
                now=10,
            )
            r2 = outbox.deliver_event_direct(
                source="erp",
                idempotency_key="wh-direct-1",
                event_type="invoice.paid",
                aggregate_id="ord_1",
                tenant_id="tenant-a",
                payload={"paid": True},
                now=11,
            )
            self.assertTrue(r1["applied"])
            self.assertFalse(r2["applied"])
            self.assertTrue(r2["deduplicated"])
            self.assertEqual(len(outbox.list_apply_log()), 1)

            # Outbox enqueue dedup even after delivery
            outbox.ingest_webhook_event(
                source="crm",
                idempotency_key="wh-queue-1",
                event_type="customer.updated",
                aggregate_id="cust_1",
                tenant_id="tenant-a",
                payload={"name": "v1"},
                now=20,
            )
            dup_queued = outbox.ingest_webhook_event(
                source="crm",
                idempotency_key="wh-queue-1",
                event_type="customer.updated",
                aggregate_id="cust_1",
                tenant_id="tenant-a",
                payload={"name": "v1"},
                now=21,
            )
            self.assertTrue(dup_queued["deduplicated"])
            calls = 0

            def counting_handler(_ev: dict[str, Any]) -> str:
                nonlocal calls
                calls += 1
                return "ok"

            batch = outbox.process_outbox_batch(counting_handler, now=22)
            self.assertEqual(batch["delivered"], 1)
            self.assertEqual(calls, 1)

            dup_after = outbox.ingest_webhook_event(
                source="crm",
                idempotency_key="wh-queue-1",
                event_type="customer.updated",
                aggregate_id="cust_1",
                tenant_id="tenant-a",
                payload={"name": "v1"},
                now=23,
            )
            self.assertTrue(dup_after["deduplicated"])
            self.assertEqual(dup_after["status"], "DELIVERED")

    def test_exponential_backoff_and_dead_letter(self) -> None:
        self.assertEqual(
            [compute_backoff_seconds(i, base_seconds=2.0, max_seconds=10.0) for i in range(1, 5)],
            [2.0, 4.0, 8.0, 10.0],
        )
        with SyncOutboxService(":memory:") as outbox:
            outbox.ingest_webhook_event(
                source="gis",
                idempotency_key="wh-flaky",
                event_type="layer.synced",
                aggregate_id="lyr_9",
                tenant_id="tenant-a",
                payload={},
                max_attempts=3,
                now=100.0,
            )

            def always_fail(_ev: dict[str, Any]) -> None:
                raise RuntimeError("boom")

            # Attempt 1 at t=100 -> backoff 2s -> next_retry_at=102
            b1 = outbox.process_outbox_batch(always_fail, now=100.0, base_backoff=2.0)
            self.assertEqual(b1["retried"], 1)
            # Too early at t=101 -> nothing claimed
            b_early = outbox.process_outbox_batch(always_fail, now=101.0, base_backoff=2.0)
            self.assertEqual(b_early["claimed"], 0)
            # Attempt 2 at t=102 -> backoff 4s -> next_retry_at=106
            b2 = outbox.process_outbox_batch(always_fail, now=102.0, base_backoff=2.0)
            self.assertEqual(b2["retried"], 1)
            # Attempt 3 at t=106 -> DEAD_LETTER
            b3 = outbox.process_outbox_batch(always_fail, now=106.0, base_backoff=2.0)
            self.assertEqual(b3["dead_lettered"], 1)
            ev = outbox.list_outbox_events()[0]
            self.assertEqual(ev["status"], "DEAD_LETTER")
            self.assertEqual(ev["attempts"], 3)
            self.assertIn("RuntimeError: boom", ev["last_error"])


class TestHTTPGatewaySmoke(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.server, self.ctx = create_gateway_server(
            "127.0.0.1",
            0,
            db_path=Path(self._tmp.name) / "gw.db",
            jwt_secret=TEST_SECRET,
            seed_demo=True,
            quiet=True,
            pbkdf2_iterations=TEST_PBKDF2_ITERS,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.ctx.close()
        self._tmp.cleanup()

    def _login(self, username: str) -> dict[str, Any]:
        assert self.ctx.demo_passwords is not None
        status, body, _ = _http_request(
            "POST",
            f"{self.base}/auth/login",
            payload={"username": username, "password": self.ctx.demo_passwords[username]},
        )
        self.assertEqual(status, 200)
        return body

    def test_auth_rbac_outbox_and_apod_flows(self) -> None:
        # Public health check
        st, health, _ = _http_request("GET", f"{self.base}/health")
        self.assertEqual(st, 200)
        self.assertEqual(health["status"], "ok")

        # 401 without token
        st, _, _ = _http_request("GET", f"{self.base}/api/orders")
        self.assertEqual(st, 401)
        st, _, _ = _http_request("GET", f"{self.base}/api/nasa/apod")
        self.assertEqual(st, 401)

        # external_client: 403 on orders, 200 on NASA APOD mock
        ext = self._login("external")
        ext_hdr = {"Authorization": f"Bearer {ext['access_token']}"}
        st, _, _ = _http_request("GET", f"{self.base}/api/orders", headers=ext_hdr)
        self.assertEqual(st, 403)
        st, apod, _ = _http_request("GET", f"{self.base}/api/nasa/apod", headers=ext_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(apod["_meta"]["client_contract"], "zhiyuan-apod-v1")
        st, apod_list, _ = _http_request("GET", f"{self.base}/api/nasa/apod?count=2", headers=ext_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(apod_list["count"], 2)

        # viewer: 403 writing order, 200 reading own tenant orders
        viewer = self._login("viewer")
        viewer_hdr = {"Authorization": f"Bearer {viewer['access_token']}"}
        st, _, _ = _http_request(
            "POST",
            f"{self.base}/api/orders",
            headers=viewer_hdr,
            payload={"idempotency_key": "v-1", "customer_name": "x", "item_code": "y"},
        )
        self.assertEqual(st, 403)

        # operator: create order (201), replay same Idempotency-Key (200 deduplicated)
        op = self._login("operator")
        op_hdr = {
            "Authorization": f"Bearer {op['access_token']}",
            "Idempotency-Key": "http-ord-1",
        }
        st, created, _ = _http_request(
            "POST",
            f"{self.base}/api/orders",
            headers=op_hdr,
            payload={"customer_name": "City Gas", "item_code": "METER-1", "quantity": 2, "amount_cents": 5000},
        )
        self.assertEqual(st, 201)
        order_id = created["order"]["order_id"]
        st, replayed, _ = _http_request(
            "POST",
            f"{self.base}/api/orders",
            headers=op_hdr,
            payload={"customer_name": "City Gas", "item_code": "METER-1", "quantity": 2, "amount_cents": 5000},
        )
        self.assertEqual(st, 200)
        self.assertTrue(replayed["deduplicated"])
        self.assertEqual(replayed["order"]["order_id"], order_id)

        # operator cannot cancel (lacks orders:cancel), can transition to PROCESSING
        st, _, _ = _http_request(
            "PATCH",
            f"{self.base}/api/orders/{order_id}/status",
            headers=op_hdr,
            payload={"status": "CANCELLED"},
        )
        self.assertEqual(st, 403)
        st, transitioned, _ = _http_request(
            "PATCH",
            f"{self.base}/api/orders/{order_id}/status",
            headers=op_hdr,
            payload={"status": "PROCESSING", "expected_version": 1},
        )
        self.assertEqual(st, 200)
        self.assertEqual(transitioned["order"]["status"], "PROCESSING")
        # Illegal jump back to PENDING -> 409 Conflict
        st, _, _ = _http_request(
            "PATCH",
            f"{self.base}/api/orders/{order_id}/status",
            headers=op_hdr,
            payload={"status": "PENDING"},
        )
        self.assertEqual(st, 409)

        # Cross-tenant isolation: tenant-b viewer denied tenant-a order
        tb = self._login("tenant_b_viewer")
        tb_hdr = {"Authorization": f"Bearer {tb['access_token']}"}
        st, _, _ = _http_request("GET", f"{self.base}/api/orders/{order_id}", headers=tb_hdr)
        self.assertEqual(st, 403)
        st, _, _ = _http_request("GET", f"{self.base}/api/orders?tenant_id=tenant-a", headers=tb_hdr)
        self.assertEqual(st, 403)

        # Platform admin CAN read across tenants
        admin = self._login("platform_admin")
        admin_hdr = {"Authorization": f"Bearer {admin['access_token']}"}
        st, admin_orders, _ = _http_request("GET", f"{self.base}/api/orders", headers=admin_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(admin_orders["count"], 1)

        # Sync webhook ingest + duplicate + process
        st, wh1, _ = _http_request(
            "POST",
            f"{self.base}/api/sync/events",
            headers={**op_hdr, "Idempotency-Key": "http-wh-1"},
            payload={"source": "erp", "event_type": "paid", "aggregate_id": order_id, "payload": {"ok": True}},
        )
        self.assertEqual(st, 201)
        self.assertTrue(wh1["accepted"])
        st, wh2, _ = _http_request(
            "POST",
            f"{self.base}/api/sync/events",
            headers={**op_hdr, "Idempotency-Key": "http-wh-1"},
            payload={"source": "erp", "event_type": "paid", "aggregate_id": order_id, "payload": {"ok": True}},
        )
        self.assertEqual(st, 200)
        self.assertTrue(wh2["deduplicated"])
        st, proc, _ = _http_request("POST", f"{self.base}/api/sync/process", headers=op_hdr, payload={})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(proc["stats"]["delivered"], 2)

        # Refresh rotation + logout revocation over HTTP
        st, ref1, _ = _http_request(
            "POST",
            f"{self.base}/auth/refresh",
            payload={"refresh_token": op["refresh_token"]},
        )
        self.assertEqual(st, 200)
        # Replay old refresh token -> 401
        st, _, _ = _http_request(
            "POST",
            f"{self.base}/auth/refresh",
            payload={"refresh_token": op["refresh_token"]},
        )
        self.assertEqual(st, 401)
        # Logout revokes Bearer access token -> subsequent /auth/me is 401
        new_hdr = {"Authorization": f"Bearer {ref1['access_token']}"}
        st, _, _ = _http_request("POST", f"{self.base}/auth/logout", headers=new_hdr, payload={})
        self.assertEqual(st, 200)
        st, _, _ = _http_request("GET", f"{self.base}/auth/me", headers=new_hdr)
        self.assertEqual(st, 401)


class TestInfraBlueprints(unittest.TestCase):
    def test_k8s_yaml_manifests_valid(self) -> None:
        k8s_dir = REPO_ROOT / "infra" / "k8s"
        yaml_files = sorted(k8s_dir.glob("*.yaml"))
        self.assertGreaterEqual(len(yaml_files), 6)
        kinds_seen: set[str] = set()
        for path in yaml_files:
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
            self.assertTrue(docs, f"Empty YAML file: {path}")
            for doc in docs:
                self.assertIn("apiVersion", doc, str(path))
                self.assertIn("kind", doc, str(path))
                self.assertIn("metadata", doc, str(path))
                self.assertIn("name", doc["metadata"], str(path))
                kinds_seen.add(doc["kind"])
                if doc["kind"] == "ConfigMap":
                    data = doc.get("data", {})
                    for key in data:
                        self.assertNotIn("SECRET", key.upper(), "Secrets must not live in ConfigMap")
                        self.assertNotIn("PASSWORD", key.upper(), "Passwords must not live in ConfigMap")
                if doc["kind"] == "Deployment":
                    container = doc["spec"]["template"]["spec"]["containers"][0]
                    self.assertIn("readinessProbe", container)
                    self.assertIn("livenessProbe", container)
                    self.assertIn("resources", container)

        self.assertTrue(
            {"Namespace", "ConfigMap", "Deployment", "Service", "Ingress", "HorizontalPodAutoscaler"}.issubset(
                kinds_seen
            )
        )

    def test_helm_chart_and_templates_valid(self) -> None:
        chart_dir = REPO_ROOT / "infra" / "helm" / "app-chart"
        chart = yaml.safe_load((chart_dir / "Chart.yaml").read_text(encoding="utf-8"))
        values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
        self.assertEqual(chart["apiVersion"], "v2")
        self.assertEqual(chart["name"], "app-chart")
        self.assertIn("image", values)
        self.assertIn("service", values)

        # Check balanced Go template delimiters in all template files
        for tpl in (chart_dir / "templates").iterdir():
            text = tpl.read_text(encoding="utf-8")
            self.assertEqual(text.count("{{"), text.count("}}"), f"Unbalanced template braces in {tpl.name}")

        # Smoke-render deployment.yaml and service.yaml with representative substitutions -> valid YAML
        svc_tpl = (chart_dir / "templates" / "service.yaml").read_text(encoding="utf-8")
        svc_rendered = (
            svc_tpl.replace('{{ include "app-chart.fullname" . }}', "sso-gateway-app-chart")
            .replace('{{- include "app-chart.labels" . | nindent 4 }}', "    app.kubernetes.io/name: app-chart")
            .replace('{{- include "app-chart.selectorLabels" . | nindent 4 }}', "    app.kubernetes.io/name: app-chart")
            .replace("{{ .Values.service.type }}", "ClusterIP")
            .replace("{{ .Values.service.port }}", "80")
        )
        svc_doc = yaml.safe_load(svc_rendered)
        self.assertEqual(svc_doc["kind"], "Service")
        self.assertEqual(svc_doc["spec"]["type"], "ClusterIP")

        dep_tpl = (chart_dir / "templates" / "deployment.yaml").read_text(encoding="utf-8")
        # Strip Go control lines and replace inline value expressions with safe scalars
        dep_lines = []
        for line in dep_tpl.splitlines():
            stripped = line.strip()
            if re.match(r"^\{\{-?\s*(with|end|range)\b", stripped):
                continue
            if "nindent" in stripped or "toYaml" in stripped:
                indent = len(line) - len(line.lstrip())
                dep_lines.append(" " * indent + "placeholder: ok")
                continue
            line = re.sub(r"\{\{[^}]+\}\}", "placeholder", line)
            dep_lines.append(line)
        dep_doc = yaml.safe_load("\n".join(dep_lines))
        self.assertEqual(dep_doc["kind"], "Deployment")
        self.assertEqual(dep_doc["apiVersion"], "apps/v1")

    def test_pxc_compose_and_ci_yaml_valid(self) -> None:
        compose = yaml.safe_load(
            (REPO_ROOT / "infra" / "pxc" / "docker-compose.pxc.yml").read_text(encoding="utf-8")
        )
        services = compose["services"]
        for node in ("pxc-node1", "pxc-node2", "pxc-node3"):
            self.assertIn(node, services)
            self.assertIn("healthcheck", services[node])
            cmd = " ".join(services[node]["command"])
            self.assertIn("xtrabackup-v2", cmd)
            self.assertIn("--pxc-strict-mode=ENFORCING", cmd)
            self.assertIn("--binlog-format=ROW", cmd)

        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        ci_doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
        self.assertIn("jobs", ci_doc)

    def test_jenkinsfile_contains_all_pipeline_stages(self) -> None:
        jenkinsfile = (REPO_ROOT / "infra" / "jenkins" / "Jenkinsfile").read_text(encoding="utf-8")
        for stage in ("Build", "Test", "Harbor Push", "Helm Rollout", "Rollback"):
            self.assertIn(f"stage('{stage}')", jenkinsfile)


if __name__ == "__main__":
    unittest.main()
