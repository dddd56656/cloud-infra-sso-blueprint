"""Pure-stdlib SSO authentication core: HS256 JWT, PBKDF2-HMAC-SHA256, refresh rotation, RBAC.

Zero external dependencies: relies exclusively on Python's standard library (`hmac`,
`hashlib`, `base64`, `secrets`, `json`, `sqlite3`, `threading`, `time`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

DEFAULT_PBKDF2_ITERATIONS = 120_000
DEFAULT_ACCESS_TTL_SECONDS = 900  # 15 minutes
DEFAULT_REFRESH_TTL_SECONDS = 7 * 24 * 3600  # 7 days
DEFAULT_ISSUER = "cloud-infra-sso-blueprint"

# Multi-tenant / cross-department RBAC permission matrix.
# Cross-tenant access strictly requires `tenant:cross` regardless of other permissions.
DEFAULT_ROLE_PERMISSIONS: dict[str, set[str]] = {
    "platform_admin": {
        "orders:read",
        "orders:write",
        "orders:transition",
        "orders:cancel",
        "sync:read",
        "sync:write",
        "sync:process",
        "nasa:read",
        "auth:admin",
        "tenant:cross",
    },
    "tenant_admin": {
        "orders:read",
        "orders:write",
        "orders:transition",
        "orders:cancel",
        "sync:read",
        "sync:write",
        "sync:process",
        "nasa:read",
        "auth:admin",
    },
    "dept_operator": {
        "orders:read",
        "orders:write",
        "orders:transition",
        "sync:read",
        "sync:write",
        "sync:process",
        "nasa:read",
    },
    "sync_worker": {
        "sync:read",
        "sync:write",
        "sync:process",
    },
    "viewer": {
        "orders:read",
        "sync:read",
        "nasa:read",
    },
    "external_client": {
        "nasa:read",
    },
}


class AuthError(Exception):
    """Base authentication/authorization error."""


class AuthenticationError(AuthError):
    """Invalid username or password, or inactive account."""


class InvalidTokenError(AuthError):
    """Malformed, wrongly signed, wrong-type, or mismatched-issuer JWT."""


class TokenExpiredError(InvalidTokenError):
    """JWT `exp` claim is in the past."""


class TokenRevokedError(InvalidTokenError):
    """JWT `jti` is revoked or refresh-token replay was detected."""


class AuthorizationError(AuthError):
    """Authenticated principal lacks required RBAC permission or tenant scope."""


@dataclass(frozen=True)
class TokenPair:
    """Issued access + refresh token pair and safe user profile."""

    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_in: int
    user: dict[str, Any]
    token_type: str = "Bearer"

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_type": self.token_type,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_in": self.expires_in,
            "refresh_expires_in": self.refresh_expires_in,
            "user": self.user,
        }


def b64url_encode(data: bytes) -> str:
    """Encode raw bytes using URL-safe Base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Decode unpadded URL-safe Base64 strictly."""
    if not isinstance(segment, str) or not segment:
        raise InvalidTokenError("Empty base64url segment")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidTokenError("Invalid base64url encoding") from exc


def hash_password(password: str, *, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """Hash a password with random 128-bit salt and PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if iterations < 10_000:
        raise ValueError("PBKDF2 iterations must be >= 10000")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${b64url_encode(salt)}${b64url_encode(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 string in constant time."""
    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        if iterations < 1:
            return False
        salt = b64url_decode(parts[2])
        expected = b64url_decode(parts[3])
    except (ValueError, InvalidTokenError):
        return False
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def _sign_hs256(signing_input: bytes, secret: str) -> str:
    if not isinstance(secret, str) or len(secret) < 16:
        raise ValueError("JWT signing secret must be at least 16 characters")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return b64url_encode(sig)


def encode_jwt(payload: dict[str, Any], secret: str) -> str:
    """Sign a JSON payload as an HS256 JWT using hmac + hashlib + base64url."""
    if not isinstance(payload, dict):
        raise ValueError("JWT payload must be a dict")
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode(
            "utf-8"
        )
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = _sign_hs256(signing_input, secret)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_jwt(
    token: str,
    secret: str,
    *,
    now: float | None = None,
    expected_type: str | None = None,
    issuer: str | None = None,
    revoked_checker: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Verify an HS256 JWT signature, algorithm, claims, and optional revocation status."""
    if not isinstance(token, str):
        raise InvalidTokenError("Token must be a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidTokenError("JWT must have exactly 3 segments")
    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidTokenError("Malformed JWT JSON") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise InvalidTokenError("JWT header and payload must be JSON objects")

    # Reject alg=none and any algorithm other than HS256.
    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise InvalidTokenError("Unsupported JWT algorithm or type")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _sign_hs256(signing_input, secret)
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise InvalidTokenError("Invalid JWT signature")

    current_time = time.time() if now is None else float(now)

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        raise InvalidTokenError("JWT missing numeric exp claim")
    if current_time >= float(exp):
        raise TokenExpiredError("JWT has expired")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, (int, float)):
            raise InvalidTokenError("JWT has non-numeric nbf claim")
        if current_time < float(nbf):
            raise InvalidTokenError("JWT is not yet valid")

    if issuer is not None and payload.get("iss") != issuer:
        raise InvalidTokenError("JWT issuer mismatch")

    if expected_type is not None and payload.get("typ") != expected_type:
        raise InvalidTokenError(f"Expected token type '{expected_type}'")

    jti = payload.get("jti")
    if revoked_checker is not None:
        if not isinstance(jti, str) or not jti:
            raise InvalidTokenError("JWT missing jti claim required for revocation check")
        if revoked_checker(jti):
            raise TokenRevokedError("JWT has been revoked")

    return payload


def _permission_matches(granted: str, required: str) -> bool:
    if granted == "*" or granted == required:
        return True
    if granted.endswith(":*"):
        prefix = granted[:-1]
        return required.startswith(prefix)
    return False


def expand_permissions(
    roles: list[str] | tuple[str, ...] | set[str],
    role_matrix: dict[str, set[str]] | None = None,
) -> set[str]:
    """Return the union of granted permissions across all supplied roles."""
    matrix = DEFAULT_ROLE_PERMISSIONS if role_matrix is None else role_matrix
    perms: set[str] = set()
    for role in roles:
        perms.update(matrix.get(role, ()))
    return perms


def has_permission(
    roles: list[str] | tuple[str, ...] | set[str],
    permission: str,
    *,
    role_matrix: dict[str, set[str]] | None = None,
    user_tenant: str | None = None,
    target_tenant: str | None = None,
    user_department: str | None = None,
    target_department: str | None = None,
    enforce_department: bool = False,
) -> bool:
    """Evaluate RBAC permission with multi-tenant and optional department isolation."""
    perms = expand_permissions(roles, role_matrix)

    if target_tenant is not None and user_tenant is not None and target_tenant != user_tenant:
        if not any(_permission_matches(p, "tenant:cross") for p in perms):
            return False

    if (
        enforce_department
        and target_department is not None
        and user_department is not None
        and target_department != user_department
    ):
        has_admin_override = any(
            _permission_matches(p, "auth:admin") or _permission_matches(p, "tenant:cross")
            for p in perms
        )
        if not has_admin_override:
            return False

    return any(_permission_matches(p, permission) for p in perms)


class SSOAuthService:
    """SQLite-backed SSO service providing user auth, JWT rotation, revocation, and RBAC."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        jwt_secret: str | None = None,
        issuer: str = DEFAULT_ISSUER,
        access_ttl_seconds: int = DEFAULT_ACCESS_TTL_SECONDS,
        refresh_ttl_seconds: int = DEFAULT_REFRESH_TTL_SECONDS,
        pbkdf2_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        role_matrix: dict[str, set[str]] | None = None,
    ) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.jwt_secret = jwt_secret if jwt_secret is not None else secrets.token_urlsafe(32)
        if len(self.jwt_secret) < 16:
            raise ValueError("jwt_secret must be at least 16 characters")
        self.issuer = issuer
        self.access_ttl_seconds = int(access_ttl_seconds)
        self.refresh_ttl_seconds = int(refresh_ttl_seconds)
        self.pbkdf2_iterations = int(pbkdf2_iterations)
        self.role_matrix = (
            {k: set(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
            if role_matrix is None
            else {k: set(v) for k, v in role_matrix.items()}
        )
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    department TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked_at REAL NOT NULL,
                    reason TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS refresh_sessions (
                    jti TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    rotated_at REAL,
                    replaced_by_jti TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_refresh_family
                    ON refresh_sessions (family_id);

                CREATE TABLE IF NOT EXISTS auth_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    tenant_id TEXT,
                    detail TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "SSOAuthService":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _log_audit(
        self,
        event_type: str,
        username: str | None,
        tenant_id: str | None,
        detail: str,
        now: float,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO auth_audit_logs (event_type, username, tenant_id, detail, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_type, username, tenant_id, detail, now),
        )

    @staticmethod
    def _safe_user(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "tenant_id": row["tenant_id"],
            "department": row["department"],
            "roles": json.loads(row["roles_json"]),
            "is_active": bool(row["is_active"]),
        }

    def register_user(
        self,
        username: str,
        password: str,
        *,
        tenant_id: str = "tenant-a",
        department: str = "engineering",
        roles: list[str] | tuple[str, ...] = ("viewer",),
        user_id: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create a new user with a salted PBKDF2-HMAC-SHA256 password hash."""
        clean_username = username.strip()
        if not clean_username:
            raise ValueError("username cannot be empty")
        role_list = sorted(set(roles))
        if not role_list:
            raise ValueError("At least one role is required")
        for r in role_list:
            if r not in self.role_matrix:
                raise ValueError(f"Unknown role: {r}")

        uid = user_id or f"usr_{secrets.token_hex(8)}"
        ts = time.time() if now is None else float(now)
        pw_hash = hash_password(password, iterations=self.pbkdf2_iterations)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO users
                    (user_id, username, password_hash, tenant_id, department, roles_json, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (uid, clean_username, pw_hash, tenant_id, department, json.dumps(role_list), ts),
            )
            self._log_audit("user.registered", clean_username, tenant_id, f"roles={role_list}", ts)
            row = self._conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()
        return self._safe_user(row)

    def seed_default_users(self) -> dict[str, str]:
        """Seed non-production demo accounts across two tenants and multiple departments.

        Returns a dict mapping username -> demo password (for local demos/tests only).
        """
        demo_accounts = [
            ("platform_admin", "AdminDemo#2026!", "tenant-a", "platform", ["platform_admin"]),
            ("operator", "OperatorDemo#2026!", "tenant-a", "gas-ops", ["dept_operator"]),
            ("viewer", "ViewerDemo#2026!", "tenant-a", "gis", ["viewer"]),
            ("external", "ExternalDemo#2026!", "tenant-a", "zhiyuan-app", ["external_client"]),
            ("tenant_b_viewer", "TenantBDemo#2026!", "tenant-b", "billing", ["viewer"]),
        ]
        passwords: dict[str, str] = {}
        for username, password, tenant_id, dept, roles in demo_accounts:
            with self._lock:
                exists = self._conn.execute(
                    "SELECT 1 FROM users WHERE username = ?", (username,)
                ).fetchone()
            if not exists:
                self.register_user(
                    username,
                    password,
                    tenant_id=tenant_id,
                    department=dept,
                    roles=roles,
                )
            passwords[username] = password
        return passwords

    def _issue_pair_locked(
        self,
        row: sqlite3.Row,
        *,
        family_id: str,
        now: float,
    ) -> tuple[TokenPair, str]:
        roles = json.loads(row["roles_json"])
        access_jti = f"acc_{secrets.token_hex(12)}"
        refresh_jti = f"ref_{secrets.token_hex(12)}"
        iat = int(now)
        access_exp = iat + self.access_ttl_seconds
        refresh_exp = iat + self.refresh_ttl_seconds

        access_payload = {
            "iss": self.issuer,
            "sub": row["user_id"],
            "username": row["username"],
            "tenant_id": row["tenant_id"],
            "department": row["department"],
            "roles": roles,
            "typ": "access",
            "jti": access_jti,
            "iat": iat,
            "nbf": iat,
            "exp": access_exp,
        }
        refresh_payload = {
            "iss": self.issuer,
            "sub": row["user_id"],
            "tenant_id": row["tenant_id"],
            "typ": "refresh",
            "fid": family_id,
            "jti": refresh_jti,
            "iat": iat,
            "nbf": iat,
            "exp": refresh_exp,
        }
        access_token = encode_jwt(access_payload, self.jwt_secret)
        refresh_token = encode_jwt(refresh_payload, self.jwt_secret)

        self._conn.execute(
            """
            INSERT INTO refresh_sessions
                (jti, family_id, user_id, tenant_id, issued_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (refresh_jti, family_id, row["user_id"], row["tenant_id"], iat, refresh_exp),
        )
        pair = TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=self.access_ttl_seconds,
            refresh_expires_in=self.refresh_ttl_seconds,
            user=self._safe_user(row),
        )
        return pair, refresh_jti

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        now: float | None = None,
    ) -> TokenPair:
        """Authenticate username/password and return a fresh HS256 JWT token pair."""
        ts = time.time() if now is None else float(now)
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username.strip(),)
            ).fetchone()
            if row is None or not verify_password(password, row["password_hash"]):
                self._log_audit("auth.login_failed", username, None, "bad_credentials", ts)
                self._conn.commit()
                raise AuthenticationError("Invalid username or password")
            if not row["is_active"]:
                self._log_audit("auth.login_failed", username, row["tenant_id"], "inactive_user", ts)
                self._conn.commit()
                raise AuthenticationError("User account is disabled")
            family_id = f"fam_{secrets.token_hex(8)}"
            pair, _ = self._issue_pair_locked(row, family_id=family_id, now=ts)
            self._log_audit("auth.login_succeeded", username, row["tenant_id"], f"fid={family_id}", ts)
        return pair

    def is_jti_revoked(self, jti: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
            ).fetchone()
            return row is not None

    def _revoke_jti_locked(
        self,
        jti: str,
        token_type: str,
        user_id: str,
        expires_at: float,
        reason: str,
        now: float,
    ) -> None:
        self._conn.execute(
            """
            INSERT OR IGNORE INTO revoked_tokens
                (jti, token_type, user_id, expires_at, revoked_at, reason)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (jti, token_type, user_id, expires_at, now, reason),
        )

    def _revoke_family_locked(self, family_id: str, reason: str, now: float) -> int:
        rows = self._conn.execute(
            "SELECT jti, user_id, expires_at FROM refresh_sessions WHERE family_id = ? AND revoked = 0",
            (family_id,),
        ).fetchall()
        self._conn.execute(
            "UPDATE refresh_sessions SET revoked = 1 WHERE family_id = ?", (family_id,)
        )
        for row in rows:
            self._revoke_jti_locked(
                row["jti"], "refresh", row["user_id"], row["expires_at"], reason, now
            )
        return len(rows)

    def verify_access_token(self, token: str, *, now: float | None = None) -> dict[str, Any]:
        """Validate Bearer access JWT, blacklist status, and active user status."""
        claims = decode_jwt(
            token,
            self.jwt_secret,
            now=now,
            expected_type="access",
            issuer=self.issuer,
            revoked_checker=self.is_jti_revoked,
        )
        with self._lock:
            user = self._conn.execute(
                "SELECT is_active FROM users WHERE user_id = ?", (claims.get("sub"),)
            ).fetchone()
        if user is None or not user["is_active"]:
            raise AuthenticationError("User no longer active")
        return claims

    def refresh_tokens(self, refresh_token: str, *, now: float | None = None) -> TokenPair:
        """Rotate a refresh token; replaying an already-rotated token revokes its entire family."""
        ts = time.time() if now is None else float(now)
        # First verify cryptographic integrity & expiry (handle revocation explicitly below for replay detection).
        claims = decode_jwt(
            refresh_token,
            self.jwt_secret,
            now=ts,
            expected_type="refresh",
            issuer=self.issuer,
            revoked_checker=None,
        )
        jti = claims.get("jti")
        family_id = claims.get("fid")
        user_id = claims.get("sub")
        if not isinstance(jti, str) or not isinstance(family_id, str) or not isinstance(user_id, str):
            raise InvalidTokenError("Refresh token missing required session claims")

        with self._lock, self._conn:
            session = self._conn.execute(
                "SELECT * FROM refresh_sessions WHERE jti = ?", (jti,)
            ).fetchone()
            if session is None:
                raise InvalidTokenError("Unknown refresh session")

            if session["rotated_at"] is not None:
                # Reuse / replay detected -> revoke entire token family!
                count = self._revoke_family_locked(family_id, "refresh_reuse_detected", ts)
                self._log_audit(
                    "auth.refresh_replay_detected",
                    None,
                    session["tenant_id"],
                    f"fid={family_id} revoked={count}",
                    ts,
                )
                # Commit revocation & audit log BEFORE raising so `with self._conn:` does not roll back.
                self._conn.commit()
                raise TokenRevokedError("Refresh token reuse detected; session family revoked")

            if session["revoked"] or self._conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
            ).fetchone():
                raise TokenRevokedError("Refresh token has been revoked")

            user = self._conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            if user is None or not user["is_active"]:
                self._revoke_family_locked(family_id, "user_inactive", ts)
                self._conn.commit()
                raise AuthenticationError("User no longer active")

            pair, new_refresh_jti = self._issue_pair_locked(user, family_id=family_id, now=ts)
            self._conn.execute(
                """
                UPDATE refresh_sessions
                SET rotated_at = ?, replaced_by_jti = ?, revoked = 1
                WHERE jti = ?
                """,
                (ts, new_refresh_jti, jti),
            )
            self._revoke_jti_locked(
                jti, "refresh", user_id, float(session["expires_at"]), "rotated", ts
            )
            self._log_audit(
                "auth.token_rotated",
                user["username"],
                user["tenant_id"],
                f"fid={family_id}",
                ts,
            )
        return pair

    def logout(
        self,
        *,
        access_token: str | None = None,
        refresh_token: str | None = None,
        now: float | None = None,
    ) -> dict[str, int]:
        """Revoke supplied access token and/or entire refresh-token session family."""
        ts = time.time() if now is None else float(now)
        revoked_access = 0
        revoked_refresh = 0
        with self._lock, self._conn:
            if access_token:
                try:
                    claims = decode_jwt(
                        access_token,
                        self.jwt_secret,
                        now=ts,
                        expected_type="access",
                        issuer=self.issuer,
                    )
                    self._revoke_jti_locked(
                        claims["jti"],
                        "access",
                        claims["sub"],
                        float(claims["exp"]),
                        "logout",
                        ts,
                    )
                    revoked_access += 1
                    self._log_audit(
                        "auth.logout_access",
                        claims.get("username"),
                        claims.get("tenant_id"),
                        f"jti={claims['jti']}",
                        ts,
                    )
                except TokenExpiredError:
                    pass

            if refresh_token:
                try:
                    claims = decode_jwt(
                        refresh_token,
                        self.jwt_secret,
                        now=ts,
                        expected_type="refresh",
                        issuer=self.issuer,
                    )
                    revoked_refresh += self._revoke_family_locked(claims["fid"], "logout", ts)
                    self._log_audit(
                        "auth.logout_refresh",
                        None,
                        claims.get("tenant_id"),
                        f"fid={claims['fid']}",
                        ts,
                    )
                except TokenExpiredError:
                    pass

        return {"revoked_access": revoked_access, "revoked_refresh": revoked_refresh}

    def require_permission(
        self,
        claims: dict[str, Any],
        permission: str,
        *,
        target_tenant: str | None = None,
        target_department: str | None = None,
        enforce_department: bool = False,
    ) -> None:
        """Raise AuthorizationError if token claims do not satisfy permission and scope."""
        roles = claims.get("roles") or []
        if not has_permission(
            roles,
            permission,
            role_matrix=self.role_matrix,
            user_tenant=claims.get("tenant_id"),
            target_tenant=target_tenant,
            user_department=claims.get("department"),
            target_department=target_department,
            enforce_department=enforce_department,
        ):
            raise AuthorizationError(
                f"Forbidden: missing permission '{permission}' or cross-tenant scope"
            )

    def purge_expired_revocations(self, *, now: float | None = None) -> int:
        ts = time.time() if now is None else float(now)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM revoked_tokens WHERE expires_at <= ?", (ts,)
            )
            return cur.rowcount

    def get_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_type, username, tenant_id, detail, created_at FROM auth_audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
