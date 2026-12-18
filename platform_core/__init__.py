"""Pure-stdlib SSO (JWT/PBKDF2/RBAC), Transactional Outbox sync, and API gateway mock."""

from .sso_auth import (
    DEFAULT_PBKDF2_ITERATIONS,
    DEFAULT_ROLE_PERMISSIONS,
    AuthError,
    AuthenticationError,
    AuthorizationError,
    InvalidTokenError,
    SSOAuthService,
    TokenExpiredError,
    TokenPair,
    TokenRevokedError,
    decode_jwt,
    encode_jwt,
    has_permission,
    hash_password,
    verify_password,
)
from .sync_outbox import (
    ORDER_STATES,
    ORDER_TRANSITIONS,
    ConflictError,
    InvalidStateTransitionError,
    OrderNotFoundError,
    SyncOutboxService,
    SyncOutboxError,
    compute_backoff_seconds,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_PBKDF2_ITERATIONS",
    "DEFAULT_ROLE_PERMISSIONS",
    "ORDER_STATES",
    "ORDER_TRANSITIONS",
    "AuthError",
    "AuthenticationError",
    "AuthorizationError",
    "ConflictError",
    "InvalidStateTransitionError",
    "InvalidTokenError",
    "OrderNotFoundError",
    "SSOAuthService",
    "SyncOutboxError",
    "SyncOutboxService",
    "TokenExpiredError",
    "TokenPair",
    "TokenRevokedError",
    "compute_backoff_seconds",
    "decode_jwt",
    "encode_jwt",
    "has_permission",
    "hash_password",
    "verify_password",
]
