"""Authentication and RBAC utilities (bcrypt password hashing + PyJWT tokens)."""

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

import bcrypt
import jwt
from jwt import InvalidTokenError

from app.core.config import settings


class UserRole(StrEnum):
    """Supported SOC RBAC roles (least privilege by default)."""

    ANALYST = "analyst"
    LEAD = "lead"
    ADMIN = "admin"


# Roles permitted to approve consequential incident containment actions
APPROVER_ROLES: frozenset[str] = frozenset({UserRole.LEAD.value, UserRole.ADMIN.value})


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt with a random per-password salt."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Password exceeds bcrypt's 72-byte maximum length.")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash in constant time."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def create_access_token(
    subject: str,
    role: str,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a signed JWT access token for an authenticated user."""
    now = datetime.now(UTC)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "type": "access",
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token.

    Raises:
        ValueError: If the token is invalid, expired, or has an unexpected type.
    """
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["sub", "exp", "iat", "role"]},
        )
    except InvalidTokenError as exc:
        raise ValueError(f"Invalid or expired access token: {exc}") from exc

    if payload.get("type") != "access":
        raise ValueError("Unexpected token type.")
    return payload


def has_required_role(user_role: str, allowed_roles: set[str] | frozenset[str]) -> bool:
    """Check whether a user's role is permitted to access a protected action."""
    return user_role in allowed_roles
