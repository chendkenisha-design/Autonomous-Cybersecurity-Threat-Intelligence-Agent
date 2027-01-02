"""Append-only audit trail writer for agent decisions, user actions, and approvals."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import AuditLog


def record_audit_log(
    db: Session,
    *,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    actor_user_id: str | None = None,
    actor_agent: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an immutable audit log record inside the caller's DB session."""
    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_agent=actor_agent,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        outcome=outcome,
        details_json=details or {},
    )
    db.add(entry)
    return entry
