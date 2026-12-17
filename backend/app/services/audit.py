from uuid import UUID

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditEvent


def safe_request_id(request: Request) -> str | None:
    value = request.headers.get("x-request-id", "")
    if not value or len(value) > 128:
        return None
    if not all(character.isascii() and (character.isalnum() or character in "-_.") for character in value):
        return None
    return value


def record_audit_event(
    session: AsyncSession,
    *,
    event_type: str,
    actor_kind: str,
    actor_user_id: UUID | None = None,
    target_user_id: UUID | None = None,
    request_id: str | None = None,
    event_data: dict[str, str] | None = None,
) -> None:
    session.add(
        AuditEvent(
            event_type=event_type,
            actor_kind=actor_kind,
            actor_user_id=actor_user_id,
            target_user_id=target_user_id,
            request_id=request_id,
            event_data=event_data or {},
        )
    )
