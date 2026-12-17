from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AssessmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    website_id: UUID
    scope: Literal["tls"]
    authorization_confirmed: Literal[True]


class AssessmentStatusResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    website_id: UUID
    scope: Literal["tls"]
    status: Literal["queued", "running", "completed", "failed"]
    cbom_schema_version: int
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    failure_code: str | None
