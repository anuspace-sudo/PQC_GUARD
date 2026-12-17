from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class LocalLabTargetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_type: Literal["juice_shop"]
    authorization_confirmed: Literal[True]


class LocalLabAssessmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_confirmed: Literal[True]


class LocalLabTargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_type: Literal["juice_shop"]
    label: str
    created_at: datetime


class LocalLabAssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    status: Literal["running", "completed", "failed"]
    result: dict[str, object] | None
    failure_code: str | None
    started_at: datetime
    completed_at: datetime | None
    created_at: datetime
