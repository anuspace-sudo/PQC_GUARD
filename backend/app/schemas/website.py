from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

WebsiteVerificationStatus = Literal["pending", "verified", "expired", "failed"]


class WebsiteSubmitRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


class WebsiteStatusResponse(BaseModel):
    id: UUID
    domain: str
    status: WebsiteVerificationStatus
    challenge_status: WebsiteVerificationStatus | None
    verification_expires_at: datetime | None
    attempts: int
    verified_at: datetime | None


class WebsiteVerificationInstructions(BaseModel):
    website_id: UUID
    domain: str
    record_name: str
    record_type: Literal["TXT"] = "TXT"
    record_value: str
    expires_at: datetime


class WebsiteVerificationResult(BaseModel):
    website_id: UUID
    domain: str
    status: WebsiteVerificationStatus
    challenge_status: WebsiteVerificationStatus
    verified: bool
    attempts: int
    verified_at: datetime | None
