from uuid import UUID

from pydantic import BaseModel, EmailStr, model_validator


class AdminUserUpdate(BaseModel):
    role: str | None = None
    status: str | None = None

    @model_validator(mode="after")
    def validate_changes(self) -> "AdminUserUpdate":
        if self.role is None and self.status is None:
            raise ValueError("At least one user field must be provided")
        if self.role is not None and self.role not in {"member", "administrator"}:
            raise ValueError("Invalid role")
        if self.status is not None and self.status not in {
            "pending",
            "active",
            "suspended",
        }:
            raise ValueError("Invalid status")
        return self


class AdminUserResponse(BaseModel):
    id: UUID
    email: EmailStr
    role: str
    status: str
