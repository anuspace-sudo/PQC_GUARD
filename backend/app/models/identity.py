from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'active', 'suspended')",
            name="ck_users_status",
        ),
        UniqueConstraint("email", name="uq_users_email"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(320))
    password_hash: Mapped[str] = mapped_column(String(512))
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AdministratorBootstrapState(Base):
    __tablename__ = "administrator_bootstrap_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_administrator_bootstrap_singleton"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)


class AdministratorRecoveryState(Base):
    __tablename__ = "administrator_recovery_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_administrator_recovery_singleton"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)
