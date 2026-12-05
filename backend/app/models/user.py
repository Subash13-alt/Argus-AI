"""SQLAlchemy ORM model for users and actors."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, CheckConstraint, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class User(Base):
    """Represents a human user, service account, AI agent, or security reviewer."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('USER', 'AGENT', 'SECURITY_REVIEWER', 'ADMIN')",
            name="ck_users_role",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    external_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, index=True, nullable=True)
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(64), default="USER", index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    tool_permissions = relationship(
        "ToolPermission",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    actions = relationship("Action", back_populates="user")
    reviewed_approvals = relationship(
        "ApprovalRequest",
        back_populates="reviewer_user",
        foreign_keys="ApprovalRequest.reviewer_user_id",
    )
    audit_logs = relationship("AuditLog", back_populates="user")
