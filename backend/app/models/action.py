"""SQLAlchemy ORM model for AI actions and tool invocations."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, JSONBType


class Action(Base):
    """Represents an AI prompt, tool call, or system action submitted for evaluation."""

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    actor_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    action_type: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    arguments_json: Mapped[dict[str, Any]] = mapped_column(
        JSONBType,
        default=dict,
        nullable=False,
    )
    context_json: Mapped[dict[str, Any]] = mapped_column(
        JSONBType,
        default=dict,
        nullable=False,
    )
    is_executed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_result_json: Mapped[dict[str, Any] | None] = mapped_column(
        JSONBType,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )

    user = relationship("User", back_populates="actions")
    security_decision = relationship(
        "SecurityDecisionRecord",
        back_populates="action",
        uselist=False,
        cascade="all, delete-orphan",
    )
    approval_request = relationship(
        "ApprovalRequest",
        back_populates="action_record",
        uselist=False,
    )
    audit_logs = relationship("AuditLog", back_populates="action_record")
