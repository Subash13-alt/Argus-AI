"""SQLAlchemy ORM model for audit logging."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, event
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, JSONBType


class AuditLogImmutableError(RuntimeError):
    """Raised when application code attempts to modify or delete an append-only AuditLog."""


class AuditLog(Base):
    """Immutable audit trail for security evaluations and approval decisions."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("actions.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    content_preview: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    engine_source: Mapped[str] = mapped_column(String(128), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONBType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )

    action_record = relationship("Action", back_populates="audit_logs")
    user = relationship("User", back_populates="audit_logs")
    approval_request = relationship(
        "ApprovalRequest",
        back_populates="audit_log",
        uselist=False,
    )


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_log_update(mapper: object, connection: object, target: AuditLog) -> None:
    """Enforce append-only semantics: AuditLog records cannot be updated."""
    raise AuditLogImmutableError(f"AuditLog {target.id} is append-only and cannot be updated.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_log_delete(mapper: object, connection: object, target: AuditLog) -> None:
    """Enforce append-only semantics: AuditLog records cannot be deleted."""
    raise AuditLogImmutableError(f"AuditLog {target.id} is append-only and cannot be deleted.")
