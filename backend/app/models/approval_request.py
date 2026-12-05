"""SQLAlchemy ORM model for human-in-the-loop approval requests."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, JSONBType


class ApprovalRequest(Base):
    """Represents a flagged request awaiting or having received human approval."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED')",
            name="ck_approval_requests_status",
        ),
        CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0",
            name="ck_approval_requests_risk_score",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_log_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("audit_logs.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    action_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("actions.id", ondelete="SET NULL"),
        unique=True,
        nullable=True,
    )
    reviewer_user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    requester_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    context_json: Mapped[dict[str, Any]] = mapped_column(JSONBType, default=dict, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True, nullable=False)
    reviewer_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    audit_log = relationship("AuditLog", back_populates="approval_request")
    action_record = relationship("Action", back_populates="approval_request")
    reviewer_user = relationship(
        "User",
        back_populates="reviewed_approvals",
        foreign_keys=[reviewer_user_id],
    )
