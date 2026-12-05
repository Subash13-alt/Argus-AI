"""SQLAlchemy ORM model for security engine risk decisions."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, JSONBType


class SecurityDecisionRecord(Base):
    """Persists the normalized security engine decision for an evaluated action."""

    __tablename__ = "security_decisions"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('ALLOW', 'APPROVE', 'BLOCK')",
            name="ck_security_decisions_decision",
        ),
        CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0",
            name="ck_security_decisions_risk_score",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("actions.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType,
        default=list,
        nullable=False,
    )
    engine_source: Mapped[str] = mapped_column(String(128), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONBType,
        default=dict,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )

    action = relationship("Action", back_populates="security_decision")
