"""SQLAlchemy ORM model for per-user tool permissions."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, JSONBType


class ToolPermission(Base):
    """Defines tool access permissions and structured constraints for a user or agent."""

    __tablename__ = "tool_permissions"
    __table_args__ = (
        UniqueConstraint("user_id", "tool_name", name="uq_tool_permissions_user_tool"),
        CheckConstraint(
            "permission_level IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')",
            name="ck_tool_permissions_level",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    tool_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    permission_level: Mapped[str] = mapped_column(String(32), default="ALLOW", nullable=False)
    constraints_json: Mapped[dict[str, Any]] = mapped_column(
        JSONBType,
        default=dict,
        nullable=False,
    )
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

    user = relationship("User", back_populates="tool_permissions")
