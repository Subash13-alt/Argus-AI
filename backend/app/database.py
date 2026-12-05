"""Database engine, session management, initialization, seeding, and health checks."""

from collections.abc import Generator
import importlib.util
import logging

from sqlalchemy import JSON, create_engine, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings
from app.utils.redaction import redact_database_url

logger = logging.getLogger(__name__)

# Uses native PostgreSQL JSONB when connected to PostgreSQL, and standard JSON otherwise.
JSONBType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


settings = get_settings()

_effective_database_url = settings.database_url
if _effective_database_url.startswith("postgresql+psycopg") and importlib.util.find_spec("psycopg") is None:
    logger.warning(
        "psycopg driver is not installed; falling back to local SQLite database 'sqlite:///./argus_ai.db'."
    )
    _effective_database_url = "sqlite:///./argus_ai.db"

_connect_args: dict[str, object] = {}
if _effective_database_url.startswith("postgresql"):
    _connect_args = {"connect_timeout": 2}
elif _effective_database_url.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}

engine = create_engine(
    _effective_database_url,
    pool_pre_ping=True,
    connect_args=_connect_args,
    future=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def seed_default_users(db: Session) -> None:
    """Seed baseline demo actors and security reviewers if absent."""
    from app.models.user import User

    defaults = [
        ("demo-user", "Demo User", "USER"),
        ("simulated_agent", "Simulated AI Agent", "AGENT"),
        ("assistant", "AI Assistant", "AGENT"),
        ("security-admin", "Security Admin", "SECURITY_REVIEWER"),
        ("admin", "Administrator", "ADMIN"),
        ("guest", "Readonly Guest", "USER"),
    ]
    existing_ids = set(db.scalars(select(User.external_id)).all())
    added = False
    for external_id, full_name, role in defaults:
        if external_id not in existing_ids:
            db.add(
                User(
                    external_id=external_id,
                    full_name=full_name,
                    role=role,
                    is_active=True,
                )
            )
            added = True
    if added:
        db.commit()


def init_db() -> None:
    """Create all database tables registered on Base.metadata and seed demo users."""
    import app.models  # noqa: F401  Ensure all models are registered before create_all

    logger.info("Initializing database schema on %s", redact_database_url(_effective_database_url))
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_users(db)


def check_db_connection() -> tuple[bool, str]:
    """Verify database connectivity without crashing the application."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "connected"
    except SQLAlchemyError as exc:
        logger.warning(
            "Database connectivity check failed for %s: %s",
            redact_database_url(_effective_database_url),
            exc.__class__.__name__,
        )
        return False, exc.__class__.__name__
