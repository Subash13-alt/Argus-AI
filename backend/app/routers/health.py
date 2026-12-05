"""Health check endpoint."""

from fastapi import APIRouter

from app.config import get_settings
from app.database import check_db_connection
from app.integrations.security_adapter import get_security_engine
from app.schemas.health import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return API, PostgreSQL, and security engine adapter status."""
    settings = get_settings()
    db_ok, db_status = check_db_connection()
    engine = get_security_engine()

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.app_name,
        environment=settings.app_env,
        database_connected=db_ok,
        database_status=db_status,
        security_engine_mode=settings.security_engine_mode,
        security_engine_source=engine.engine_name,
    )
