"""Health check response schema."""

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """System health status returned by /health."""

    status: str
    app_name: str
    environment: str
    database_connected: bool
    database_status: str
    security_engine_mode: str
    security_engine_source: str
