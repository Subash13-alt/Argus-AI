"""FastAPI application entrypoint for ARGUS AI Backend."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import init_db
from app.routers import (
    actions,
    approvals,
    audit,
    guard,
    health,
    monitoring,
    phase3_approvals,
    websocket,
)
from app.utils.redaction import SensitiveDataFilter

settings = get_settings()

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logging.getLogger().addFilter(SensitiveDataFilter())
logger = logging.getLogger("argus.backend")

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema and demo users gracefully on startup."""
    try:
        init_db()
    except Exception as exc:  # pragma: no cover - degraded mode if DB offline
        logger.warning("Database initialization skipped on startup: %s", exc)
    yield


app = FastAPI(
    title=settings.app_name,
    description="ARGUS AI – AI Risk Guard & Unified Security Backend API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|172\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return structured JSON for request validation errors."""
    logger.warning("Validation error on %s %s: %s", request.method, request.url.path, exc.errors())
    return JSONResponse(
        status_code=422,
        content={
            "error": "validation_error",
            "message": "Invalid request payload.",
            "details": exc.errors(),
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Catch unhandled exceptions and return a safe JSON error response."""
    logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(
        status_code=500,
        content={
            "error": "internal_server_error",
            "message": "An unexpected internal error occurred.",
        },
    )


@app.get("/", tags=["Root"])
def read_root() -> dict[str, str]:
    """Return basic service information and documentation links."""
    return {
        "service": settings.app_name,
        "version": "0.1.0",
        "status": "running",
        "docs": "/docs",
        "health": "/health",
    }


app.include_router(health.router)
app.include_router(websocket.router)
app.include_router(actions.router)
app.include_router(phase3_approvals.router)
app.include_router(monitoring.router)
app.include_router(guard.router)
app.include_router(approvals.router)
app.include_router(audit.router)
