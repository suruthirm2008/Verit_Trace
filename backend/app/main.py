"""FastAPI application entrypoint for Evidence-Grounded AI Digital Forensics (Stage 0)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.api.router import api_router
from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.logging_config import configure_logging
from app.database.init_db import init_db
from app.database.session import engine as default_engine

logger = logging.getLogger(__name__)


def create_app(custom_engine=None) -> FastAPI:
    """Application factory supporting isolated engines for testing."""
    configure_logging()
    settings = get_settings()
    app_engine = custom_engine or default_engine

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logger.info("Initializing Stage 0 database schema and vault directories.")
        settings.evidence_storage_dir.mkdir(parents=True, exist_ok=True)
        init_db(app.state.engine)
        yield
        logger.info("Shutting down backend application.")
        app.state.engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Stage 0 foundation API for Evidence-Grounded AI Digital Forensics. "
            "Provides case management, safe CSV/JSON evidence ingestion, SHA-256 "
            "integrity verification, and real activity logging. "
            "Note: Authentication, encryption at rest, and AI analysis modules are "
            "planned for later stages."
        ),
        lifespan=lifespan,
    )
    app.state.engine = app_engine

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code,
                "message": exc.message,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        safe_errors = []
        for err in exc.errors():
            field = ".".join(str(part) for part in err.get("loc", []) if part != "body")
            safe_errors.append(
                {
                    "field": field or "request",
                    "message": err.get("msg", "Invalid value."),
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error_code": "request_validation_error",
                "message": "One or more fields failed validation.",
                "details": safe_errors,
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_db_error(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.exception("Database operation failed: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "database_error",
                "message": "A database error occurred while processing the request.",
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unexpected server error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "internal_server_error",
                "message": "An unexpected internal server error occurred.",
            },
        )

    app.include_router(api_router)

    @app.get("/", include_in_schema=False)
    def root():
        return {
            "application": settings.app_name,
            "stage": settings.app_stage,
            "version": settings.app_version,
            "docs": "/docs",
            "health": "/api/health",
        }

    return app


app = create_app()
