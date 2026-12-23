"""FastAPI application factory, security headers middleware, and lifespan management."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api import api_v1_router
from app.config import Settings, get_settings
from app.database import init_db
from app.exceptions import register_exception_handlers
from app.logging_config import configure_logging
from app.ml.predictor import get_spam_predictor
from app.security.rate_limiter import analysis_rate_limiter, auth_rate_limiter
from app.web import web_router


STATIC_DIR = Path(__file__).resolve().parent / "static"
logger = logging.getLogger("espd.main")


def _build_csp_header(is_docs_route: bool) -> str:
    """Build strict Content-Security-Policy header allowing local assets and Bootstrap/Chart.js CDNs."""
    if is_docs_route:
        # Swagger/OpenAPI docs rely on inline script/style snippets and jsdelivr CDN.
        return (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
    return (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging, DB tables, rate limiters, and verified ML predictor on boot."""
    cfg = get_settings()
    configure_logging()
    init_db()
    auth_rate_limiter.configure(cfg.AUTH_RATE_LIMIT_MAX_REQUESTS, cfg.AUTH_RATE_LIMIT_WINDOW_SECONDS)
    analysis_rate_limiter.configure(
        cfg.ANALYSIS_RATE_LIMIT_MAX_REQUESTS, cfg.ANALYSIS_RATE_LIMIT_WINDOW_SECONDS
    )

    predictor = get_spam_predictor()
    try:
        predictor.load_or_reload()
    except Exception as exc:
        logger.error("Failed to load ML predictor at startup: %s", exc)

    logger.info("%s v%s started (%s)", cfg.APP_NAME, __version__, cfg.APP_ENV)
    yield


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    cfg = custom_settings or get_settings()
    app = FastAPI(
        title=cfg.APP_NAME,
        version=__version__,
        description=(
            "Production-grade platform for static email parsing, ML spam classification, "
            "phishing & URL deception analysis, and explainable risk scoring."
        ),
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        path = request.url.path
        # Mitigate MIME-type sniffing, clickjacking, and cross-origin referrer leakage globally.
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            _build_csp_header(path.startswith("/docs") or path.startswith("/redoc")),
        )
        # Allow browser caching for immutable static assets while disabling caching on JSON APIs.
        if path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "public, max-age=3600")
        elif path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    register_exception_handlers(app)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(api_v1_router)
    app.include_router(web_router)
    return app


app = create_app()
