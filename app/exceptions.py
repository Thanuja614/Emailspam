"""Domain exception hierarchy and centralized FastAPI HTTP error handlers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException


logger = logging.getLogger("espd.errors")


class ESPDException(Exception):
    """Base application exception carrying an HTTP status code and machine-readable code."""

    def __init__(
        self,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        error_code: str = "bad_request",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.headers = headers


class AuthenticationError(ESPDException):
    def __init__(self, message: str = "Authentication required or credentials invalid.") -> None:
        super().__init__(message, status.HTTP_401_UNAUTHORIZED, "authentication_failed")


class AuthorizationError(ESPDException):
    def __init__(self, message: str = "You do not have permission to perform this action.") -> None:
        super().__init__(message, status.HTTP_403_FORBIDDEN, "forbidden")


class ResourceNotFoundError(ESPDException):
    def __init__(self, message: str = "Requested resource was not found.") -> None:
        super().__init__(message, status.HTTP_404_NOT_FOUND, "not_found")


class ConflictError(ESPDException):
    def __init__(self, message: str = "Resource conflict detected.") -> None:
        super().__init__(message, status.HTTP_409_CONFLICT, "conflict")


class UploadSecurityError(ESPDException):
    def __init__(
        self,
        message: str = "Uploaded email file failed security validation.",
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> None:
        error_code = "payload_too_large" if status_code == status.HTTP_413_CONTENT_TOO_LARGE else "unsafe_upload"
        super().__init__(message, status_code, error_code)


class RateLimitExceededError(ESPDException):
    def __init__(self, retry_after_seconds: int = 60) -> None:
        super().__init__(
            message="Too many requests. Please wait before retrying.",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            error_code="rate_limit_exceeded",
            headers={"Retry-After": str(max(1, retry_after_seconds))},
        )


class ModelIntegrityError(ESPDException):
    def __init__(self, message: str = "ML model artifact failed integrity verification.") -> None:
        super().__init__(message, status.HTTP_500_INTERNAL_SERVER_ERROR, "model_integrity_error")


def _is_api_request(request: Request) -> bool:
    """Distinguish REST API callers from browser page navigation."""
    accept = request.headers.get("accept", "")
    return request.url.path.startswith("/api/") or (
        "application/json" in accept and "text/html" not in accept
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach uniform error handlers ensuring zero internal stack traces leak to clients."""

    @app.exception_handler(ESPDException)
    async def handle_domain_exception(request: Request, exc: ESPDException) -> Any:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED and not _is_api_request(request):
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message, "error_code": exc.error_code},
            headers=exc.headers,
        )

    @app.exception_handler(StarletteHTTPException)
    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> Any:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED and not _is_api_request(request):
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": str(exc.detail), "error_code": f"http_{exc.status_code}"},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Summarize validation failures cleanly without exposing internal Python objects.
        errors = [
            {
                "field": ".".join(str(loc) for loc in err.get("loc", [])),
                "message": err.get("msg", "Invalid value"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": "Request validation failed.",
                "error_code": "validation_error",
                "errors": errors,
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(request: Request, exc: Exception) -> JSONResponse:
        # Log full diagnostics server-side while returning a generic error externally.
        logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "An unexpected internal error occurred. Please try again later.",
                "error_code": "internal_server_error",
            },
        )
