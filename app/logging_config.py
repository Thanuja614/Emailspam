"""Structured application logging with sensitive-field redaction."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path


# Patterns matching secret fields that must never persist in plaintext logs.
SENSITIVE_KV_PATTERN = re.compile(
    r"(?i)(password|secret_key|csrf_token|espd_session|authorization|cookie)\s*([=:])\s*([^\s,;\"']+)"
)
BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")


def redact_sensitive_text(message: str) -> str:
    """Mask passwords, bearer tokens, cookies, and secret keys in log strings."""
    masked = SENSITIVE_KV_PATTERN.sub(r"\1\2[REDACTED]", message)
    return BEARER_PATTERN.sub("Bearer [REDACTED]", masked)


class SecretRedactingFilter(logging.Filter):
    """Logging filter that sanitizes log messages and arguments before formatting."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Format message cleanly first if args are present, then redact the rendered string
        # so formatted secrets passed via %s arguments are equally protected.
        rendered = record.getMessage()
        sanitized = redact_sensitive_text(rendered)
        if sanitized != rendered:
            record.msg = sanitized
            record.args = ()
        elif isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        return True


def configure_logging(log_dir: Path | None = None, level: int = logging.INFO) -> logging.Logger:
    """Configure root application logger with console and rotating file handlers."""
    logger = logging.getLogger("espd")
    if logger.handlers:
        return logger

    logger.setLevel(level)
    logger.propagate = False
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    redactor = SecretRedactingFilter()

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(level)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redactor)
    logger.addHandler(stream_handler)

    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            filename=str(log_dir / "espd_app.log"),
            maxBytes=2 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        logger.addHandler(file_handler)

    return logger
