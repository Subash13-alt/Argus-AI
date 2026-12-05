"""Utilities for redacting sensitive values from logs and URLs."""

import logging
import re
from typing import Any
from urllib.parse import urlparse, urlunparse

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "auth",
        "credential",
        "credentials",
        "private_key",
        "database_url",
    }
)

_DSN_PASSWORD_RE = re.compile(r"(://[^:/@\s]+:)([^/@\s]+)(@)")
_SECRET_TOKEN_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|Bearer\s+[A-Za-z0-9._-]{8,}|-----BEGIN [A-Z ]+PRIVATE KEY-----)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|pwd|secret|token|api_key|apikey)\s*[=:]\s*)([^\s,;'\"]+)",
    re.IGNORECASE,
)


def redact_database_url(url: str) -> str:
    """Mask the password in a database connection string for safe logging."""
    try:
        parsed = urlparse(url)
        if parsed.password is None:
            return url
        user = parsed.username or ""
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        masked_netloc = f"{user}:***@{host}{port}"
        return urlunparse(parsed._replace(netloc=masked_netloc))
    except Exception:
        return _DSN_PASSWORD_RE.sub(r"\1***\3", url)


def redact_text(value: str) -> str:
    """Redact credentials, tokens, and API keys embedded in text."""
    redacted = _DSN_PASSWORD_RE.sub(r"\1***\3", value)
    redacted = _SECRET_TOKEN_RE.sub("***REDACTED***", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1***REDACTED***", redacted)
    return redacted


def redact_sensitive_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively mask sensitive keys in a dictionary."""
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if key.lower() in SENSITIVE_KEYS:
            redacted[key] = "***REDACTED***"
        elif isinstance(value, dict):
            redacted[key] = redact_sensitive_dict(value)
        elif isinstance(value, list):
            redacted[key] = [
                redact_sensitive_dict(item) if isinstance(item, dict) else item
                for item in value
            ]
        elif isinstance(value, str):
            redacted[key] = redact_text(value)
        else:
            redacted[key] = value
    return redacted


class SensitiveDataFilter(logging.Filter):
    """Logging filter that redacts DSN passwords from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = redact_sensitive_dict(record.args)
        return True
