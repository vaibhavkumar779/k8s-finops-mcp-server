"""Structured JSON audit logging with automatic secret/token redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r"(?i)(token|password|secret|api[_-]?key)\s*[:=]\s*\S+"),
)


def redact_sensitive(value: str | None, max_len: int = 256) -> str | None:
    """Redact potential credentials and bound string length for safe audit logging."""
    if value is None:
        return None
    sanitized = value
    for pattern in _REDACTION_PATTERNS:
        sanitized = pattern.sub("[REDACTED]", sanitized)
    sanitized = sanitized.replace("\r", " ").replace("\n", " ")
    if len(sanitized) > max_len:
        return f"{sanitized[:max_len]}..."
    return sanitized


class AuditLogger:
    """Emits single-line structured JSON audit records for every MCP HTTP call."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        if logger is None:
            logger = logging.getLogger("mcp_platform_server.audit")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            if not logger.handlers:
                handler = logging.StreamHandler(sys.stdout)
                handler.setFormatter(logging.Formatter("%(message)s"))
                logger.addHandler(handler)
        self._logger = logger

    def log_event(
        self,
        *,
        request_id: str,
        principal: str,
        scopes: list[str],
        http_method: str,
        path: str,
        mcp_method: str | None,
        tool_name: str | None,
        target: str | None,
        status_code: int,
        outcome: str,
        duration_ms: float,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        """Serialize and emit one audit event."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "mcp_audit",
            "request_id": request_id,
            "principal": principal,
            "scopes": sorted(scopes),
            "http_method": http_method,
            "path": path,
            "mcp_method": mcp_method,
            "tool_name": tool_name,
            "target": redact_sensitive(target),
            "status_code": status_code,
            "outcome": outcome,
            "duration_ms": round(duration_ms, 2),
            "error_code": error_code,
        }
        self._logger.info(json.dumps(record, separators=(",", ":")))
        return record
