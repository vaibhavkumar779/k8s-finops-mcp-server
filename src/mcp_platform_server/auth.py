"""Bearer authentication, tool-level RBAC scope enforcement, and ASGI audit middleware."""

from __future__ import annotations

import contextvars
import hashlib
import hmac
import json
import math
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_platform_server.audit import AuditLogger

TOOL_REQUIRED_SCOPES: dict[str, str] = {
    "get_pod_diagnostics": "read:k8s",
    "query_slo_burn_rate": "read:metrics",
    "analyze_namespace_waste": "read:finops",
}

ALL_READ_SCOPES: frozenset[str] = frozenset(TOOL_REQUIRED_SCOPES.values())


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity and granted authorization scopes."""

    subject: str
    scopes: frozenset[str]
    team: str = "platform"

    def has_scope(self, required_scope: str) -> bool:
        return required_scope in self.scopes


ACTIVE_PRINCIPAL: contextvars.ContextVar[Principal | None] = contextvars.ContextVar(
    "mcp_active_principal", default=None
)


def require_active_scope(required_scope: str) -> Principal:
    """Defense-in-depth check invoked inside tools when an HTTP principal is active."""
    principal = ACTIVE_PRINCIPAL.get()
    if principal is not None and not principal.has_scope(required_scope):
        raise PermissionError(
            f"Principal '{principal.subject}' lacks required scope '{required_scope}'"
        )
    if principal is None:
        return Principal(subject="in-process-caller", scopes=ALL_READ_SCOPES)
    return principal


class TokenRegistry:
    """Constant-time Bearer token verifier mapping tokens to Principals."""

    def __init__(self, principals_by_token: dict[str, Principal] | None = None) -> None:
        self._by_digest: dict[str, Principal] = {}
        if principals_by_token:
            for token, principal in principals_by_token.items():
                self.register_token(token, principal)

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_token(self, token: str, principal: Principal) -> None:
        if not token:
            raise ValueError("Bearer token cannot be empty")
        self._by_digest[self._digest(token)] = principal

    @classmethod
    def from_config_dict(cls, config: dict[str, dict[str, Any]]) -> TokenRegistry:
        registry = cls()
        for token, meta in config.items():
            subject = str(meta.get("subject", "unknown"))
            raw_scopes = meta.get("scopes", [])
            scopes = frozenset(str(s) for s in raw_scopes)
            team = str(meta.get("team", "platform"))
            registry.register_token(token, Principal(subject=subject, scopes=scopes, team=team))
        return registry

    def authenticate(self, authorization_header: str | None) -> Principal | None:
        """Verify an HTTP Bearer token header using constant-time digest matching."""
        if not authorization_header:
            return None
        parts = authorization_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token:
            return None

        candidate_digest = self._digest(token)
        matched_principal: Principal | None = None
        for stored_digest, principal in self._by_digest.items():
            if hmac.compare_digest(candidate_digest, stored_digest):
                matched_principal = principal
        return matched_principal


def _extract_header(headers: list[tuple[bytes, bytes]], name: bytes) -> str | None:
    target = name.lower()
    for key, val in headers:
        if key.lower() == target:
            return val.decode("latin-1")
    return None


def _extract_mcp_call_metadata(body: bytes) -> tuple[str | None, list[tuple[str, Any, str | None]]]:
    """Parse JSON-RPC payload to identify MCP method, tool calls, and safe audit targets."""
    if not body:
        return None, []
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, []

    messages = payload if isinstance(payload, list) else [payload]
    first_method: str | None = None
    tool_calls: list[tuple[str, Any, str | None]] = []

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        method = msg.get("method")
        if first_method is None and isinstance(method, str):
            first_method = method
        if method == "tools/call":
            params = msg.get("params") or {}
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            target: str | None = None
            if isinstance(arguments, dict):
                if isinstance(arguments.get("namespace"), str):
                    target = f"namespace:{arguments['namespace']}"
                elif isinstance(arguments.get("service"), str):
                    target = f"service:{arguments['service']}"
            if isinstance(tool_name, str):
                tool_calls.append((tool_name, msg.get("id"), target))

    return first_method, tool_calls


async def _send_json_response(
    send: Send,
    status_code: int,
    payload: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of evaluating a sliding-window rate limit check."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by principal or client IP."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be greater than 0")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> RateLimitDecision:
        """Record a request if under quota and return the rate-limit decision."""
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(self._buckets) > 1024:
                stale = [
                    k
                    for k, dq in self._buckets.items()
                    if k != key and (not dq or dq[-1] <= cutoff)
                ]
                for k in stale:
                    del self._buckets[k]

            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil((bucket[0] + self.window_seconds) - now))
                return RateLimitDecision(
                    allowed=False,
                    limit=self.max_requests,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return RateLimitDecision(
                allowed=True,
                limit=self.max_requests,
                remaining=remaining,
                retry_after_seconds=0,
            )


class AuthAndAuditMiddleware:
    """ASGI middleware enforcing Bearer auth, rate limits, RBAC scopes, and JSON audit logging."""

    def __init__(
        self,
        app: ASGIApp,
        token_registry: TokenRegistry,
        audit_logger: AuditLogger | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        public_paths: frozenset[str] = frozenset({"/healthz"}),
    ) -> None:
        self.app = app
        self.token_registry = token_registry
        self.audit_logger = audit_logger or AuditLogger()
        self.rate_limiter = rate_limiter
        self.public_paths = public_paths

    async def _reject_rate_limited(
        self,
        *,
        send: Send,
        request_id: str,
        principal_subject: str,
        scopes: list[str],
        http_method: str,
        path: str,
        start: float,
        decision: RateLimitDecision,
    ) -> None:
        duration_ms = (time.perf_counter() - start) * 1000.0
        self.audit_logger.log_event(
            request_id=request_id,
            principal=principal_subject,
            scopes=scopes,
            http_method=http_method,
            path=path,
            mcp_method=None,
            tool_name=None,
            target=None,
            status_code=429,
            outcome="rate_limited",
            duration_ms=duration_ms,
            error_code="RATE_LIMIT_EXCEEDED",
        )
        await _send_json_response(
            send,
            429,
            {
                "error": "rate_limit_exceeded",
                "message": (
                    f"Rate limit exceeded ({decision.limit} requests per window). "
                    f"Retry after {decision.retry_after_seconds}s."
                ),
            },
            extra_headers=[
                (b"retry-after", str(decision.retry_after_seconds).encode("ascii")),
                (b"x-ratelimit-limit", str(decision.limit).encode("ascii")),
                (b"x-ratelimit-remaining", str(decision.remaining).encode("ascii")),
            ],
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        http_method = scope.get("method", "GET")
        if path in self.public_paths:
            await self.app(scope, receive, send)
            return

        start = time.perf_counter()
        request_id = str(uuid.uuid4())
        headers: list[tuple[bytes, bytes]] = scope.get("headers", [])
        auth_header = _extract_header(headers, b"authorization")
        principal = self.token_registry.authenticate(auth_header)

        if principal is None:
            if self.rate_limiter is not None:
                client = scope.get("client")
                client_host = (
                    client[0] if isinstance(client, (tuple, list)) and client else "unknown"
                )
                decision = self.rate_limiter.allow(f"unauth:{client_host}")
                if not decision.allowed:
                    await self._reject_rate_limited(
                        send=send,
                        request_id=request_id,
                        principal_subject="anonymous",
                        scopes=[],
                        http_method=http_method,
                        path=path,
                        start=start,
                        decision=decision,
                    )
                    return

            duration_ms = (time.perf_counter() - start) * 1000.0
            self.audit_logger.log_event(
                request_id=request_id,
                principal="anonymous",
                scopes=[],
                http_method=http_method,
                path=path,
                mcp_method=None,
                tool_name=None,
                target=None,
                status_code=401,
                outcome="unauthenticated",
                duration_ms=duration_ms,
                error_code="INVALID_OR_MISSING_BEARER",
            )
            await _send_json_response(
                send,
                401,
                {
                    "error": "unauthorized",
                    "message": "Valid Bearer token required",
                },
                extra_headers=[(b"www-authenticate", b"Bearer")],
            )
            return

        if self.rate_limiter is not None:
            decision = self.rate_limiter.allow(f"principal:{principal.subject}")
            if not decision.allowed:
                await self._reject_rate_limited(
                    send=send,
                    request_id=request_id,
                    principal_subject=principal.subject,
                    scopes=list(principal.scopes),
                    http_method=http_method,
                    path=path,
                    start=start,
                    decision=decision,
                )
                return

        # Buffer request body once so we can inspect MCP tools/call and replay cleanly to Starlette.
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    body_chunks.append(chunk)
                more_body = bool(message.get("more_body", False))
            elif message["type"] == "http.disconnect":
                more_body = False

        full_body = b"".join(body_chunks)
        mcp_method, tool_calls = _extract_mcp_call_metadata(full_body)
        primary_tool = tool_calls[0][0] if tool_calls else None
        primary_target = tool_calls[0][2] if tool_calls else None

        for tool_name, req_id, target in tool_calls:
            required_scope = TOOL_REQUIRED_SCOPES.get(tool_name)
            if required_scope is None or not principal.has_scope(required_scope):
                duration_ms = (time.perf_counter() - start) * 1000.0
                reason = (
                    f"Unknown tool '{tool_name}'"
                    if required_scope is None
                    else f"Missing required scope '{required_scope}' for tool '{tool_name}'"
                )
                self.audit_logger.log_event(
                    request_id=request_id,
                    principal=principal.subject,
                    scopes=list(principal.scopes),
                    http_method=http_method,
                    path=path,
                    mcp_method=mcp_method,
                    tool_name=tool_name,
                    target=target,
                    status_code=403,
                    outcome="forbidden",
                    duration_ms=duration_ms,
                    error_code="INSUFFICIENT_SCOPE",
                )
                await _send_json_response(
                    send,
                    403,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32003, "message": f"Forbidden: {reason}"},
                    },
                )
                return

        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        response_status = 500

        async def capture_send(message: Message) -> None:
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = int(message["status"])
            await send(message)

        token_ctx = ACTIVE_PRINCIPAL.set(principal)
        try:
            await self.app(scope, replay_receive, capture_send)
        finally:
            ACTIVE_PRINCIPAL.reset(token_ctx)
            duration_ms = (time.perf_counter() - start) * 1000.0
            outcome = "allowed" if response_status < 400 else "error"
            self.audit_logger.log_event(
                request_id=request_id,
                principal=principal.subject,
                scopes=list(principal.scopes),
                http_method=http_method,
                path=path,
                mcp_method=mcp_method,
                tool_name=primary_tool,
                target=primary_target,
                status_code=response_status,
                outcome=outcome,
                duration_ms=duration_ms,
            )
