"""Tests for Bearer token authentication, tool-level RBAC scopes, and JSON audit logging."""

from __future__ import annotations

from starlette.testclient import TestClient

from mcp_platform_server.audit import AuditLogger
from mcp_platform_server.auth import SlidingWindowRateLimiter, TokenRegistry
from mcp_platform_server.clients.k8s_client import ReadOnlyK8sClient
from mcp_platform_server.config import Settings
from mcp_platform_server.server import create_http_app
from tests.conftest import ListLogHandler


def _build_client(
    test_settings: Settings,
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_logger: AuditLogger,
) -> TestClient:
    app = create_http_app(
        settings=test_settings,
        k8s_client=k8s_client,
        prom_client=prom_client,  # type: ignore[arg-type]
        token_registry=token_registry,
        audit_logger=audit_logger,
    )
    return TestClient(app)


def _mcp_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def test_healthz_is_public(
    test_settings: Settings,
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_capture: tuple[AuditLogger, ListLogHandler],
) -> None:
    audit_logger, _handler = audit_capture
    with _build_client(
        test_settings, k8s_client, prom_client, token_registry, audit_logger
    ) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


def test_missing_or_invalid_bearer_returns_401_and_audits(
    test_settings: Settings,
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_capture: tuple[AuditLogger, ListLogHandler],
) -> None:
    audit_logger, handler = audit_capture
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    with _build_client(
        test_settings, k8s_client, prom_client, token_registry, audit_logger
    ) as client:
        r1 = client.post("/mcp", json=payload, headers=_mcp_headers())
        assert r1.status_code == 401
        assert r1.headers.get("www-authenticate") == "Bearer"

        r2 = client.post("/mcp", json=payload, headers=_mcp_headers("invalid-token-xyz"))
        assert r2.status_code == 401

    assert len(handler.records) == 2
    assert all(rec["outcome"] == "unauthenticated" for rec in handler.records)
    assert all("invalid-token-xyz" not in str(rec) for rec in handler.records)


def test_tool_scope_enforcement_returns_403_without_required_scope(
    test_settings: Settings,
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_capture: tuple[AuditLogger, ListLogHandler],
) -> None:
    audit_logger, handler = audit_capture

    with _build_client(
        test_settings, k8s_client, prom_client, token_registry, audit_logger
    ) as client:
        # tok-metrics-only has read:metrics, NOT read:k8s or read:finops
        k8s_call = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "get_pod_diagnostics", "arguments": {"namespace": "payments"}},
        }
        r_k8s = client.post("/mcp", json=k8s_call, headers=_mcp_headers("tok-metrics-only"))
        assert r_k8s.status_code == 403
        assert "read:k8s" in r_k8s.json()["error"]["message"]

        finops_call = {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "analyze_namespace_waste", "arguments": {"namespace": "payments"}},
        }
        r_finops = client.post("/mcp", json=finops_call, headers=_mcp_headers("tok-metrics-only"))
        assert r_finops.status_code == 403
        assert "read:finops" in r_finops.json()["error"]["message"]

        # tok-finops-only lacks read:metrics
        slo_call = {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "query_slo_burn_rate", "arguments": {"service": "payments"}},
        }
        r_slo = client.post("/mcp", json=slo_call, headers=_mcp_headers("tok-finops-only"))
        assert r_slo.status_code == 403
        assert "read:metrics" in r_slo.json()["error"]["message"]

    assert len(handler.records) == 3
    assert handler.records[0]["outcome"] == "forbidden"
    assert handler.records[0]["principal"] == "slo-dashboard-bot"
    assert handler.records[0]["tool_name"] == "get_pod_diagnostics"
    assert handler.records[0]["target"] == "namespace:payments"
    assert "tok-metrics-only" not in str(handler.records)


def test_sliding_window_rate_limiter_resets_after_window() -> None:
    now = 100.0
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0, clock=lambda: now)

    assert limiter.allow("principal:alice").allowed is True
    assert limiter.allow("principal:alice").remaining == 0
    blocked = limiter.allow("principal:alice")
    assert blocked.allowed is False
    assert blocked.retry_after_seconds == 10

    now = 110.1
    recovered = limiter.allow("principal:alice")
    assert recovered.allowed is True
    assert recovered.remaining == 1


def test_http_rate_limit_per_principal_and_unauthenticated_ip(
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_capture: tuple[AuditLogger, ListLogHandler],
) -> None:
    audit_logger, handler = audit_capture
    limited_settings = Settings(
        prometheus_url="http://prometheus.test",
        rate_limit_requests=2,
        rate_limit_window_seconds=60.0,
    )
    list_payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    with _build_client(
        limited_settings, k8s_client, prom_client, token_registry, audit_logger
    ) as client:
        sre_headers = _mcp_headers("tok-sre-all")
        assert client.post("/mcp", json=list_payload, headers=sre_headers).status_code == 200
        assert client.post("/mcp", json=list_payload, headers=sre_headers).status_code == 200

        r3 = client.post("/mcp", json=list_payload, headers=sre_headers)
        assert r3.status_code == 429
        assert r3.json()["error"] == "rate_limit_exceeded"
        assert int(r3.headers["retry-after"]) >= 1
        assert r3.headers["x-ratelimit-limit"] == "2"
        assert r3.headers["x-ratelimit-remaining"] == "0"

        # Separate principal has an independent quota
        metrics_headers = _mcp_headers("tok-metrics-only")
        assert client.post("/mcp", json=list_payload, headers=metrics_headers).status_code == 200

        # Health endpoint remains public and unthrottled
        assert client.get("/healthz").status_code == 200

        # Unauthenticated requests are also throttled per client IP
        assert client.post("/mcp", json=list_payload, headers=_mcp_headers()).status_code == 401
        assert client.post("/mcp", json=list_payload, headers=_mcp_headers()).status_code == 401
        assert client.post("/mcp", json=list_payload, headers=_mcp_headers()).status_code == 429

    rate_limited_events = [rec for rec in handler.records if rec["outcome"] == "rate_limited"]
    assert len(rate_limited_events) == 2
    assert rate_limited_events[0]["principal"] == "sre-oncall-agent"
    assert rate_limited_events[0]["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert rate_limited_events[1]["principal"] == "anonymous"
