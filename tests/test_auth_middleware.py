"""Tests for Bearer token authentication, tool-level RBAC scopes, and JSON audit logging."""

from __future__ import annotations

from starlette.testclient import TestClient

from mcp_platform_server.audit import AuditLogger
from mcp_platform_server.auth import TokenRegistry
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
