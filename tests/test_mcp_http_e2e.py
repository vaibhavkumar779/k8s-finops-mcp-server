"""End-to-end Streamable HTTP MCP protocol tests through Starlette TestClient."""

from __future__ import annotations

from starlette.testclient import TestClient

from mcp_platform_server.audit import AuditLogger
from mcp_platform_server.auth import TokenRegistry
from mcp_platform_server.clients.k8s_client import ReadOnlyK8sClient
from mcp_platform_server.config import Settings
from mcp_platform_server.server import create_http_app
from tests.conftest import ListLogHandler


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }


def test_streamable_http_initialize_list_and_call_all_three_tools(
    test_settings: Settings,
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    token_registry: TokenRegistry,
    audit_capture: tuple[AuditLogger, ListLogHandler],
) -> None:
    audit_logger, handler = audit_capture
    app = create_http_app(
        settings=test_settings,
        k8s_client=k8s_client,
        prom_client=prom_client,  # type: ignore[arg-type]
        token_registry=token_registry,
        audit_logger=audit_logger,
    )

    with TestClient(app) as client:
        init_resp = client.post(
            "/mcp",
            headers=_headers("tok-sre-all"),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-mcp-client", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        init_json = init_resp.json()
        assert init_json["result"]["serverInfo"]["name"] == "ai-platform-mcp-server"

        list_resp = client.post(
            "/mcp",
            headers=_headers("tok-sre-all"),
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tool_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
        assert tool_names == {
            "get_pod_diagnostics",
            "query_slo_burn_rate",
            "analyze_namespace_waste",
        }

        diag_resp = client.post(
            "/mcp",
            headers=_headers("tok-sre-all"),
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_pod_diagnostics", "arguments": {"namespace": "payments"}},
            },
        )
        assert diag_resp.status_code == 200
        diag_result = diag_resp.json()["result"]
        assert diag_result["isError"] is False
        assert diag_result["structuredContent"]["pod_count"] == 2
        assert diag_result["structuredContent"]["unhealthy_pod_count"] == 1

        slo_resp = client.post(
            "/mcp",
            headers=_headers("tok-metrics-only"),
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "query_slo_burn_rate",
                    "arguments": {"service": "payments", "window": "1h"},
                },
            },
        )
        assert slo_resp.status_code == 200
        slo_result = slo_resp.json()["result"]
        assert slo_result["isError"] is False
        assert slo_result["structuredContent"]["status"] == "warning"

        finops_resp = client.post(
            "/mcp",
            headers=_headers("tok-finops-only"),
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "analyze_namespace_waste",
                    "arguments": {"namespace": "payments"},
                },
            },
        )
        assert finops_resp.status_code == 200
        finops_result = finops_resp.json()["result"]
        assert finops_result["isError"] is False
        assert finops_result["structuredContent"]["cpu_waste_pct"] == 73.33

        # Blocked namespace through live HTTP MCP call returns MCP tool error (isError=True)
        blocked_resp = client.post(
            "/mcp",
            headers=_headers("tok-sre-all"),
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "get_pod_diagnostics",
                    "arguments": {"namespace": "kube-system"},
                },
            },
        )
        assert blocked_resp.status_code == 200
        assert blocked_resp.json()["result"]["isError"] is True

    assert len(handler.records) == 6
    assert handler.records[2]["tool_name"] == "get_pod_diagnostics"
    assert handler.records[2]["outcome"] == "allowed"
    assert handler.records[3]["principal"] == "slo-dashboard-bot"
    assert handler.records[4]["principal"] == "finops-reporter"
