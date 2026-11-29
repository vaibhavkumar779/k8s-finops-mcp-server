"""Unit tests for Prometheus SLO burn-rate and FinOps namespace waste tools."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from mcp_platform_server.clients.k8s_client import ReadOnlyK8sClient
from mcp_platform_server.clients.prom_client import PrometheusQueryError
from mcp_platform_server.config import Settings
from mcp_platform_server.schemas import QuerySloBurnRateInput
from mcp_platform_server.server import create_mcp_server
from tests.conftest import make_mock_prom_client


def test_promql_injection_rejected_by_schema() -> None:
    with pytest.raises(ValidationError):
        QuerySloBurnRateInput(service='payments"} or up==1 #', window="1h")

    with pytest.raises(ValidationError):
        QuerySloBurnRateInput(service="payments", window="99d")  # type: ignore[arg-type]


async def test_query_slo_burn_rate_warning_and_critical(
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    test_settings: Settings,
) -> None:
    mcp = create_mcp_server(
        settings=test_settings,
        k8s_client=k8s_client,
        prom_client=prom_client,  # type: ignore[arg-type]
    )
    tool = next(t for t in await mcp.list_tools() if t.name == "query_slo_burn_rate")
    assert tool.annotations is not None
    assert tool.annotations.read_only_hint is True

    result = await mcp.call_tool("query_slo_burn_rate", {"service": "payments", "window": "1h"})
    structured = result.structured_content
    assert structured is not None
    assert structured["status"] == "warning"
    assert structured["error_rate_5xx"] == 0.005
    assert structured["error_budget_burn_rate"] == 5.0
    assert structured["p99_latency_ms"] == 245.5


async def test_query_slo_burn_rate_critical_fast_burn(
    k8s_client: ReadOnlyK8sClient,
    test_settings: Settings,
) -> None:
    def _critical_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("query", "")
        if 'status=~"5.."' in q:
            return httpx.Response(
                200,
                json={"status": "success", "data": {"result": [{"value": [1, "0.2"]}]}},
            )
        if "http_requests_total" in q:
            return httpx.Response(
                200,
                json={"status": "success", "data": {"result": [{"value": [1, "10.0"]}]}},
            )
        return httpx.Response(
            200,
            json={"status": "success", "data": {"result": [{"value": [1, "450.0"]}]}},
        )

    mcp = create_mcp_server(
        settings=test_settings,
        k8s_client=k8s_client,
        prom_client=make_mock_prom_client(_critical_handler),
    )
    result = await mcp.call_tool("query_slo_burn_rate", {"service": "checkout", "window": "5m"})
    data = result.structured_content
    assert data is not None
    assert data["status"] == "critical"
    assert data["error_budget_burn_rate"] == 20.0
    assert len(data["warnings"]) == 2


async def test_query_slo_burn_rate_no_data_and_error(
    k8s_client: ReadOnlyK8sClient,
    test_settings: Settings,
) -> None:
    empty_prom = make_mock_prom_client(
        lambda _req: httpx.Response(200, json={"status": "success", "data": {"result": []}})
    )
    mcp = create_mcp_server(settings=test_settings, k8s_client=k8s_client, prom_client=empty_prom)
    res = await mcp.call_tool("query_slo_burn_rate", {"service": "unknown-svc", "window": "1h"})
    assert res.structured_content is not None
    assert res.structured_content["status"] == "no_data"

    failing_prom = make_mock_prom_client(lambda _req: httpx.Response(503, text="unavailable"))
    with pytest.raises(PrometheusQueryError):
        await failing_prom.query_instant("up")


async def test_analyze_namespace_waste_math_and_blocklist(
    k8s_client: ReadOnlyK8sClient,
    prom_client: object,
    test_settings: Settings,
) -> None:
    mcp = create_mcp_server(
        settings=test_settings,
        k8s_client=k8s_client,
        prom_client=prom_client,  # type: ignore[arg-type]
    )
    res = await mcp.call_tool("analyze_namespace_waste", {"namespace": "payments"})
    data = res.structured_content
    assert data is not None
    assert data["namespace"] == "payments"
    assert data["pods_analyzed"] == 2
    assert data["total_cpu_requested_cores"] == 1.5
    assert data["total_cpu_used_cores"] == 0.4
    assert data["cpu_waste_pct"] == 73.33
    assert data["total_memory_requested_mib"] == 1536.0
    assert data["total_memory_used_mib"] == 512.0
    assert data["memory_waste_pct"] == 66.67
    assert data["estimated_monthly_waste_usd"] > 0
    assert data["top_wasteful_containers"][0]["pod_name"] == "payments-api-7f9b-abc12"
