"""Async Prometheus HTTP API client for SLO burn-rate and FinOps usage queries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


class PrometheusQueryError(RuntimeError):
    """Raised when Prometheus HTTP API fails or returns an error status."""


@dataclass(frozen=True)
class ServiceSloMetrics:
    """Raw Prometheus SLI metrics for a service over a lookback window."""

    total_rps: float
    error_rate_5xx: float
    p99_latency_ms: float | None
    has_data: bool


@dataclass(frozen=True)
class ContainerUsageMetrics:
    """Actual CPU and working-set memory usage keyed by (pod_name, container_name)."""

    cpu_cores_by_container: dict[tuple[str, str], float]
    memory_mib_by_container: dict[tuple[str, str], float]


def _extract_scalar_or_single_value(result: list[dict[str, Any]]) -> float | None:
    if not result:
        return None
    raw_value = result[0].get("value")
    if not isinstance(raw_value, list) or len(raw_value) < 2:
        return None
    try:
        parsed = float(raw_value[1])
    except (TypeError, ValueError):
        return None
    if parsed != parsed:  # NaN check
        return None
    return parsed


class PrometheusClient:
    """Async wrapper over Prometheus `/api/v1/query`."""

    def __init__(
        self,
        base_url: str = "http://localhost:9090",
        timeout_seconds: float = 5.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._injected_client = http_client

    async def query_instant(self, promql: str) -> list[dict[str, Any]]:
        """Execute an instant PromQL query against `/api/v1/query`."""
        if self._injected_client is not None:
            response = await self._injected_client.get(
                f"{self._base_url}/api/v1/query",
                params={"query": promql},
                timeout=self._timeout,
            )
        else:
            async with httpx.AsyncClient(base_url=self._base_url, timeout=self._timeout) as client:
                response = await client.get("/api/v1/query", params={"query": promql})

        if response.status_code >= 400:
            raise PrometheusQueryError(f"Prometheus returned HTTP {response.status_code} for query")

        payload = response.json()
        if payload.get("status") != "success":
            err = payload.get("error", "unknown Prometheus error")
            raise PrometheusQueryError(f"Prometheus query failed: {err}")

        data = payload.get("data") or {}
        result = data.get("result") or []
        return list(result)

    async def get_service_slo_metrics(self, service: str, window: str) -> ServiceSloMetrics:
        """Query total RPS, 5xx error ratio, and p99 latency for a service."""
        total_rps_q = f'sum(rate(http_requests_total{{service="{service}"}}[{window}]))'
        err_rps_q = f'sum(rate(http_requests_total{{service="{service}",status=~"5.."}}[{window}]))'
        p99_q = (
            "histogram_quantile(0.99, sum by (le) "
            f'(rate(http_request_duration_seconds_bucket{{service="{service}"}}[{window}]))) * 1000'
        )

        total_res = await self.query_instant(total_rps_q)
        err_res = await self.query_instant(err_rps_q)
        p99_res = await self.query_instant(p99_q)

        total_rps = _extract_scalar_or_single_value(total_res)
        err_rps = _extract_scalar_or_single_value(err_res) or 0.0
        p99_ms = _extract_scalar_or_single_value(p99_res)

        if total_rps is None or total_rps <= 0.0:
            return ServiceSloMetrics(
                total_rps=0.0,
                error_rate_5xx=0.0,
                p99_latency_ms=round(p99_ms, 2) if p99_ms is not None else None,
                has_data=False,
            )

        error_rate = min(max(err_rps / total_rps, 0.0), 1.0)
        return ServiceSloMetrics(
            total_rps=round(total_rps, 4),
            error_rate_5xx=round(error_rate, 6),
            p99_latency_ms=round(p99_ms, 2) if p99_ms is not None else None,
            has_data=True,
        )

    async def get_namespace_usage(self, namespace: str) -> ContainerUsageMetrics:
        """Query per-container CPU cores and working-set memory in a namespace."""
        cpu_q = (
            "sum by (pod, container) "
            f'(rate(container_cpu_usage_seconds_total{{namespace="{namespace}",'
            'container!="",container!="POD"}[1h]))'
        )
        mem_q = (
            "avg by (pod, container) "
            f'(container_memory_working_set_bytes{{namespace="{namespace}",'
            'container!="",container!="POD"}})'
        )

        cpu_rows = await self.query_instant(cpu_q)
        mem_rows = await self.query_instant(mem_q)

        cpu_map: dict[tuple[str, str], float] = {}
        for row in cpu_rows:
            metric = row.get("metric") or {}
            pod = str(metric.get("pod", ""))
            container = str(metric.get("container", ""))
            val = _extract_scalar_or_single_value([row])
            if pod and container and val is not None:
                cpu_map[(pod, container)] = round(val, 6)

        mem_map: dict[tuple[str, str], float] = {}
        for row in mem_rows:
            metric = row.get("metric") or {}
            pod = str(metric.get("pod", ""))
            container = str(metric.get("container", ""))
            val = _extract_scalar_or_single_value([row])
            if pod and container and val is not None:
                mem_map[(pod, container)] = round(val / (1024.0 * 1024.0), 4)

        return ContainerUsageMetrics(
            cpu_cores_by_container=cpu_map,
            memory_mib_by_container=mem_map,
        )
