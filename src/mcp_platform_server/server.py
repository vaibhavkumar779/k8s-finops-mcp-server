"""MCP v2 Streamable HTTP platform server with scoped read-only tools."""

from __future__ import annotations

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

from mcp_platform_server.audit import AuditLogger
from mcp_platform_server.auth import (
    AuthAndAuditMiddleware,
    Principal,
    SlidingWindowRateLimiter,
    TokenRegistry,
    require_active_scope,
)
from mcp_platform_server.clients.k8s_client import ReadOnlyK8sClient
from mcp_platform_server.clients.prom_client import PrometheusClient
from mcp_platform_server.config import Settings
from mcp_platform_server.schemas import (
    AnalyzeNamespaceWasteInput,
    AnalyzeNamespaceWasteResult,
    ContainerWasteItem,
    GetPodDiagnosticsInput,
    GetPodDiagnosticsResult,
    QuerySloBurnRateInput,
    QuerySloBurnRateResult,
)

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

_HOURS_PER_MONTH = 730.0


def create_mcp_server(
    *,
    settings: Settings | None = None,
    k8s_client: ReadOnlyK8sClient | None = None,
    prom_client: PrometheusClient | None = None,
) -> MCPServer:
    """Create and configure the MCPServer with 3 scoped read-only platform tools."""
    cfg = settings or Settings.from_env()
    k8s = k8s_client or ReadOnlyK8sClient(blocked_namespaces=cfg.blocked_namespaces)
    prom = prom_client or PrometheusClient(
        base_url=cfg.prometheus_url,
        timeout_seconds=cfg.prometheus_timeout_seconds,
    )

    mcp = MCPServer(
        name="ai-platform-mcp-server",
        title="AI Platform Control Plane MCP Server",
        description="Read-only Kubernetes, Prometheus SLO, and FinOps diagnostic tools.",
        version="0.1.0",
    )

    # Alias http_app to streamable_http_app for ergonomic v2 access.
    mcp.http_app = mcp.streamable_http_app  # type: ignore[attr-defined]

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "ai-platform-mcp-server"})

    @mcp.tool(
        name="get_pod_diagnostics",
        description=(
            "Inspect pod phases, container restart/termination reasons, resource requests, "
            "and recent Warning events in a namespace. Blocks system namespaces and all Secrets."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    async def get_pod_diagnostics(
        namespace: str,
        label_selector: str = "",
    ) -> GetPodDiagnosticsResult:
        try:
            require_active_scope("read:k8s")
            validated = GetPodDiagnosticsInput(namespace=namespace, label_selector=label_selector)
            pods, warning_events = k8s.get_pod_diagnostics(
                namespace=validated.namespace,
                label_selector=validated.label_selector,
            )
        except (PermissionError, ValueError) as exc:
            raise ToolError(str(exc)) from exc
        unhealthy = sum(
            1
            for pod in pods
            if pod.phase not in {"Running", "Succeeded"}
            or any(not c.ready or c.restart_count > 0 for c in pod.containers)
        )
        return GetPodDiagnosticsResult(
            namespace=validated.namespace,
            label_selector=validated.label_selector,
            pod_count=len(pods),
            unhealthy_pod_count=unhealthy,
            pods=pods,
            warning_events=warning_events,
        )

    @mcp.tool(
        name="query_slo_burn_rate",
        description=(
            "Query Prometheus for a service's 5xx error rate, p99 latency (ms), "
            "and error-budget burn rate over a 5m, 1h, 6h, or 24h window."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    async def query_slo_burn_rate(
        service: str,
        window: str = "1h",
    ) -> QuerySloBurnRateResult:
        try:
            require_active_scope("read:metrics")
            validated = QuerySloBurnRateInput(service=service, window=window)  # type: ignore[arg-type]
        except (PermissionError, ValueError) as exc:
            raise ToolError(str(exc)) from exc
        metrics = await prom.get_service_slo_metrics(
            service=validated.service,
            window=validated.window,
        )

        error_budget = max(1.0 - cfg.slo_target_availability, 1e-6)
        warnings: list[str] = []

        if not metrics.has_data:
            return QuerySloBurnRateResult(
                service=validated.service,
                window=validated.window,
                slo_target=cfg.slo_target_availability,
                total_rps=0.0,
                error_rate_5xx=0.0,
                p99_latency_ms=metrics.p99_latency_ms,
                error_budget_burn_rate=0.0,
                remaining_error_budget_pct=100.0,
                status="no_data",
                warnings=["No http_requests_total samples found for service in window."],
            )

        burn_rate = round(metrics.error_rate_5xx / error_budget, 2)
        remaining_budget_pct = round(
            max(0.0, (1.0 - (metrics.error_rate_5xx / error_budget)) * 100.0), 2
        )

        status: str = "healthy"
        if burn_rate >= 14.4:
            status = "critical"
            warnings.append("Fast error-budget burn (>=14.4x): page on-call SRE.")
        elif burn_rate >= 2.0:
            status = "warning"
            warnings.append("Elevated error-budget burn (>=2.0x): investigate recent deploy.")

        if metrics.p99_latency_ms is not None and metrics.p99_latency_ms > cfg.slo_p99_threshold_ms:
            if status == "healthy":
                status = "warning"
            warnings.append(
                f"p99 latency {metrics.p99_latency_ms}ms exceeds "
                f"threshold {cfg.slo_p99_threshold_ms}ms."
            )

        return QuerySloBurnRateResult(
            service=validated.service,
            window=validated.window,
            slo_target=cfg.slo_target_availability,
            total_rps=metrics.total_rps,
            error_rate_5xx=metrics.error_rate_5xx,
            p99_latency_ms=metrics.p99_latency_ms,
            error_budget_burn_rate=burn_rate,
            remaining_error_budget_pct=remaining_budget_pct,
            status=status,  # type: ignore[arg-type]
            warnings=warnings,
        )

    @mcp.tool(
        name="analyze_namespace_waste",
        description=(
            "Compare Kubernetes container CPU/memory requests against actual Prometheus usage "
            "to quantify FinOps idle capacity and right-sizing recommendations."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    async def analyze_namespace_waste(namespace: str) -> AnalyzeNamespaceWasteResult:
        try:
            require_active_scope("read:finops")
            validated = AnalyzeNamespaceWasteInput(namespace=namespace)
            pods_analyzed, container_specs = k8s.get_namespace_container_requests(
                validated.namespace
            )
        except (PermissionError, ValueError) as exc:
            raise ToolError(str(exc)) from exc
        usage = await prom.get_namespace_usage(validated.namespace)

        total_cpu_req = 0.0
        total_cpu_used = 0.0
        total_mem_req = 0.0
        total_mem_used = 0.0
        waste_items: list[ContainerWasteItem] = []

        for spec in container_specs:
            key = (spec.pod_name, spec.container_name)
            cpu_used = usage.cpu_cores_by_container.get(key, 0.0)
            mem_used = usage.memory_mib_by_container.get(key, 0.0)

            cpu_waste = max(0.0, spec.cpu_request_cores - cpu_used)
            mem_waste = max(0.0, spec.memory_request_mib - mem_used)

            monthly_waste_usd = round(
                (
                    cpu_waste * cfg.cpu_hourly_cost_usd
                    + (mem_waste / 1024.0) * cfg.memory_gib_hourly_cost_usd
                )
                * _HOURS_PER_MONTH,
                2,
            )

            total_cpu_req += spec.cpu_request_cores
            total_cpu_used += cpu_used
            total_mem_req += spec.memory_request_mib
            total_mem_used += mem_used

            rec_parts: list[str] = []
            if spec.cpu_request_cores > 0 and cpu_used < spec.cpu_request_cores * 0.35:
                target_cpu_m = max(50, int(round((cpu_used / 0.65) * 1000)))
                rec_parts.append(f"Right-size CPU request to ~{target_cpu_m}m (65% target util)")
            if spec.memory_request_mib > 0 and mem_used < spec.memory_request_mib * 0.40:
                target_mem_mib = max(64, int(round(mem_used / 0.70)))
                rec_parts.append(
                    f"Right-size memory request to ~{target_mem_mib}Mi (70% target util)"
                )
            if not rec_parts:
                rec_parts.append("Requests aligned within target headroom.")

            waste_items.append(
                ContainerWasteItem(
                    pod_name=spec.pod_name,
                    container_name=spec.container_name,
                    cpu_requested_cores=round(spec.cpu_request_cores, 4),
                    cpu_used_cores=round(cpu_used, 4),
                    cpu_waste_cores=round(cpu_waste, 4),
                    memory_requested_mib=round(spec.memory_request_mib, 2),
                    memory_used_mib=round(mem_used, 2),
                    memory_waste_mib=round(mem_waste, 2),
                    estimated_monthly_waste_usd=monthly_waste_usd,
                    recommendation="; ".join(rec_parts),
                )
            )

        waste_items.sort(key=lambda item: item.estimated_monthly_waste_usd, reverse=True)
        cpu_waste_pct = (
            round(max(0.0, (total_cpu_req - total_cpu_used) / total_cpu_req * 100.0), 2)
            if total_cpu_req > 0
            else 0.0
        )
        mem_waste_pct = (
            round(max(0.0, (total_mem_req - total_mem_used) / total_mem_req * 100.0), 2)
            if total_mem_req > 0
            else 0.0
        )
        total_monthly_waste = round(
            sum(item.estimated_monthly_waste_usd for item in waste_items), 2
        )

        recommendations: list[str] = []
        if cpu_waste_pct >= 50.0 or mem_waste_pct >= 50.0:
            recommendations.append(
                "Namespace has >=50% slack capacity; apply VPA/right-sizing "
                "before scaling node pools."
            )
        if not recommendations:
            recommendations.append("Resource requests are reasonably utilized.")

        return AnalyzeNamespaceWasteResult(
            namespace=validated.namespace,
            pods_analyzed=pods_analyzed,
            total_cpu_requested_cores=round(total_cpu_req, 4),
            total_cpu_used_cores=round(total_cpu_used, 4),
            cpu_waste_pct=cpu_waste_pct,
            total_memory_requested_mib=round(total_mem_req, 2),
            total_memory_used_mib=round(total_mem_used, 2),
            memory_waste_pct=mem_waste_pct,
            estimated_monthly_waste_usd=total_monthly_waste,
            top_wasteful_containers=waste_items[:10],
            recommendations=recommendations,
        )

    return mcp


def create_http_app(
    *,
    settings: Settings | None = None,
    k8s_client: ReadOnlyK8sClient | None = None,
    prom_client: PrometheusClient | None = None,
    token_registry: TokenRegistry | None = None,
    audit_logger: AuditLogger | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> ASGIApp:
    """Wrap the MCP Streamable HTTP endpoint with Bearer auth, rate limits, RBAC, and audit."""
    cfg = settings or Settings.from_env()
    registry = token_registry or TokenRegistry.from_config_dict(cfg.parse_token_config())
    limiter = rate_limiter
    if limiter is None and cfg.rate_limit_requests > 0:
        limiter = SlidingWindowRateLimiter(
            max_requests=cfg.rate_limit_requests,
            window_seconds=cfg.rate_limit_window_seconds,
        )
    mcp = create_mcp_server(settings=cfg, k8s_client=k8s_client, prom_client=prom_client)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(cfg.allowed_hosts),
    )
    starlette_app = mcp.http_app(
        stateless_http=True,
        json_response=True,
        transport_security=transport_security,
    )
    return AuthAndAuditMiddleware(
        app=starlette_app,
        token_registry=registry,
        audit_logger=audit_logger,
        rate_limiter=limiter,
    )


def build_default_dev_registry() -> TokenRegistry:
    """Helper only for explicit local dev invocation when MCP_AUTH_TOKENS_JSON is unset."""
    return TokenRegistry(
        {
            "dev-local-read-all": Principal(
                subject="local-dev-sre",
                scopes=frozenset({"read:k8s", "read:metrics", "read:finops"}),
                team="platform-dev",
            )
        }
    )


def main() -> None:
    """CLI entrypoint to run the Streamable HTTP MCP server via uvicorn."""
    cfg = Settings.from_env()
    registry = TokenRegistry.from_config_dict(cfg.parse_token_config())
    app = create_http_app(settings=cfg, token_registry=registry)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")
