"""Strict Pydantic v2 schemas for read-only MCP platform tools."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from mcp_platform_server.config import DEFAULT_BLOCKED_NAMESPACES

_K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_LABEL_SELECTOR_RE = re.compile(r"^[A-Za-z0-9_.,=/!\s-]*$")
_SECRET_KEYWORD_RE = re.compile(r"\bsecrets?\b", re.IGNORECASE)


def validate_safe_namespace(
    namespace: str, blocked: frozenset[str] = DEFAULT_BLOCKED_NAMESPACES
) -> str:
    """Validate DNS-label format and enforce blocked system namespaces."""
    ns = namespace.strip().lower()
    if not ns or len(ns) > 63 or not _K8S_NAME_RE.match(ns):
        raise ValueError(
            "namespace must be a valid Kubernetes DNS label (lowercase alphanumeric and '-')"
        )
    if ns in blocked or ns.startswith("kube-"):
        raise PermissionError(f"Access to restricted system namespace '{ns}' is blocked by policy")
    if _SECRET_KEYWORD_RE.search(ns):
        raise PermissionError("Secret-targeted queries are prohibited")
    return ns


class GetPodDiagnosticsInput(BaseModel):
    """Input schema for get_pod_diagnostics."""

    namespace: str = Field(
        ..., min_length=1, max_length=63, description="Target Kubernetes namespace"
    )
    label_selector: str = Field(
        default="",
        max_length=256,
        description="Optional Kubernetes label selector (e.g. 'app=payments-api')",
    )

    @field_validator("namespace")
    @classmethod
    def check_namespace(cls, value: str) -> str:
        return validate_safe_namespace(value)

    @field_validator("label_selector")
    @classmethod
    def check_selector(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        if not _LABEL_SELECTOR_RE.match(cleaned):
            raise ValueError("label_selector contains unsupported characters")
        if _SECRET_KEYWORD_RE.search(cleaned):
            raise PermissionError("Secret-related label selectors are prohibited")
        return cleaned


class ContainerDiagnostic(BaseModel):
    """Container runtime status and resource allocation summary."""

    name: str
    ready: bool
    restart_count: int = Field(ge=0)
    state: Literal["running", "waiting", "terminated", "unknown"]
    reason: str | None = None
    last_terminated_reason: str | None = None
    cpu_request_cores: float = Field(ge=0.0)
    memory_request_mib: float = Field(ge=0.0)
    cpu_limit_cores: float | None = Field(default=None, ge=0.0)
    memory_limit_mib: float | None = Field(default=None, ge=0.0)


class PodEventSummary(BaseModel):
    """Sanitized recent Kubernetes event for a pod or namespace."""

    type: str
    reason: str
    involved_pod: str | None = None
    count: int = Field(default=1, ge=0)
    message: str


class PodDiagnostic(BaseModel):
    """Diagnostic snapshot for a single Kubernetes Pod."""

    name: str
    namespace: str
    phase: str
    node_name: str | None = None
    pod_ip: str | None = None
    containers: list[ContainerDiagnostic]


class GetPodDiagnosticsResult(BaseModel):
    """Structured output returned by get_pod_diagnostics."""

    namespace: str
    label_selector: str
    pod_count: int = Field(ge=0)
    unhealthy_pod_count: int = Field(ge=0)
    pods: list[PodDiagnostic]
    warning_events: list[PodEventSummary]
    security_notice: str = "Read-only diagnostics; system namespaces and Secrets are blocked."


class QuerySloBurnRateInput(BaseModel):
    """Input schema for query_slo_burn_rate."""

    service: str = Field(..., min_length=1, max_length=63, description="Target service label slug")
    window: Literal["5m", "1h", "6h", "24h"] = Field(
        default="1h",
        description="Lookback PromQL rate window",
    )

    @field_validator("service")
    @classmethod
    def check_service(cls, value: str) -> str:
        svc = value.strip().lower()
        if not _K8S_NAME_RE.match(svc):
            raise ValueError("service must match ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
        return svc


class QuerySloBurnRateResult(BaseModel):
    """Structured output returned by query_slo_burn_rate."""

    service: str
    window: str
    slo_target: float = Field(gt=0.0, le=1.0)
    total_rps: float = Field(ge=0.0)
    error_rate_5xx: float = Field(ge=0.0, le=1.0)
    p99_latency_ms: float | None = Field(default=None, ge=0.0)
    error_budget_burn_rate: float = Field(ge=0.0)
    remaining_error_budget_pct: float
    status: Literal["healthy", "warning", "critical", "no_data"]
    warnings: list[str] = Field(default_factory=list)


class AnalyzeNamespaceWasteInput(BaseModel):
    """Input schema for analyze_namespace_waste."""

    namespace: str = Field(
        ..., min_length=1, max_length=63, description="Target Kubernetes namespace"
    )

    @field_validator("namespace")
    @classmethod
    def check_namespace(cls, value: str) -> str:
        return validate_safe_namespace(value)


class ContainerWasteItem(BaseModel):
    """FinOps comparison of requested vs actual resources for one container."""

    pod_name: str
    container_name: str
    cpu_requested_cores: float = Field(ge=0.0)
    cpu_used_cores: float = Field(ge=0.0)
    cpu_waste_cores: float = Field(ge=0.0)
    memory_requested_mib: float = Field(ge=0.0)
    memory_used_mib: float = Field(ge=0.0)
    memory_waste_mib: float = Field(ge=0.0)
    estimated_monthly_waste_usd: float = Field(ge=0.0)
    recommendation: str


class AnalyzeNamespaceWasteResult(BaseModel):
    """Structured FinOps waste analysis returned by analyze_namespace_waste."""

    namespace: str
    pods_analyzed: int = Field(ge=0)
    total_cpu_requested_cores: float = Field(ge=0.0)
    total_cpu_used_cores: float = Field(ge=0.0)
    cpu_waste_pct: float = Field(ge=0.0, le=100.0)
    total_memory_requested_mib: float = Field(ge=0.0)
    total_memory_used_mib: float = Field(ge=0.0)
    memory_waste_pct: float = Field(ge=0.0, le=100.0)
    estimated_monthly_waste_usd: float = Field(ge=0.0)
    top_wasteful_containers: list[ContainerWasteItem]
    recommendations: list[str]
