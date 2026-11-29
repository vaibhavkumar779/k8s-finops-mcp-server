"""Shared pytest fixtures mocking Kubernetes CoreV1Api, Prometheus, and JSON audit logs."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from mcp_platform_server.audit import AuditLogger
from mcp_platform_server.auth import Principal, TokenRegistry
from mcp_platform_server.clients.k8s_client import ReadOnlyK8sClient
from mcp_platform_server.clients.prom_client import PrometheusClient
from mcp_platform_server.config import Settings


class FakeCoreV1Api:
    """In-memory mock of kubernetes.client.CoreV1Api with zero Secret methods."""

    def __init__(self, pods: list[Any] | None = None, events: list[Any] | None = None) -> None:
        self.pods = pods if pods is not None else self._default_pods()
        self.events = events if events is not None else self._default_events()
        self.calls: list[tuple[str, dict[str, Any]]] = []

    @staticmethod
    def _default_pods() -> list[Any]:
        return [
            SimpleNamespace(
                metadata=SimpleNamespace(name="payments-api-7f9b-abc12"),
                spec=SimpleNamespace(
                    node_name="aks-userpool-01",
                    containers=[
                        SimpleNamespace(
                            name="payments-api",
                            resources=SimpleNamespace(
                                requests={"cpu": "1000m", "memory": "1Gi"},
                                limits={"cpu": "2", "memory": "2Gi"},
                            ),
                        )
                    ],
                ),
                status=SimpleNamespace(
                    phase="Running",
                    pod_ip="10.240.1.15",
                    container_statuses=[
                        SimpleNamespace(
                            name="payments-api",
                            ready=False,
                            restart_count=4,
                            state=SimpleNamespace(
                                waiting=SimpleNamespace(reason="CrashLoopBackOff"),
                                running=None,
                                terminated=None,
                            ),
                            last_state=SimpleNamespace(
                                terminated=SimpleNamespace(reason="OOMKilled"),
                            ),
                        )
                    ],
                ),
            ),
            SimpleNamespace(
                metadata=SimpleNamespace(name="payments-worker-5c4d-xyz89"),
                spec=SimpleNamespace(
                    node_name="aks-userpool-02",
                    containers=[
                        SimpleNamespace(
                            name="worker",
                            resources=SimpleNamespace(
                                requests={"cpu": "500m", "memory": "512Mi"},
                                limits={"cpu": "1", "memory": "1Gi"},
                            ),
                        )
                    ],
                ),
                status=SimpleNamespace(
                    phase="Running",
                    pod_ip="10.240.2.22",
                    container_statuses=[
                        SimpleNamespace(
                            name="worker",
                            ready=True,
                            restart_count=0,
                            state=SimpleNamespace(
                                running=SimpleNamespace(started_at="2026-11-28T10:00:00Z"),
                                waiting=None,
                                terminated=None,
                            ),
                            last_state=None,
                        )
                    ],
                ),
            ),
        ]

    @staticmethod
    def _default_events() -> list[Any]:
        return [
            SimpleNamespace(
                type="Warning",
                reason="BackOff",
                count=5,
                involved_object=SimpleNamespace(kind="Pod", name="payments-api-7f9b-abc12"),
                message=(
                    "Back-off restarting failed container; "
                    "auth header Bearer super-secret-jwt-123"
                ),
            ),
            SimpleNamespace(
                type="Warning",
                reason="SecretMountError",
                count=1,
                involved_object=SimpleNamespace(kind="Secret", name="db-credentials"),
                message="Should never be surfaced in pod diagnostics",
            ),
            SimpleNamespace(
                type="Normal",
                reason="Started",
                count=1,
                involved_object=SimpleNamespace(kind="Pod", name="payments-worker-5c4d-xyz89"),
                message="Started container worker",
            ),
        ]

    def list_namespaced_pod(self, namespace: str, label_selector: str | None = None) -> Any:
        self.calls.append(
            ("list_namespaced_pod", {"namespace": namespace, "label_selector": label_selector})
        )
        return SimpleNamespace(items=self.pods)

    def list_namespaced_event(self, namespace: str) -> Any:
        self.calls.append(("list_namespaced_event", {"namespace": namespace}))
        return SimpleNamespace(items=self.events)


class ListLogHandler(logging.Handler):
    """Captures JSON audit lines emitted by AuditLogger for assertions."""

    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, Any]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(json.loads(record.getMessage()))


@pytest.fixture
def audit_capture() -> tuple[AuditLogger, ListLogHandler]:
    handler = ListLogHandler()
    logger = logging.getLogger("test.mcp.audit")
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    return AuditLogger(logger=logger), handler


@pytest.fixture
def fake_k8s_api() -> FakeCoreV1Api:
    return FakeCoreV1Api()


@pytest.fixture
def k8s_client(fake_k8s_api: FakeCoreV1Api) -> ReadOnlyK8sClient:
    return ReadOnlyK8sClient(core_v1_api=fake_k8s_api)


def make_mock_prom_client(handler: Any) -> PrometheusClient:
    async_client = httpx.AsyncClient(
        base_url="http://prometheus.test",
        transport=httpx.MockTransport(handler),
    )
    return PrometheusClient(base_url="http://prometheus.test", http_client=async_client)


@pytest.fixture
def prom_client() -> PrometheusClient:
    def _handler(request: httpx.Request) -> httpx.Response:
        query = request.url.params.get("query", "")
        if 'status=~"5.."' in query:
            # 0.05 err / 10.0 total = 0.5% error rate -> 5x burn rate against 99.9% SLO
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"resultType": "vector", "result": [{"value": [1700000000, "0.05"]}]},
                },
            )
        if "http_requests_total" in query:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"resultType": "vector", "result": [{"value": [1700000000, "10.0"]}]},
                },
            )
        if "histogram_quantile" in query:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"resultType": "vector", "result": [{"value": [1700000000, "245.5"]}]},
                },
            )
        if "container_cpu_usage_seconds_total" in query:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [
                            {
                                "metric": {
                                    "pod": "payments-api-7f9b-abc12",
                                    "container": "payments-api",
                                },
                                "value": [1700000000, "0.15"],
                            },
                            {
                                "metric": {
                                    "pod": "payments-worker-5c4d-xyz89",
                                    "container": "worker",
                                },
                                "value": [1700000000, "0.25"],
                            },
                        ],
                    },
                },
            )
        if "container_memory_working_set_bytes" in query:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [
                            {
                                "metric": {
                                    "pod": "payments-api-7f9b-abc12",
                                    "container": "payments-api",
                                },
                                "value": [1700000000, str(256 * 1024 * 1024)],
                            },
                            {
                                "metric": {
                                    "pod": "payments-worker-5c4d-xyz89",
                                    "container": "worker",
                                },
                                "value": [1700000000, str(256 * 1024 * 1024)],
                            },
                        ],
                    },
                },
            )
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    return make_mock_prom_client(_handler)


@pytest.fixture
def token_registry() -> TokenRegistry:
    return TokenRegistry(
        {
            "tok-sre-all": Principal(
                subject="sre-oncall-agent",
                scopes=frozenset({"read:k8s", "read:metrics", "read:finops"}),
                team="sre-platform",
            ),
            "tok-metrics-only": Principal(
                subject="slo-dashboard-bot",
                scopes=frozenset({"read:metrics"}),
                team="observability",
            ),
            "tok-finops-only": Principal(
                subject="finops-reporter",
                scopes=frozenset({"read:finops"}),
                team="finops",
            ),
        }
    )


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        prometheus_url="http://prometheus.test",
        slo_target_availability=0.999,
        slo_p99_threshold_ms=300.0,
    )
