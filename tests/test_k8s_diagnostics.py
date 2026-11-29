"""Unit tests for Kubernetes read-only diagnostics, quantity parsing, and blocklists."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from mcp_platform_server.clients.k8s_client import (
    ReadOnlyK8sClient,
    parse_cpu_cores,
    parse_memory_mib,
)
from mcp_platform_server.schemas import GetPodDiagnosticsInput


def test_parse_k8s_quantities() -> None:
    assert parse_cpu_cores("250m") == 0.25
    assert parse_cpu_cores("1.5") == 1.5
    assert parse_cpu_cores(None) == 0.0

    assert parse_memory_mib("512Mi") == 512.0
    assert parse_memory_mib("1Gi") == 1024.0
    assert parse_memory_mib("1024Ki") == 1.0


@pytest.mark.parametrize(
    "restricted_ns",
    ["kube-system", "kube-public", "kube-node-lease", "kube-apiserver", "KUBE-SYSTEM"],
)
def test_restricted_namespaces_blocked(
    k8s_client: ReadOnlyK8sClient,
    restricted_ns: str,
) -> None:
    with pytest.raises(PermissionError, match="blocked by policy"):
        GetPodDiagnosticsInput(namespace=restricted_ns)

    with pytest.raises(PermissionError, match="blocked by policy"):
        k8s_client.get_pod_diagnostics(namespace=restricted_ns)


def test_secret_queries_blocked_and_no_secret_methods(k8s_client: ReadOnlyK8sClient) -> None:
    with pytest.raises(PermissionError, match="Secret"):
        GetPodDiagnosticsInput(namespace="payments", label_selector="type=secret")

    with pytest.raises(ValidationError):
        GetPodDiagnosticsInput(namespace="INVALID_NS")

    # Client facade must never expose Secret listing/reading APIs.
    assert not hasattr(k8s_client, "list_namespaced_secret")
    assert not hasattr(k8s_client, "read_namespaced_secret")


def test_pod_diagnostics_extracts_oom_and_redacts_secret_events(
    k8s_client: ReadOnlyK8sClient,
) -> None:
    pods, events = k8s_client.get_pod_diagnostics(namespace="payments")

    assert len(pods) == 2
    api_pod = pods[0]
    assert api_pod.name == "payments-api-7f9b-abc12"
    assert api_pod.containers[0].state == "waiting"
    assert api_pod.containers[0].reason == "CrashLoopBackOff"
    assert api_pod.containers[0].last_terminated_reason == "OOMKilled"
    assert api_pod.containers[0].restart_count == 4
    assert api_pod.containers[0].cpu_request_cores == 1.0
    assert api_pod.containers[0].memory_request_mib == 1024.0

    # Secret-kind Warning event and Normal events must be excluded; Bearer token redacted.
    assert len(events) == 1
    assert events[0].reason == "BackOff"
    assert "super-secret-jwt-123" not in events[0].message
    assert "[REDACTED]" in events[0].message
