"""Strictly read-only Kubernetes client blocking system namespaces and all Secret reads."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from kubernetes import client as k8s_sdk
from kubernetes import config as k8s_config

from mcp_platform_server.audit import redact_sensitive
from mcp_platform_server.config import DEFAULT_BLOCKED_NAMESPACES
from mcp_platform_server.schemas import (
    ContainerDiagnostic,
    PodDiagnostic,
    PodEventSummary,
    validate_safe_namespace,
)

_MEMORY_SUFFIXES_MIB: dict[str, float] = {
    "Ki": 1.0 / 1024.0,
    "Mi": 1.0,
    "Gi": 1024.0,
    "Ti": 1024.0 * 1024.0,
    "K": 1000.0 / (1024.0 * 1024.0),
    "k": 1000.0 / (1024.0 * 1024.0),
    "M": (1000.0**2) / (1024.0 * 1024.0),
    "G": (1000.0**3) / (1024.0 * 1024.0),
    "T": (1000.0**4) / (1024.0 * 1024.0),
}
_QUANTITY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)([A-Za-z]*)$")


def parse_cpu_cores(raw: str | None) -> float:
    """Convert Kubernetes CPU quantity (e.g. '250m', '1.5') to fractional CPU cores."""
    if not raw:
        return 0.0
    text = str(raw).strip()
    if text.endswith("m"):
        return round(float(text[:-1]) / 1000.0, 6)
    if text.endswith("n"):
        return round(float(text[:-1]) / 1_000_000_000.0, 6)
    return round(float(text), 6)


def parse_memory_mib(raw: str | None) -> float:
    """Convert Kubernetes memory quantity (e.g. '128Mi', '1Gi', '500M') to MiB."""
    if not raw:
        return 0.0
    text = str(raw).strip()
    match = _QUANTITY_RE.match(text)
    if not match:
        raise ValueError(f"Unsupported Kubernetes memory quantity: '{raw}'")
    number = float(match.group(1))
    suffix = match.group(2)
    if not suffix:
        return round(number / (1024.0 * 1024.0), 4)
    multiplier = _MEMORY_SUFFIXES_MIB.get(suffix)
    if multiplier is None:
        raise ValueError(f"Unsupported Kubernetes memory unit: '{suffix}'")
    return round(number * multiplier, 4)


@dataclass(frozen=True)
class ContainerResourceSpec:
    """Parsed container CPU/memory requests for a single container."""

    pod_name: str
    container_name: str
    cpu_request_cores: float
    memory_request_mib: float


def _load_core_v1_api() -> k8s_sdk.CoreV1Api:
    try:
        k8s_config.load_incluster_config()
    except k8s_config.ConfigException:
        k8s_config.load_kube_config()
    return k8s_sdk.CoreV1Api()


def _extract_container_state(status_obj: Any) -> tuple[str, str | None, str | None]:
    state = getattr(status_obj, "state", None)
    last_state = getattr(status_obj, "last_state", None)
    last_terminated_reason = None
    if last_state is not None and getattr(last_state, "terminated", None) is not None:
        last_terminated_reason = getattr(last_state.terminated, "reason", None)

    if state is None:
        return "unknown", None, last_terminated_reason
    if getattr(state, "waiting", None) is not None:
        return "waiting", getattr(state.waiting, "reason", None), last_terminated_reason
    if getattr(state, "terminated", None) is not None:
        return "terminated", getattr(state.terminated, "reason", None), last_terminated_reason
    if getattr(state, "running", None) is not None:
        return "running", "Running", last_terminated_reason
    return "unknown", None, last_terminated_reason


class ReadOnlyK8sClient:
    """Read-only Kubernetes facade that never exposes Secret APIs and blocks system namespaces."""

    def __init__(
        self,
        core_v1_api: Any | None = None,
        blocked_namespaces: frozenset[str] = DEFAULT_BLOCKED_NAMESPACES,
    ) -> None:
        self._core_v1 = core_v1_api
        self._blocked_namespaces = blocked_namespaces

    def _api(self) -> Any:
        if self._core_v1 is None:
            self._core_v1 = _load_core_v1_api()
        return self._core_v1

    def _guard_namespace(self, namespace: str) -> str:
        return validate_safe_namespace(namespace, blocked=self._blocked_namespaces)

    def get_pod_diagnostics(
        self,
        namespace: str,
        label_selector: str = "",
        max_pods: int = 50,
        max_events: int = 30,
    ) -> tuple[list[PodDiagnostic], list[PodEventSummary]]:
        """Fetch sanitized pod statuses, container states, and Warning events."""
        safe_ns = self._guard_namespace(namespace)
        api = self._api()

        pod_list = api.list_namespaced_pod(
            namespace=safe_ns,
            label_selector=label_selector or None,
        )
        raw_pods = list(getattr(pod_list, "items", []) or [])[:max_pods]

        diagnostics: list[PodDiagnostic] = []
        pod_names: set[str] = set()

        for pod in raw_pods:
            meta = getattr(pod, "metadata", None)
            spec = getattr(pod, "spec", None)
            status = getattr(pod, "status", None)
            pod_name = getattr(meta, "name", "unknown")
            pod_names.add(pod_name)

            spec_containers = {
                getattr(c, "name", ""): c for c in (getattr(spec, "containers", []) or [])
            }
            status_by_name = {
                getattr(cs, "name", ""): cs
                for cs in (getattr(status, "container_statuses", []) or [])
            }

            containers: list[ContainerDiagnostic] = []
            for cname, cspec in spec_containers.items():
                resources = getattr(cspec, "resources", None)
                requests = (getattr(resources, "requests", None) or {}) if resources else {}
                limits = (getattr(resources, "limits", None) or {}) if resources else {}
                cstatus = status_by_name.get(cname)

                state_name, reason, last_reason = (
                    _extract_container_state(cstatus)
                    if cstatus is not None
                    else ("unknown", None, None)
                )

                containers.append(
                    ContainerDiagnostic(
                        name=cname,
                        ready=bool(getattr(cstatus, "ready", False)) if cstatus else False,
                        restart_count=int(getattr(cstatus, "restart_count", 0) or 0)
                        if cstatus
                        else 0,
                        state=state_name,  # type: ignore[arg-type]
                        reason=reason,
                        last_terminated_reason=last_reason,
                        cpu_request_cores=parse_cpu_cores(requests.get("cpu")),
                        memory_request_mib=parse_memory_mib(requests.get("memory")),
                        cpu_limit_cores=parse_cpu_cores(limits["cpu"]) if "cpu" in limits else None,
                        memory_limit_mib=parse_memory_mib(limits["memory"])
                        if "memory" in limits
                        else None,
                    )
                )

            diagnostics.append(
                PodDiagnostic(
                    name=pod_name,
                    namespace=safe_ns,
                    phase=str(getattr(status, "phase", "Unknown") or "Unknown"),
                    node_name=getattr(spec, "node_name", None),
                    pod_ip=getattr(status, "pod_ip", None),
                    containers=containers,
                )
            )

        event_list = api.list_namespaced_event(namespace=safe_ns)
        raw_events = list(getattr(event_list, "items", []) or [])
        warning_events: list[PodEventSummary] = []

        for ev in raw_events:
            ev_type = str(getattr(ev, "type", "Normal") or "Normal")
            involved = getattr(ev, "involved_object", None)
            involved_kind = str(getattr(involved, "kind", "") or "")
            involved_name = getattr(involved, "name", None)

            if involved_kind.lower() == "secret":
                continue
            if label_selector and involved_name not in pod_names:
                continue
            if ev_type != "Warning":
                continue

            raw_message = str(getattr(ev, "message", "") or "")
            safe_message = redact_sensitive(raw_message, max_len=240) or ""
            warning_events.append(
                PodEventSummary(
                    type=ev_type,
                    reason=str(getattr(ev, "reason", "Unknown") or "Unknown"),
                    involved_pod=involved_name,
                    count=int(getattr(ev, "count", 1) or 1),
                    message=safe_message,
                )
            )
            if len(warning_events) >= max_events:
                break

        return diagnostics, warning_events

    def get_namespace_container_requests(
        self, namespace: str
    ) -> tuple[int, list[ContainerResourceSpec]]:
        """List CPU and memory requests for all running/scheduled containers in a namespace."""
        safe_ns = self._guard_namespace(namespace)
        api = self._api()
        pod_list = api.list_namespaced_pod(namespace=safe_ns)
        raw_pods = list(getattr(pod_list, "items", []) or [])

        specs: list[ContainerResourceSpec] = []
        for pod in raw_pods:
            meta = getattr(pod, "metadata", None)
            spec = getattr(pod, "spec", None)
            pod_name = getattr(meta, "name", "unknown")
            for container in getattr(spec, "containers", []) or []:
                resources = getattr(container, "resources", None)
                requests = (getattr(resources, "requests", None) or {}) if resources else {}
                specs.append(
                    ContainerResourceSpec(
                        pod_name=pod_name,
                        container_name=getattr(container, "name", "unknown"),
                        cpu_request_cores=parse_cpu_cores(requests.get("cpu")),
                        memory_request_mib=parse_memory_mib(requests.get("memory")),
                    )
                )
        return len(raw_pods), specs
