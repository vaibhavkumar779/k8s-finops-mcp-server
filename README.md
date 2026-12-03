# Kubernetes & FinOps Scoped MCP Server

A production-scoped, read-only **Model Context Protocol (MCP v2)** Streamable HTTP server written in Python 3.12 (`uv`, `mcp[cli]`, `pydantic`, `kubernetes`, `httpx`).

[![M8ven Score](https://m8ven.ai/badge/mcp/vaibhavkumar779-k8s-finops-mcp-server-ya4vts?v=57f7881bfa5cd7127fc45f301ae9eca1)](https://m8ven.ai/mcp/vaibhavkumar779-k8s-finops-mcp-server-ya4vts?s=readme)

## Security Controls
- **Bearer Authentication:** Constant-time token verification (`401 Unauthorized` on missing/invalid tokens).
- **Tool-Level RBAC Scopes:** Enforces `read:k8s`, `read:metrics`, and `read:finops` per `tools/call` (`403 Forbidden` when missing).
- **Zero Secret Access & Namespace Blocklist:** Hard-blocks `kube-system`, `kube-public`, `kube-node-lease`, and exposes zero Kubernetes `Secret` APIs.
- **Structured JSON Audit Logs:** Emits single-line audit records with automatic Bearer/JWT redaction.

## Tools
1. `get_pod_diagnostics(namespace, label_selector="")` - Pod phases, restart/OOMKilled reasons, resource requests, sanitized Warning events.
2. `query_slo_burn_rate(service, window="1h")` - Queries Prometheus for 5xx error ratio, p99 latency, and 99.9% SLO burn rate.
3. `analyze_namespace_waste(namespace)` - Compares K8s CPU/memory requests against actual Prometheus usage for FinOps right-sizing.

## Quickstart
```bash
uv sync --frozen
uv run ruff check src tests
uv run pytest -v
```
