# Privacy Policy

**Effective Date:** December 4, 2026  
**Project:** `k8s-finops-mcp-server` (`https://github.com/vaibhavkumar779/k8s-finops-mcp-server`)

## 1. Overview

`k8s-finops-mcp-server` is a self-hosted, open-source, read-only Model Context Protocol (MCP) server. You deploy and run it inside your own infrastructure or local environment. The author does **not** operate a hosted service for this software and does **not** collect, receive, or have access to any data processed by your deployment.

## 2. Data Processed by the Server

When you run `k8s-finops-mcp-server`, it processes only the minimum operational metadata required to execute its three read-only diagnostic tools against your configured cluster and Prometheus instance:

- **`get_pod_diagnostics`**: Reads Pod statuses, container resource requests/limits, and non-Secret `Warning` events in permitted Kubernetes namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `kube-*`, and any `MCP_BLOCKED_NAMESPACES` are blocked; Kubernetes `Secret` APIs are never exposed).
- **`query_slo_burn_rate`**: Queries aggregate HTTP request rates, 5xx ratios, and latency histograms from your configured `PROMETHEUS_URL`.
- **`analyze_namespace_waste`**: Compares Kubernetes container CPU/memory requests with Prometheus container usage metrics (`container_cpu_usage_seconds_total`, `container_memory_working_set_bytes`).

## 3. Telemetry, Analytics, and Third-Party Sharing

- **Zero External Telemetry:** The server sends no analytics, crash reports, usage metrics, or cluster data to the author or any external third party.
- **Outbound Connections:** The server communicates only with the Kubernetes API server configured via your kubeconfig or in-cluster ServiceAccount, and the `PROMETHEUS_URL` you configure.

## 4. Authentication Credentials & Audit Logging

- **Bearer Tokens:** Tokens configured via `MCP_AUTH_TOKENS_JSON` are hashed in memory with SHA-256 and verified using constant-time digest comparison. Raw tokens are never written to logs.
- **Stateless Requests:** HTTP requests run in stateless mode (`stateless_http=True`); no request payloads or tool responses are persisted to disk by the server.
- **Audit Logs:** Single-line structured JSON audit records (`mcp_audit`) are emitted to `stdout` containing timestamp, `request_id`, `principal` subject, granted `scopes`, HTTP/MCP method, `tool_name`, safe `target` identifier (`namespace:...` or `service:...`), status code, `outcome`, and latency. Bearer tokens, JWTs, and `token`/`password`/`secret`/`api_key` strings in logged messages/targets are automatically replaced with `[REDACTED]`.
- **Rate Limiting:** In-memory sliding-window rate limiting tracks only temporary monotonic request timestamps per `principal.subject` (or client IP for unauthenticated requests) and discards expired timestamps automatically.

## 5. Data Retention and Control

Because the server does not maintain a database or external storage, retention of `stdout` audit logs is controlled entirely by your container runtime or log-collection pipeline.

## 6. Contact

For privacy or security questions, please open an issue at:  
`https://github.com/vaibhavkumar779/k8s-finops-mcp-server/issues`
