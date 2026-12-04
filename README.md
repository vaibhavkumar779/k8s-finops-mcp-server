# Kubernetes & FinOps Scoped MCP Server

[![M8ven Score](https://m8ven.ai/badge/mcp/vaibhavkumar779-k8s-finops-mcp-server-ya4vts?v=57f7881bfa5cd7127fc45f301ae9eca1)](https://m8ven.ai/mcp/vaibhavkumar779-k8s-finops-mcp-server-ya4vts?s=readme)
[![CI](https://github.com/vaibhavkumar779/k8s-finops-mcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/vaibhavkumar779/k8s-finops-mcp-server/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)

A production-scoped, strictly read-only **Model Context Protocol (MCP v2)** Streamable HTTP server built with Python 3.12 (`uv`, `mcp[cli]`, `pydantic`, `kubernetes`, `httpx`).

Designed for SRE incident triage and Kubernetes FinOps right-sizing without exposing Secrets, system namespaces, or write/exec capabilities.

## Security Controls

- **Bearer Authentication (Fail-Closed):** Constant-time SHA-256 + `hmac.compare_digest` token verification (`401 Unauthorized` on missing/invalid tokens; all `/mcp` calls are rejected if `MCP_AUTH_TOKENS_JSON` is unset).
- **Per-Tool RBAC Scopes:** Enforces `read:k8s`, `read:metrics`, and `read:finops` on every `tools/call` request (`403 Forbidden` when missing) plus defense-in-depth contextvar scope checks inside tool handlers.
- **Zero Secret Access & Namespace Blocklist:** Hard-blocks `kube-system`, `kube-public`, `kube-node-lease`, any `kube-*` namespace prefix, and custom `MCP_BLOCKED_NAMESPACES`. Exposes zero Kubernetes `Secret` APIs and drops `Secret`-related events and selectors.
- **DNS Rebinding Protection:** Enforces `TransportSecuritySettings` host allowlisting via `MCP_ALLOWED_HOSTS`.
- **Sliding-Window Rate Limiting:** Enforces per-principal (and per-IP for unauthenticated callers) request quotas (`429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers).
- **Structured JSON Audit Logs:** Emits single-line `mcp_audit` JSON records on stdout with automatic redaction of Bearer tokens, JWTs, and `token`/`password`/`secret`/`api_key` patterns.

## Exposed Tools

| Tool | Required Scope | Parameters | Description |
| :--- | :--- | :--- | :--- |
| `get_pod_diagnostics` | `read:k8s` | `namespace: str`, `label_selector: str = ""` | Returns pod phases, container states, restart/termination reasons (`OOMKilled`, `CrashLoopBackOff`), CPU/memory requests & limits, and sanitized `Warning` events. |
| `query_slo_burn_rate` | `read:metrics` | `service: str`, `window: "5m" \| "1h" \| "6h" \| "24h" = "1h"` | Queries Prometheus (`http_requests_total`, `http_request_duration_seconds_bucket`) for total RPS, 5xx error ratio, p99 latency (ms), and error-budget burn rate against `SLO_TARGET_AVAILABILITY`. |
| `analyze_namespace_waste` | `read:finops` | `namespace: str` | Compares Kubernetes container CPU/memory requests against Prometheus `container_cpu_usage_seconds_total` and `container_memory_working_set_bytes` to estimate monthly idle waste (USD) and right-sizing targets. |

All 3 tools are annotated with `read_only_hint=True`, `destructive_hint=False`, `idempotent_hint=True`, and `open_world_hint=False`.

## Configuration (Environment Variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MCP_AUTH_TOKENS_JSON` | `""` | **Required for HTTP auth.** JSON object mapping bearer tokens to `{ "subject": "...", "scopes": [...], "team": "..." }`. |
| `MCP_ALLOWED_HOSTS` | `127.0.0.1,127.0.0.1:*,localhost,localhost:*,mcp-platform-server,mcp-platform-server:*,testserver,mcp-test.local,eval-mcp.local` | Comma-separated Host header allowlist for DNS rebinding protection. |
| `MCP_BLOCKED_NAMESPACES` | `""` | Comma-separated additional namespaces to block (merged with `kube-system`, `kube-public`, `kube-node-lease`, and `kube-*`). |
| `MCP_HOST` | `0.0.0.0` | HTTP bind host for `uvicorn`. |
| `MCP_PORT` | `8000` | HTTP bind port for `uvicorn`. |
| `MCP_RATE_LIMIT_REQUESTS` | `60` | Max requests per window per principal/IP (`<= 0` disables rate limiting). |
| `MCP_RATE_LIMIT_WINDOW_SECONDS` | `60.0` | Sliding rate-limit window duration in seconds. |
| `PROMETHEUS_URL` | `http://localhost:9090` | Base URL of the Prometheus HTTP API. |
| `PROMETHEUS_TIMEOUT_SECONDS` | `5.0` | Timeout in seconds for PromQL `/api/v1/query` requests. |
| `SLO_TARGET_AVAILABILITY` | `0.999` | Availability SLO target used to compute error-budget burn rate (`0.999` = 99.9%). |
| `SLO_P99_THRESHOLD_MS` | `300.0` | p99 latency threshold (ms) that triggers a `warning` status. |
| `FINOPS_CPU_HOURLY_USD` | `0.032` | Hourly USD cost per requested CPU core used in waste estimates. |
| `FINOPS_MEM_GIB_HOURLY_USD` | `0.004` | Hourly USD cost per requested GiB of memory used in waste estimates. |

## Quickstart

### 1. Run Locally with `uv`

```bash
uv sync --frozen

export PROMETHEUS_URL="http://localhost:9090"
export MCP_AUTH_TOKENS_JSON='{
  "replace-with-strong-random-token": {
    "subject": "sre-oncall",
    "scopes": ["read:k8s", "read:metrics", "read:finops"],
    "team": "platform"
  }
}'

uv run k8s-finops-mcp-server
# or: uv run mcp-platform-server
```

Verify the health endpoint (unauthenticated):

```bash
curl http://127.0.0.1:8000/healthz
# {"status":"ok","service":"ai-platform-mcp-server"}
```

### 2. Run with Docker (GHCR or Local Build)

The container runs as non-root (`UID/GID 10001`) with a built-in `/healthz` `HEALTHCHECK`.

Pull the published GHCR image (or build locally with `docker build -t k8s-finops-mcp-server:local .`):

```bash
docker run --rm -p 8000:8000 \
  -e PROMETHEUS_URL="http://host.docker.internal:9090" \
  -e MCP_AUTH_TOKENS_JSON='{"replace-with-strong-random-token":{"subject":"sre-oncall","scopes":["read:k8s","read:metrics","read:finops"],"team":"platform"}}' \
  ghcr.io/vaibhavkumar779/k8s-finops-mcp-server:latest
```

### 3. MCP Client Configuration (Streamable HTTP)

Point your MCP-compatible client at `http://127.0.0.1:8000/mcp` with a Bearer token:

```json
{
  "mcpServers": {
    "k8s-finops": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-strong-random-token"
      }
    }
  }
}
```

> **Kubernetes Access:** Outside a cluster, the server uses your active kubeconfig (`~/.kube/config`); inside a cluster, it loads the pod's ServiceAccount in-cluster config with a read-only `Role`/`ClusterRole` (`pods`, `events` `get`/`list` only).

## Development, Testing & Releases

```bash
uv sync --frozen
uv run ruff check src tests
uv run pytest -v
```

Pushes to `main` publish `ghcr.io/vaibhavkumar779/k8s-finops-mcp-server:main` after `ruff`, `pytest`, and Trivy pass. Pushing a semver tag (e.g. `git tag v0.1.0 && git push origin v0.1.0`) publishes versioned + `:latest` GHCR tags and creates a GitHub Release.

## Privacy & License

- **Privacy Policy:** See [PRIVACY.md](PRIVACY.md) — self-hosted, stateless, zero external telemetry.
- **License:** Licensed under the [MIT License](LICENSE).
