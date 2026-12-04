"""Configuration settings for the scoped MCP platform server."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

DEFAULT_BLOCKED_NAMESPACES: frozenset[str] = frozenset(
    {"kube-system", "kube-public", "kube-node-lease"}
)

DEFAULT_ALLOWED_WINDOWS: frozenset[str] = frozenset({"5m", "1h", "6h", "24h"})


DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = (
    "127.0.0.1",
    "127.0.0.1:*",
    "localhost",
    "localhost:*",
    "mcp-platform-server",
    "mcp-platform-server:*",
    "testserver",
    "mcp-test.local",
    "eval-mcp.local",
)


@dataclass(frozen=True)
class Settings:
    """Runtime configuration loaded from environment variables."""

    prometheus_url: str = "http://localhost:9090"
    prometheus_timeout_seconds: float = 5.0
    slo_target_availability: float = 0.999
    slo_p99_threshold_ms: float = 300.0
    cpu_hourly_cost_usd: float = 0.032
    memory_gib_hourly_cost_usd: float = 0.004
    blocked_namespaces: frozenset[str] = field(default_factory=lambda: DEFAULT_BLOCKED_NAMESPACES)
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    host: str = "0.0.0.0"
    port: int = 8000
    auth_tokens_raw: str = ""
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0

    @classmethod
    def from_env(cls) -> Settings:
        """Build a Settings instance from process environment variables."""
        extra_blocked = {
            ns.strip().lower()
            for ns in os.getenv("MCP_BLOCKED_NAMESPACES", "").split(",")
            if ns.strip()
        }
        allowed_hosts_raw = os.getenv("MCP_ALLOWED_HOSTS", "").strip()
        allowed_hosts = (
            tuple(h.strip() for h in allowed_hosts_raw.split(",") if h.strip())
            if allowed_hosts_raw
            else DEFAULT_ALLOWED_HOSTS
        )
        return cls(
            prometheus_url=os.getenv("PROMETHEUS_URL", "http://localhost:9090").rstrip("/"),
            prometheus_timeout_seconds=float(os.getenv("PROMETHEUS_TIMEOUT_SECONDS", "5.0")),
            slo_target_availability=float(os.getenv("SLO_TARGET_AVAILABILITY", "0.999")),
            slo_p99_threshold_ms=float(os.getenv("SLO_P99_THRESHOLD_MS", "300.0")),
            cpu_hourly_cost_usd=float(os.getenv("FINOPS_CPU_HOURLY_USD", "0.032")),
            memory_gib_hourly_cost_usd=float(os.getenv("FINOPS_MEM_GIB_HOURLY_USD", "0.004")),
            blocked_namespaces=DEFAULT_BLOCKED_NAMESPACES | extra_blocked,
            allowed_hosts=allowed_hosts,
            host=os.getenv("MCP_HOST", "0.0.0.0"),
            port=int(os.getenv("MCP_PORT", "8000")),
            auth_tokens_raw=os.getenv("MCP_AUTH_TOKENS_JSON", ""),
            rate_limit_requests=int(os.getenv("MCP_RATE_LIMIT_REQUESTS", "60")),
            rate_limit_window_seconds=float(os.getenv("MCP_RATE_LIMIT_WINDOW_SECONDS", "60.0")),
        )

    def parse_token_config(self) -> dict[str, dict[str, object]]:
        """Parse MCP_AUTH_TOKENS_JSON into a mapping of token -> principal metadata."""
        if not self.auth_tokens_raw.strip():
            return {}
        parsed = json.loads(self.auth_tokens_raw)
        if not isinstance(parsed, dict):
            raise ValueError("MCP_AUTH_TOKENS_JSON must be a JSON object")
        return parsed
