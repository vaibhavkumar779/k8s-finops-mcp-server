"""Public package exports for mcp_platform_server."""

from mcp_platform_server.server import create_http_app, create_mcp_server, main

__all__ = ["create_http_app", "create_mcp_server", "main"]
