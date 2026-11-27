"""Telemetry providers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from isc.providers.base import TelemetryProvider
from isc.providers.fixture import FixtureProvider

if TYPE_CHECKING:
    from isc.providers.mcp_grafana import GrafanaMCPProvider

__all__ = ["TelemetryProvider", "FixtureProvider", "GrafanaMCPProvider"]


def __getattr__(name: str) -> Any:
    """Lazy-load GrafanaMCPProvider so offline usage does not require MCP/httpx."""
    if name == "GrafanaMCPProvider":
        from isc.providers.mcp_grafana import GrafanaMCPProvider

        return GrafanaMCPProvider
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
