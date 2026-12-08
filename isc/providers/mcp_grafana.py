"""Grafana MCP (mcp-grafana) telemetry provider."""

from __future__ import annotations

import json
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator

try:
    import httpx2 as _httpx
except ImportError:  # mcp 1.x uses httpx
    import httpx as _httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from isc.models import (
    Signal,
    TargetConfig,
    TelemetryBundle,
)
from isc.providers.mcp_parsers import (
    build_label_selector,
    build_traceql_selector,
    parse_loki_levels,
    parse_loki_logs,
    parse_loki_volume,
    parse_prometheus_series,
    parse_pyroscope_result,
    parse_tempo_search_stats,
    parse_tempo_search_traces,
    parse_tempo_trace,
)

_DURATION_RE = re.compile(r"^(\d+)([smhdw])$")


def parse_lookback_seconds(lookback: str) -> int:
    """Convert a duration string like '1h', '30m', '2d' into seconds."""
    match = _DURATION_RE.match(lookback.strip())
    if not match:
        return 3600
    value, unit = int(match.group(1)), match.group(2)
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return value * multipliers[unit]


def _extract_json_payload(result: Any) -> Any:
    """Extract parsed JSON or text from an MCP CallToolResult."""
    content = getattr(result, "content", None) or []
    texts: list[str] = []
    for item in content:
        text = getattr(item, "text", None)
        if text:
            texts.append(text)
    joined = "\n".join(texts).strip()
    if not joined:
        return None
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined


class GrafanaMCPProvider:
    """Connects to mcp-grafana (remote HTTP/SSE or local stdio) to collect telemetry."""

    @asynccontextmanager
    async def _open_session(self, config: TargetConfig) -> AsyncIterator[ClientSession]:
        mcp_url = config.mcp.url or os.environ.get(config.mcp.url_env)
        transport = config.mcp.transport.lower()
        if transport == "auto":
            if mcp_url:
                transport = "sse" if mcp_url.rstrip("/").endswith("/sse") else "streamable_http"
            else:
                transport = "stdio"

        if transport == "streamable_http":
            if not mcp_url:
                raise RuntimeError(f"Remote MCP URL not set (mcp.url or {config.mcp.url_env}).")
            http_client = _httpx.AsyncClient(headers=config.mcp.headers) if config.mcp.headers else None
            try:
                async with streamable_http_client(mcp_url, http_client=http_client) as (read_stream, write_stream, _):
                    async with ClientSession(read_stream, write_stream) as session:
                        yield session
            finally:
                if http_client is not None:
                    await http_client.aclose()
            return

        if transport == "sse":
            if not mcp_url:
                raise RuntimeError(f"Remote MCP URL not set (mcp.url or {config.mcp.url_env}).")
            async with sse_client(mcp_url, headers=config.mcp.headers or None) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    yield session
            return

        if transport == "stdio":
            env = dict(os.environ)
            url_val = env.get(config.mcp.grafana_url_env)
            token_val = env.get(config.mcp.grafana_token_env)
            if not url_val or not token_val:
                raise RuntimeError(
                    f"Missing Grafana credentials for stdio mode: "
                    f"{config.mcp.grafana_url_env} and {config.mcp.grafana_token_env}"
                )
            env["GRAFANA_URL"] = url_val
            env["GRAFANA_SERVICE_ACCOUNT_TOKEN"] = token_val
            env.update(config.mcp.extra_env)

            server_params = StdioServerParameters(
                command=config.mcp.command,
                args=config.mcp.args,
                env=env,
            )
            async with stdio_client(server_params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    yield session
            return

        raise ValueError(f"Unsupported MCP transport: {config.mcp.transport}")

    async def collect(self, config: TargetConfig) -> TelemetryBundle:
        bundle = TelemetryBundle(
            target_key=config.selector_key,
            target_value=config.selector_value,
            lookback=config.lookback,
            target_selectors=dict(config.selectors),
        )

        now = datetime.now(timezone.utc)
        start = now - timedelta(seconds=parse_lookback_seconds(config.lookback))
        start_rfc = start.isoformat()
        end_rfc = now.isoformat()

        async with self._open_session(config) as session:
            await session.initialize()
            tools_resp = await session.list_tools()
            available = {t.name for t in tools_resp.tools}

            if config.datasources.prometheus_uid:
                await self._collect_metrics(session, available, config, bundle, start_rfc, end_rfc)
            if config.datasources.loki_uid:
                await self._collect_logs(session, available, config, bundle, start_rfc, end_rfc)
            if config.datasources.tempo_uid:
                await self._collect_traces(session, available, config, bundle, start_rfc, end_rfc)
            if config.datasources.pyroscope_uid:
                await self._collect_profiling(session, available, config, bundle, start_rfc, end_rfc)

        return bundle

    async def _call_tool(
        self, session: ClientSession, available: set[str], name: str, args: dict[str, Any]
    ) -> Any:
        if name not in available:
            raise RuntimeError(f"MCP tool '{name}' is not available on mcp-grafana server")
        res = await session.call_tool(name, args)
        if getattr(res, "isError", False):
            raise RuntimeError(f"MCP tool '{name}' failed: {_extract_json_payload(res)}")
        return _extract_json_payload(res)

    async def _collect_metrics(
        self,
        session: ClientSession,
        available: set[str],
        config: TargetConfig,
        bundle: TelemetryBundle,
        start_rfc: str,
        end_rfc: str,
    ) -> None:
        uid = config.datasources.prometheus_uid
        matchers = config.matchers_for(Signal.METRICS)
        if not matchers:
            bundle.collection_errors["metrics"] = "All target selectors are excluded for Prometheus."
            return
        selector = build_label_selector(matchers)
        try:
            series_data = await self._call_tool(
                session,
                available,
                "query_prometheus",
                {
                    "datasourceUid": uid,
                    "expr": f"count by (__name__) ({selector})",
                    "queryType": "instant",
                    "startTime": start_rfc,
                    "endTime": end_rfc,
                },
            )
            label_names: list[str] = []
            if "list_prometheus_label_names" in available:
                try:
                    raw_labels = await self._call_tool(
                        session,
                        available,
                        "list_prometheus_label_names",
                        {
                            "datasourceUid": uid,
                            "startRfc3339": start_rfc,
                            "endRfc3339": end_rfc,
                            "limit": 100,
                            "matches": [
                                {
                                    "filters": [
                                        {"name": k, "type": "=", "value": v}
                                        for k, v in matchers
                                    ]
                                }
                            ],
                        },
                    )
                    if isinstance(raw_labels, list):
                        label_names = [str(lbl) for lbl in raw_labels]
                except Exception:  # noqa: BLE001
                    pass

            metadata: dict[str, Any] = {}
            if "list_prometheus_metric_metadata" in available:
                try:
                    meta_raw = await self._call_tool(
                        session, available, "list_prometheus_metric_metadata", {"datasourceUid": uid}
                    )
                    if isinstance(meta_raw, dict):
                        metadata = meta_raw
                except Exception:  # noqa: BLE001
                    pass

            bundle.metrics.extend(
                parse_prometheus_series(
                    series_data,
                    metadata=metadata,
                    label_names=label_names,
                    matcher_labels=dict(matchers),
                )
            )
        except Exception as exc:  # noqa: BLE001
            bundle.collection_errors["metrics"] = str(exc)

    async def _collect_logs(
        self,
        session: ClientSession,
        available: set[str],
        config: TargetConfig,
        bundle: TelemetryBundle,
        start_rfc: str,
        end_rfc: str,
    ) -> None:
        uid = config.datasources.loki_uid
        matchers = config.matchers_for(Signal.LOGS)
        if not matchers:
            bundle.collection_errors["logs"] = "All target selectors are excluded for Loki."
            return
        selector = build_label_selector(matchers)
        try:
            index_entries = 0
            if "query_loki_stats" in available:
                stats_raw = await self._call_tool(
                    session,
                    available,
                    "query_loki_stats",
                    {
                        "datasourceUid": uid,
                        "logql": selector,
                        "startRfc3339": start_rfc,
                        "endRfc3339": end_rfc,
                    },
                )
                if isinstance(stats_raw, dict):
                    index_entries = int(stats_raw.get("entries", 0))
                    bundle.log_stats.total_bytes = int(stats_raw.get("bytes", 0))

            # Aggregate volume over time (1m buckets) & level distribution across ALL matching logs
            if "query_loki_logs" in available:
                vol_raw = await self._call_tool(
                    session,
                    available,
                    "query_loki_logs",
                    {
                        "datasourceUid": uid,
                        "logql": f"sum(count_over_time({selector}[1m]))",
                        "startRfc3339": start_rfc,
                        "endRfc3339": end_rfc,
                        "queryType": "range",
                        "stepSeconds": 60,
                    },
                )
                bundle.log_stats.buckets_per_minute = parse_loki_volume(vol_raw)

                lvl_raw = await self._call_tool(
                    session,
                    available,
                    "query_loki_logs",
                    {
                        "datasourceUid": uid,
                        "logql": f"sum by (level, detected_level) (count_over_time({selector}[{config.lookback}]))",
                        "startRfc3339": start_rfc,
                        "endRfc3339": end_rfc,
                        "queryType": "instant",
                    },
                )
                bundle.log_stats.level_counts = parse_loki_levels(lvl_raw)

                # Prefer exact count_over_time totals over storage-level index entry estimates
                exact_total = sum(bundle.log_stats.level_counts.values()) or sum(
                    bundle.log_stats.buckets_per_minute
                )
                bundle.log_stats.total_lines = exact_total or index_entries

                # Bounded raw log sample (retry with 100 if server caps limit)
                req_limit = config.log_thresholds.sample_limit
                try:
                    logs_raw = await self._call_tool(
                        session,
                        available,
                        "query_loki_logs",
                        {
                            "datasourceUid": uid,
                            "logql": selector,
                            "startRfc3339": start_rfc,
                            "endRfc3339": end_rfc,
                            "limit": req_limit,
                            "direction": "backward",
                        },
                    )
                except Exception:  # noqa: BLE001
                    if req_limit <= 100:
                        raise
                    logs_raw = await self._call_tool(
                        session,
                        available,
                        "query_loki_logs",
                        {
                            "datasourceUid": uid,
                            "logql": selector,
                            "startRfc3339": start_rfc,
                            "endRfc3339": end_rfc,
                            "limit": 100,
                            "direction": "backward",
                        },
                    )
                bundle.logs.extend(parse_loki_logs(logs_raw))
        except Exception as exc:  # noqa: BLE001
            bundle.collection_errors["logs"] = str(exc)

    async def _collect_traces(
        self,
        session: ClientSession,
        available: set[str],
        config: TargetConfig,
        bundle: TelemetryBundle,
        start_rfc: str,
        end_rfc: str,
    ) -> None:
        uid = config.datasources.tempo_uid
        matchers = config.matchers_for(Signal.TRACES)
        if not matchers:
            bundle.collection_errors["traces"] = "All target selectors are excluded for Tempo."
            return
        traceql = build_traceql_selector(matchers)
        try:
            if "tempo_traceql-search" in available:
                traces_raw = await self._call_tool(
                    session,
                    available,
                    "tempo_traceql-search",
                    {
                        "datasourceUid": uid,
                        "query": traceql,
                        "start": start_rfc,
                        "end": end_rfc,
                    },
                )
            else:
                traces_raw = await self._call_tool(
                    session,
                    available,
                    "search_tempo_traces",
                    {
                        "datasourceUid": uid,
                        "query": traceql,
                        "start": start_rfc,
                        "end": end_rfc,
                        "limit": 50,
                    },
                )

            bundle.trace_search_stats = parse_tempo_search_stats(traces_raw)
            search_summaries = parse_tempo_search_traces(traces_raw)
            if "tempo_get-trace" in available and search_summaries:
                full_traces = []
                for summary in search_summaries[:10]:
                    try:
                        full_raw = await self._call_tool(
                            session,
                            available,
                            "tempo_get-trace",
                            {"datasourceUid": uid, "trace_id": summary.trace_id},
                        )
                        parsed = parse_tempo_trace(full_raw)
                        if parsed is not None:
                            full_traces.append(parsed)
                    except Exception:  # noqa: BLE001
                        continue
                if full_traces:
                    bundle.traces.extend(full_traces)
                    return

            bundle.traces.extend(search_summaries)
        except Exception as exc:  # noqa: BLE001
            bundle.collection_errors["traces"] = str(exc)

    async def _collect_profiling(
        self,
        session: ClientSession,
        available: set[str],
        config: TargetConfig,
        bundle: TelemetryBundle,
        start_rfc: str,
        end_rfc: str,
    ) -> None:
        uid = config.datasources.pyroscope_uid
        matchers = config.matchers_for(Signal.PROFILING)
        if not matchers:
            bundle.collection_errors["profiling"] = "All target selectors are excluded for Pyroscope."
            return
        matcher = build_label_selector(matchers)
        try:
            if "list_pyroscope_profile_types" in available:
                ptypes = await self._call_tool(
                    session,
                    available,
                    "list_pyroscope_profile_types",
                    {
                        "data_source_uid": uid,
                        "start_rfc_3339": start_rfc,
                        "end_rfc_3339": end_rfc,
                    },
                )
                if isinstance(ptypes, list):
                    bundle.profiling.profile_types = [str(p) for p in ptypes]

            if "query_pyroscope" in available and bundle.profiling.profile_types:
                preferred = next(
                    (p for p in bundle.profiling.profile_types if "process_cpu" in p or "cpu" in p),
                    bundle.profiling.profile_types[0],
                )
                prof_raw = await self._call_tool(
                    session,
                    available,
                    "query_pyroscope",
                    {
                        "data_source_uid": uid,
                        "profile_type": preferred,
                        "matchers": matcher,
                        "query_type": "both",
                        "start_rfc_3339": start_rfc,
                        "end_rfc_3339": end_rfc,
                    },
                )
                total_samples, funcs = parse_pyroscope_result(prof_raw)
                bundle.profiling.total_samples = total_samples
                bundle.profiling.sample_functions = funcs
        except Exception as exc:  # noqa: BLE001
            bundle.collection_errors["profiling"] = str(exc)
