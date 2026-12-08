"""Pure query builders and response parsers for mcp-grafana tool payloads."""

from __future__ import annotations

import json
import re
from typing import Any

from isc.models import LogEntry, MetricSeries, SpanSummary, TraceSearchStats, TraceSummary

_DOT_LABEL_RE = re.compile(r'label\s*=\s*"([^"]+)"')


def _escape_matcher_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_label_selector(matchers: list[tuple[str, str]]) -> str:
    """Build a PromQL/LogQL/Pyroscope label selector from (key, value) pairs."""
    if not matchers:
        raise ValueError("At least one label matcher is required")
    parts = [f'{k}="{_escape_matcher_value(v)}"' for k, v in matchers]
    return "{" + ", ".join(parts) + "}"


def build_traceql_selector(matchers: list[tuple[str, str]]) -> str:
    """Build a TraceQL query matching either resource or span attributes for all matchers."""
    if not matchers:
        raise ValueError("At least one TraceQL matcher is required")
    if len(matchers) == 1:
        k, v = matchers[0]
        esc = _escape_matcher_value(v)
        return f'{{ resource.{k}="{esc}" || span.{k}="{esc}" }}'
    clauses = [
        f'(resource.{k}="{_escape_matcher_value(v)}" || span.{k}="{_escape_matcher_value(v)}")'
        for k, v in matchers
    ]
    return "{ " + " && ".join(clauses) + " }"


def parse_prometheus_series(
    series_data: Any,
    metadata: dict[str, Any] | None = None,
    label_names: list[str] | None = None,
    matcher_labels: dict[str, str] | None = None,
) -> list[MetricSeries]:
    """Parse query_prometheus response into MetricSeries objects."""
    if isinstance(series_data, list):
        results = series_data
    elif isinstance(series_data, dict):
        results = series_data.get("data")
        if results is None:
            results = series_data.get("result", [])
    else:
        results = []

    meta_map = metadata if isinstance(metadata, dict) else {}
    observed_label_dict = {
        name: "present" for name in (label_names or []) if isinstance(name, str) and name != "__name__"
    }
    matcher_dict = dict(matcher_labels or {})

    metrics: list[MetricSeries] = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        metric_info = item.get("metric") or {}
        name = str(metric_info.get("__name__", "")).strip()
        if not name:
            continue
        val = item.get("value", [0, "0"])
        if isinstance(val, list) and len(val) > 1:
            count = int(float(val[1]))
        elif isinstance(val, (int, float, str)):
            count = int(float(val))
        else:
            count = 1

        combined_labels = {**observed_label_dict, **matcher_dict, **metric_info}
        meta_entries = meta_map.get(name, [])
        meta = meta_entries[0] if isinstance(meta_entries, list) and meta_entries else {}
        metrics.append(
            MetricSeries(
                name=name,
                metric_type=meta.get("type"),
                unit=meta.get("unit"),
                help_text=meta.get("help"),
                labels=[combined_labels],
                unique_series_count=count,
            )
        )
    return metrics


def parse_log_entry(
    raw_line: str,
    labels: dict[str, str],
    structured_metadata: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str | None, str | None, str | None]:
    """Extract structured fields, level, trace_id, and span_id from a log entry."""
    structured: dict[str, Any] = {}
    try:
        parsed = json.loads(raw_line)
        if isinstance(parsed, dict):
            structured.update(parsed)
    except json.JSONDecodeError:
        pass

    if isinstance(structured_metadata, dict):
        structured.update(structured_metadata)

    level = (
        structured.get("severity_text")
        or structured.get("level")
        or structured.get("severity")
        or structured.get("detected_level")
        or labels.get("level")
        or labels.get("severity_text")
        or labels.get("detected_level")
    )
    if level is not None:
        level = str(level).strip().upper()

    trace_id = (
        structured.get("trace_id")
        or structured.get("TraceId")
        or structured.get("traceId")
        or structured.get("traceid")
        or labels.get("trace_id")
        or labels.get("TraceId")
    )
    span_id = (
        structured.get("span_id")
        or structured.get("SpanId")
        or structured.get("spanId")
        or structured.get("spanid")
        or labels.get("span_id")
        or labels.get("SpanId")
    )
    return (
        structured,
        level,
        str(trace_id) if trace_id else None,
        str(span_id) if span_id else None,
    )


def parse_loki_volume(vol_raw: Any) -> list[int]:
    """Parse Loki range metric response into per-minute integer bucket counts."""
    if isinstance(vol_raw, list):
        streams = vol_raw
    elif isinstance(vol_raw, dict):
        streams = vol_raw.get("data") or vol_raw.get("result") or []
    else:
        streams = []

    buckets: list[int] = []
    for stream in streams:
        if not isinstance(stream, dict):
            continue
        for entry in stream.get("values", []):
            if isinstance(entry, dict):
                buckets.append(int(float(entry.get("value", 0))))
            elif isinstance(entry, (list, tuple)) and len(entry) > 1:
                buckets.append(int(float(entry[1])))
    return buckets


def parse_loki_levels(lvl_raw: Any) -> dict[str, int]:
    """Parse Loki instant metric level aggregation into level counts."""
    if isinstance(lvl_raw, list):
        items = lvl_raw
    elif isinstance(lvl_raw, dict):
        items = lvl_raw.get("data") or lvl_raw.get("result") or []
    else:
        items = []

    counts: dict[str, int] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        metric = item.get("labels") or item.get("metric") or {}
        lvl = str(metric.get("level") or metric.get("detected_level") or "UNKNOWN").strip().upper()
        raw_val = item.get("value", 0)
        if isinstance(raw_val, (list, tuple)) and len(raw_val) > 1:
            count = int(float(raw_val[1]))
        else:
            count = int(float(raw_val or 0))
        counts[lvl] = counts.get(lvl, 0) + count
    return counts


def parse_loki_logs(logs_raw: Any) -> list[LogEntry]:
    """Parse query_loki_logs raw entries (live grafana-mcp dict or legacy stream list)."""
    entries: list[LogEntry] = []

    if isinstance(logs_raw, dict):
        items = logs_raw.get("data") or logs_raw.get("result") or []
    elif isinstance(logs_raw, list):
        items = logs_raw
    else:
        items = []

    for item in items:
        if not isinstance(item, dict):
            continue
        if "values" not in item and (
            "line" in item or "structuredMetadata" in item or "timestamp" in item
        ):
            labels = {str(k): str(v) for k, v in (item.get("labels") or {}).items()}
            sm = item.get("structuredMetadata") if isinstance(item.get("structuredMetadata"), dict) else None
            ts = str(item.get("timestamp", "")).strip('"')
            line = str(item.get("line") or "")
            structured, lvl, trace_id, span_id = parse_log_entry(line, labels, sm)
            entries.append(
                LogEntry(
                    timestamp=ts,
                    line=line,
                    labels=labels,
                    structured_fields=structured,
                    level=lvl,
                    trace_id=trace_id,
                    span_id=span_id,
                )
            )
        elif "values" in item:
            labels = {
                str(k): str(v)
                for k, v in (item.get("labels") or item.get("stream") or {}).items()
            }
            for raw_entry in item.get("values", []):
                if not isinstance(raw_entry, (list, tuple)) or len(raw_entry) < 2:
                    continue
                ts, line = str(raw_entry[0]), str(raw_entry[1])
                structured, lvl, trace_id, span_id = parse_log_entry(line, labels)
                entries.append(
                    LogEntry(
                        timestamp=ts,
                        line=line,
                        labels=labels,
                        structured_fields=structured,
                        level=lvl,
                        trace_id=trace_id,
                        span_id=span_id,
                    )
                )
    return entries


def _unwrap_otlp_attr_value(val: Any) -> Any:
    if not isinstance(val, dict):
        return val
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in val:
            return val[key]
    if "arrayValue" in val and isinstance(val["arrayValue"], dict):
        return [_unwrap_otlp_attr_value(v) for v in val["arrayValue"].get("values", [])]
    return val


def parse_tempo_search_stats(traces_raw: Any) -> TraceSearchStats:
    """Extract aggregate root-span and root-name stats from tempo_traceql-search output."""
    trace_list = traces_raw if isinstance(traces_raw, list) else (traces_raw or {}).get("traces", [])
    total = 0
    missing_roots = 0
    root_names: list[str] = []
    for t in trace_list or []:
        if not isinstance(t, dict):
            continue
        tid = t.get("traceID") or t.get("trace_id") or ""
        if not tid:
            continue
        total += 1
        root_svc = str(t.get("rootServiceName") or "").strip()
        if not root_svc or root_svc == "<root span not yet received>":
            missing_roots += 1
        root_name = str(t.get("rootTraceName") or "").strip()
        if root_name:
            root_names.append(root_name)
    return TraceSearchStats(
        total_traces=total,
        missing_root_count=missing_roots,
        root_trace_names=root_names,
    )


def parse_tempo_search_traces(traces_raw: Any) -> list[TraceSummary]:
    """Parse tempo_traceql-search output into TraceSummary objects."""
    trace_list = traces_raw if isinstance(traces_raw, list) else (traces_raw or {}).get("traces", [])
    parsed: list[TraceSummary] = []
    for t in trace_list or []:
        if not isinstance(t, dict):
            continue
        tid = t.get("traceID") or t.get("trace_id") or ""
        if not tid:
            continue
        spans: list[SpanSummary] = []
        span_sets = t.get("spanSets") or ([t["spanSet"]] if isinstance(t.get("spanSet"), dict) else [])
        for rs in span_sets:
            for sp in rs.get("spans", []):
                attrs = {
                    a["key"]: _unwrap_otlp_attr_value(a.get("value"))
                    for a in sp.get("attributes", [])
                    if isinstance(a, dict) and "key" in a
                }
                svc = attrs.get("service.name") or t.get("rootServiceName")
                spans.append(
                    SpanSummary(
                        trace_id=tid,
                        span_id=sp.get("spanID", ""),
                        parent_span_id=sp.get("parentSpanID"),
                        name=sp.get("name", t.get("rootTraceName", "")),
                        service_name=str(svc) if svc else None,
                        status_code=sp.get("status", {}).get("code") if isinstance(sp.get("status"), dict) else None,
                        resource_attributes=attrs,
                        span_attributes=attrs,
                    )
                )
        if not spans:
            spans.append(
                SpanSummary(
                    trace_id=tid,
                    span_id=tid,
                    parent_span_id=None,
                    name=t.get("rootTraceName", ""),
                    service_name=t.get("rootServiceName"),
                )
            )
        parsed.append(TraceSummary(trace_id=tid, spans=spans))
    return parsed


def parse_tempo_trace(trace_raw: Any) -> TraceSummary | None:
    """Parse a full trace payload from tempo_get-trace into a TraceSummary."""
    if not isinstance(trace_raw, dict):
        return None

    # Live grafana-mcp tempo_get-trace shape: {"trace": {"traceId": ..., "services": [...]}}
    trace_obj = trace_raw.get("trace")
    if isinstance(trace_obj, dict):
        tid = str(trace_obj.get("traceId") or trace_obj.get("traceID") or "")
        spans: list[SpanSummary] = []
        for svc in trace_obj.get("services", []):
            if not isinstance(svc, dict):
                continue
            sname = svc.get("serviceName")
            res = svc.get("resource") if isinstance(svc.get("resource"), dict) else {}
            for scope in svc.get("scopes", []):
                if not isinstance(scope, dict):
                    continue
                for sp in scope.get("spans", []):
                    if not isinstance(sp, dict):
                        continue
                    status = sp.get("status")
                    status_code = status.get("code") if isinstance(status, dict) else None
                    sattrs = sp.get("attributes") if isinstance(sp.get("attributes"), dict) else {}
                    spans.append(
                        SpanSummary(
                            trace_id=tid,
                            span_id=str(sp.get("spanId") or sp.get("spanID") or ""),
                            parent_span_id=sp.get("parentSpanId") or sp.get("parentSpanID") or None,
                            name=str(sp.get("name", "")),
                            service_name=str(sname) if sname else None,
                            status_code=str(status_code) if status_code else None,
                            resource_attributes=dict(res),
                            span_attributes=dict(sattrs),
                        )
                    )
        if tid and spans:
            return TraceSummary(trace_id=tid, spans=spans)

    # OTLP batches / resourceSpans fallback
    batches = trace_raw.get("batches") or trace_raw.get("resourceSpans") or []
    if isinstance(batches, list) and batches:
        spans = []
        tid = ""
        for batch in batches:
            if not isinstance(batch, dict):
                continue
            res_list = (batch.get("resource") or {}).get("attributes", [])
            res = {
                a["key"]: _unwrap_otlp_attr_value(a.get("value"))
                for a in res_list
                if isinstance(a, dict) and "key" in a
            }
            sname = res.get("service.name")
            for ss in batch.get("scopeSpans") or batch.get("instrumentationLibrarySpans") or []:
                for sp in ss.get("spans", []):
                    tid = tid or str(sp.get("traceId", ""))
                    sattrs = {
                        a["key"]: _unwrap_otlp_attr_value(a.get("value"))
                        for a in sp.get("attributes", [])
                        if isinstance(a, dict) and "key" in a
                    }
                    status = sp.get("status")
                    status_code = status.get("code") if isinstance(status, dict) else None
                    spans.append(
                        SpanSummary(
                            trace_id=tid,
                            span_id=str(sp.get("spanId", "")),
                            parent_span_id=sp.get("parentSpanId") or None,
                            name=str(sp.get("name", "")),
                            service_name=str(sname) if sname else None,
                            status_code=str(status_code) if status_code else None,
                            resource_attributes=res,
                            span_attributes=sattrs,
                        )
                    )
        if tid and spans:
            return TraceSummary(trace_id=tid, spans=spans)

    return None


def _extract_functions_from_dot(dot_text: str) -> list[str]:
    funcs: list[str] = []
    for match in _DOT_LABEL_RE.finditer(dot_text):
        raw_label = match.group(1)
        first_line = raw_label.split("\\n", 1)[0].strip()
        if not first_line or first_line.lower() in {"root", "total"}:
            continue
        funcs.append(first_line)
    return list(dict.fromkeys(funcs))


def parse_pyroscope_result(prof_raw: Any) -> tuple[int, list[str]]:
    """Extract total samples and function names from a query_pyroscope response."""
    if isinstance(prof_raw, str):
        funcs = _extract_functions_from_dot(prof_raw)
        return (len(funcs), funcs[:200])

    if not isinstance(prof_raw, dict):
        return 0, []

    total = int(prof_raw.get("total", 0) or prof_raw.get("numTicks", 0) or 0)
    names = prof_raw.get("names") or prof_raw.get("functions") or []
    funcs = [str(n) for n in names[:200]]

    if not funcs and isinstance(prof_raw.get("profile"), str):
        funcs = _extract_functions_from_dot(prof_raw["profile"])[:200]

    if total == 0:
        metrics_container = prof_raw.get("metrics")
        if isinstance(metrics_container, dict):
            metrics = metrics_container.get("series") or []
        elif isinstance(metrics_container, list):
            metrics = metrics_container
        else:
            metrics = prof_raw.get("series") or []

        if isinstance(metrics, list):
            for series in metrics:
                if not isinstance(series, dict):
                    continue
                for pt in series.get("values") or series.get("points") or []:
                    if isinstance(pt, dict):
                        total += int(float(pt.get("value", 0)))
                    elif isinstance(pt, (list, tuple)) and len(pt) > 1:
                        total += int(float(pt[1]))
        if total == 0 and funcs:
            total = len(funcs)

    return total, funcs
