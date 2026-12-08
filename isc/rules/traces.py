"""Trace / Span rules (SPA-*) for Tempo OTLP traces."""

from __future__ import annotations

import re

from isc.models import Impact, RuleResult, Signal, SpanSummary, TargetConfig, TelemetryBundle
from isc.rules.base import register_rule, skipped_result

_DYNAMIC_ID_RE = re.compile(
    r"(/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|/\d{3,}|\?[^=\s]+=)"
)


def _has_populated_status(code: str | None) -> bool:
    return bool(code) and str(code).strip().upper() not in {"UNSET", "STATUS_CODE_UNSET"}


def _scoped_spans(bundle: TelemetryBundle, config: TargetConfig) -> list[SpanSummary]:
    """Return spans belonging to target services when service_name selectors are set."""
    all_spans = [s for t in bundle.traces for s in t.spans]
    targets = config.target_service_names()
    if not targets:
        return all_spans
    matched = [s for s in all_spans if s.service_name in targets]
    return matched if matched else all_spans


@register_rule(
    rule_id="SPA-001",
    signal=Signal.TRACES,
    title="Low-cardinality span names",
    impact=Impact.CRITICAL,
    description="Span names must use parameterized route templates, not raw IDs or UUIDs.",
)
def check_span_names(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    spans = _scoped_spans(bundle, config)
    names = [s.name for s in spans] + list(bundle.trace_search_stats.root_trace_names)
    if not names:
        return skipped_result(
            "SPA-001", Signal.TRACES, "Low-cardinality span names", Impact.CRITICAL,
            "No traces collected for target.",
        )

    bad = [name for name in names if _DYNAMIC_ID_RE.search(name)]
    ratio = max(0.0, 1.0 - (len(bad) / len(names)))
    passed = len(bad) == 0
    return RuleResult(
        rule_id="SPA-001",
        signal=Signal.TRACES,
        title="Low-cardinality span names",
        impact=Impact.CRITICAL,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=(
            f"All {len(names)} sampled span/root names use low-cardinality templates."
            if passed
            else f"{len(bad)}/{len(names)} span/root names contain raw IDs, UUIDs, or query strings."
        ),
        evidence=list(dict.fromkeys(bad))[:5],
        remediation="Use parameterized route names (e.g., `GET /orders/{id}`) via HTTP framework instrumentation.",
    )


@register_rule(
    rule_id="SPA-002",
    signal=Signal.TRACES,
    title="Trace context propagation integrity",
    impact=Impact.IMPORTANT,
    description="Multi-span traces should form connected trees without broken parent references.",
)
def check_context_propagation(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    search_stats = bundle.trace_search_stats
    if not bundle.traces and search_stats.total_traces == 0:
        return skipped_result(
            "SPA-002", Signal.TRACES, "Trace context propagation integrity", Impact.IMPORTANT,
            "No traces collected for target.",
        )

    broken: list[str] = []
    full_broken_count = 0
    for trace in bundle.traces:
        span_ids = {s.span_id for s in trace.spans if s.span_id}
        roots = [s for s in trace.spans if not s.parent_span_id]
        orphans = [
            s for s in trace.spans
            if s.parent_span_id and s.parent_span_id not in span_ids and len(trace.spans) > 1
        ]
        if len(trace.spans) > 1 and (len(roots) == 0 or orphans):
            full_broken_count += 1
            broken.append(f"trace {trace.trace_id}: {len(roots)} roots, {len(orphans)} orphan spans")

    full_ratio = max(0.0, 1.0 - (full_broken_count / len(bundle.traces))) if bundle.traces else 1.0
    search_ratio = 1.0
    if search_stats.total_traces > 0 and search_stats.missing_root_count > 0:
        search_ratio = max(0.0, 1.0 - (search_stats.missing_root_count / search_stats.total_traces))
        broken.append(
            f"{search_stats.missing_root_count}/{search_stats.total_traces} searched traces missing root span (<root span not yet received>)"
        )

    ratio = min(full_ratio, search_ratio)
    passed = len(broken) == 0
    checked_count = max(len(bundle.traces), search_stats.total_traces)
    return RuleResult(
        rule_id="SPA-002",
        signal=Signal.TRACES,
        title="Trace context propagation integrity",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=(
            f"All {checked_count} sampled traces have intact parent-child span trees."
            if passed
            else f"Broken context propagation detected ({'; '.join(broken[:2])})."
        ),
        evidence=broken[:5],
        remediation="Ensure W3C `traceparent` header propagation is enabled across HTTP/gRPC/messaging clients.",
    )


@register_rule(
    rule_id="SPA-003",
    signal=Signal.TRACES,
    title="Span semantic attributes & status populated",
    impact=Impact.NORMAL,
    description="Spans should include OTel semantic attributes (http.*, db.*, rpc.*) or status codes.",
)
def check_span_semantics(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    spans = _scoped_spans(bundle, config)
    if not spans:
        return skipped_result(
            "SPA-003", Signal.TRACES, "Span semantic attributes & status populated", Impact.NORMAL,
            "No traces collected for target.",
        )

    rich_spans = [
        s for s in spans
        if _has_populated_status(s.status_code) or any(
            k.startswith(("http.", "db.", "rpc.", "messaging.", "url."))
            for k in s.span_attributes
        )
    ]
    ratio = len(rich_spans) / len(spans)
    passed = ratio >= 0.7
    return RuleResult(
        rule_id="SPA-003",
        signal=Signal.TRACES,
        title="Span semantic attributes & status populated",
        impact=Impact.NORMAL,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=f"{len(rich_spans)}/{len(spans)} spans ({ratio:.0%}) include semantic attributes or status.",
        remediation="Use standard OTel instrumentation libraries so HTTP/DB/RPC semantic attributes are attached.",
    )
