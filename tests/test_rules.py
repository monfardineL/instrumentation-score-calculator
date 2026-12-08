"""Unit tests for instrumentation score rules, engine, and config."""

from __future__ import annotations

import asyncio
from pathlib import Path

from isc.config import load_config, parse_selector_spec
from isc.engine import evaluate_bundle
from isc.models import (
    LogEntry,
    LogStats,
    MetricSeries,
    ProfileSummary,
    Signal,
    SpanSummary,
    TargetConfig,
    TelemetryBundle,
    TraceSearchStats,
    TraceSummary,
)
from isc.providers.fixture import FixtureProvider

ROOT = Path(__file__).resolve().parent.parent


def _base_config() -> TargetConfig:
    return TargetConfig(name="tms-test", selector_key="appid", selector_value="tms")


def test_healthy_fixture_scores_100() -> None:
    cfg = load_config(ROOT / "examples" / "isc.yaml")
    bundle = asyncio.run(FixtureProvider(ROOT / "examples" / "tms_fixture.json").collect(cfg))
    report = evaluate_bundle(bundle, cfg)

    assert report.overall_score == 100.0
    assert all(r.passed for r in report.results)


def test_selector_override() -> None:
    cfg = load_config(ROOT / "examples" / "isc.yaml", selector_override="appid=billing")
    assert cfg.selector_key == "appid"
    assert cfg.selector_value == "billing"
    assert cfg.selectors == {"appid": "billing"}
    assert cfg.mcp.url == "http://localhost:8000/mcp"
    assert cfg.mcp.transport == "auto"
    assert cfg.mcp.headers == {}


def test_unlimited_selectors_and_signal_mapping(tmp_path: Path) -> None:
    assert parse_selector_spec("appid=uxeng,service_name=uxeng-service-location,env=prd") == {
        "appid": "uxeng",
        "service_name": "uxeng-service-location",
        "env": "prd",
    }
    assert parse_selector_spec(["appid=uxeng", "service_name=uxeng-service-location"]) == {
        "appid": "uxeng",
        "service_name": "uxeng-service-location",
    }

    cfg_file = tmp_path / "multi.yaml"
    cfg_file.write_text(
        """
selectors:
  appid: uxeng
  service_name: uxeng-service-location
  env: prd
selector_mapping:
  prometheus_labels:
    appid: null
    service_name: service_name
  tempo_attributes:
    appid: app.id
    service_name: service.name
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.selector_display == "appid=uxeng, service_name=uxeng-service-location, env=prd"
    assert cfg.matchers_for(Signal.METRICS) == [("service_name", "uxeng-service-location"), ("env", "prd")]
    assert cfg.matchers_for(Signal.TRACES) == [
        ("app.id", "uxeng"),
        ("service.name", "uxeng-service-location"),
        ("env", "prd"),
    ]

    cfg_override = load_config(cfg_file, selector_override=["appid=uxeng", "service_name=uxeng-service-api"])
    assert cfg_override.selectors == {"appid": "uxeng", "service_name": "uxeng-service-api"}


def test_log_quality_failures() -> None:
    cfg = _base_config()
    noisy_logs = [
        LogEntry(
            timestamp="2026-11-17T12:00:00Z",
            line="GET /healthz 200 OK",
            labels={},
            structured_fields={},
            level="DEBUG",
        )
        for _ in range(10)
    ]
    noisy_logs.append(
        LogEntry(
            timestamp="2026-11-17T12:00:01Z",
            line="Authorization: Bearer super_secret_token_12345",
            labels={},
            structured_fields={},
            level="ERROR",
        )
    )
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="tms",
        lookback="1h",
        logs=noisy_logs,
        log_stats=LogStats(
            total_lines=1000,
            total_bytes=50000,
            buckets_per_minute=[0, 0, 0, 0, 0, 0, 950, 50],
            level_counts={"DEBUG": 700, "ERROR": 300},
        ),
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}

    assert not by_id["LOG-001"].passed  # unstructured & missing metadata
    assert not by_id["LOG-002"].passed  # no trace correlation
    assert not by_id["LOG-003"].passed  # leaked Bearer token
    assert not by_id["LOG-004"].passed  # intermittent 0s + spike
    assert not by_id["LOG-005"].passed  # DEBUG + ERROR ratio too high
    assert not by_id["LOG-006"].passed  # healthz boilerplate + duplicates


def test_log_003_scans_structured_fields_and_allows_redacted() -> None:
    cfg = _base_config()
    bad_bundle = TelemetryBundle(
        target_key="appid",
        target_value="tms",
        lookback="1h",
        logs=[
            LogEntry(
                timestamp="2026-11-27T12:00:00Z",
                line="User login succeeded",
                labels={"appid": "tms", "service_name": "svc"},
                structured_fields={"api_key": "live_secret_value_987654", "msg": "User login succeeded"},
                level="INFO",
            )
        ],
    )
    bad_report = evaluate_bundle(bad_bundle, cfg)
    assert not {r.rule_id: r for r in bad_report.results}["LOG-003"].passed

    redacted_bundle = TelemetryBundle(
        target_key="appid",
        target_value="tms",
        lookback="1h",
        logs=[
            LogEntry(
                timestamp="2026-11-27T12:00:00Z",
                line="User login succeeded",
                labels={"appid": "tms", "service_name": "svc"},
                structured_fields={"api_key": "[REDACTED]", "msg": "User login succeeded"},
                level="INFO",
            )
        ],
    )
    ok_report = evaluate_bundle(redacted_bundle, cfg)
    assert {r.rule_id: r for r in ok_report.results}["LOG-003"].passed


def test_log_005_normalizes_dotnet_levels() -> None:
    cfg = _base_config()
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="uxeng",
        lookback="1h",
        logs=[
            LogEntry(
                timestamp="2026-11-27T12:00:00Z",
                line="HTTP GET /api/cities responded 200",
                labels={"appid": "uxeng", "service_name": "uxeng-service-location"},
                structured_fields={"msg": "ok", "level": "Information"},
                level="INFORMATION",
                trace_id="t1",
                span_id="s1",
            )
        ],
        log_stats=LogStats(
            total_lines=1000,
            buckets_per_minute=[100] * 10,
            level_counts={"INFORMATION": 950, "WARNING": 40, "ERR": 10},
        ),
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert by_id["LOG-005"].passed


def test_log_007_and_uxeng_fixture() -> None:
    cfg = load_config(ROOT / "examples" / "uxeng_location.yaml")
    bundle = asyncio.run(FixtureProvider(ROOT / "examples" / "uxeng_location_fixture.json").collect(cfg))
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}

    assert report.selector == "appid=uxeng, service_name=uxeng-service-location"
    assert by_id["RES-001"].passed
    assert by_id["LOG-005"].passed
    assert not by_id["LOG-007"].passed
    assert "nested" in " ".join(by_id["LOG-007"].evidence).lower()
    assert by_id["SPA-001"].passed
    assert by_id["SPA-003"].passed


def test_res_001_rejects_unknown_service_placeholder() -> None:
    cfg = _base_config()
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="uxeng",
        lookback="1h",
        metrics=[MetricSeries(name="http_server_duration_milliseconds_count", labels=[{"service_name": "unknown_service:node"}])],
    )
    report = evaluate_bundle(bundle, cfg)
    res001 = {r.rule_id: r for r in report.results}["RES-001"]
    assert not res001.passed
    assert "unknown_service:node" in res001.evidence


def test_spa_rules_scope_to_target_service() -> None:
    cfg = TargetConfig(
        name="uxeng-loc",
        selectors={"appid": "uxeng", "service_name": "uxeng-service-location"},
    )
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="uxeng",
        lookback="1h",
        traces=[
            TraceSummary(
                trace_id="t1",
                spans=[
                    SpanSummary(
                        trace_id="t1",
                        span_id="s1",
                        parent_span_id=None,
                        name="GET /orders/123456",
                        service_name="other-upstream-service",
                        span_attributes={},
                    ),
                    SpanSummary(
                        trace_id="t1",
                        span_id="s2",
                        parent_span_id="s1",
                        name="GET api/place",
                        service_name="uxeng-service-location",
                        status_code="STATUS_CODE_UNSET",
                        span_attributes={"http.request.method": "GET"},
                    ),
                ],
            )
        ],
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert by_id["SPA-001"].passed
    assert by_id["SPA-003"].passed


def test_metric_trace_and_profiling_failures() -> None:
    cfg = _base_config()
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="tms",
        lookback="1h",
        metrics=[
            MetricSeries(
                name="bad_counter",
                metric_type="counter",
                labels=[{"appid": "tms", "user_id": "123"}],
                unique_series_count=6000,
            )
        ],
        traces=[
            TraceSummary(
                trace_id="t1",
                spans=[
                    SpanSummary(
                        trace_id="t1",
                        span_id="s1",
                        parent_span_id="missing_parent",
                        name="GET /users/12345",
                    ),
                    SpanSummary(
                        trace_id="t1",
                        span_id="s2",
                        parent_span_id="missing_root",
                        name="GET /users/67890",
                    ),
                ],
            )
        ],
        profiling=ProfileSummary(
            profile_types=["process_cpu"],
            sample_functions=["0x7f123456", "[unknown]"],
            total_samples=100,
        ),
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}

    assert not by_id["MET-001"].passed
    assert not by_id["MET-002"].passed
    assert not by_id["MET-003"].passed
    assert not by_id["SPA-001"].passed
    assert not by_id["SPA-002"].passed
    assert not by_id["PRO-002"].passed
    assert not by_id["PRO-003"].passed


def test_res_scoping_and_res_004_consistency() -> None:
    cfg = TargetConfig(
        name="web-front",
        selectors={"appid": "these", "service_name": "these-service-digital-platform-web-front"},
    )
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="these",
        lookback="1h",
        traces=[
            TraceSummary(
                trace_id="t1",
                spans=[
                    SpanSummary(
                        trace_id="t1",
                        span_id="s1",
                        parent_span_id=None,
                        name="GET /",
                        service_name="uxeng-gui-front",
                        resource_attributes={"service.name": "uxeng-gui-front", "service.version": "1.0.0"},
                    ),
                    SpanSummary(
                        trace_id="t1",
                        span_id="s2",
                        parent_span_id="s1",
                        name="GET /home",
                        service_name="these-service-digital-platform-web-front",
                        resource_attributes={
                            "service.name": "these-service-digital-platform-web-front",
                            "language": "jav",
                            "telemetry.sdk.language": "dotnet",
                            "deployment.environment": "prd",
                            "domain": "dev",
                            "service.instance.id": "these-service-digital-platform-web-front-prd",
                        },
                        span_attributes={"http.request.method": "GET"},
                    ),
                ],
            )
        ],
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert not by_id["RES-002"].passed  # must not inherit uxeng-gui-front's service.version
    assert not by_id["RES-004"].passed
    assert by_id["RES-004"].score_ratio == 0.0
    assert len(by_id["RES-004"].evidence) == 3


def test_met_003_no_dilution_across_runtime_metrics() -> None:
    cfg = _base_config()
    metrics = [
        MetricSeries(name=f"dotnet_gauge_{i}", labels=[{"appid": "these"}], unique_series_count=8)
        for i in range(48)
    ]
    metrics.append(
        MetricSeries(
            name="http_server_request_duration_seconds_bucket",
            labels=[{"appid": "these"}],
            unique_series_count=14895,
        )
    )
    bundle = TelemetryBundle(target_key="appid", target_value="these", lookback="1h", metrics=metrics)
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert not by_id["MET-003"].passed
    assert by_id["MET-003"].score_ratio == 0.0
    assert report.overall_score <= 70.0  # hard CRITICAL failure cap


def test_log_005_zero_info_and_log_006_templates() -> None:
    cfg = _base_config()
    logs = [
        LogEntry(
            timestamp="2026-12-03T12:00:00Z",
            line=f"An invalid cache buster value a{i:07x} was detected for bundle js_{i}",
            labels={"appid": "these", "service_name": "web-front"},
            structured_fields={
                "_OriginalFormat_": "An invalid cache buster value {val} was detected",
                "val": f"a{i:07x}",
            },
            level="WARNING",
            trace_id="t1",
            span_id="s1",
        )
        for i in range(20)
    ]
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="these",
        lookback="1h",
        logs=logs,
        log_stats=LogStats(
            total_lines=100,
            buckets_per_minute=[10] * 10,
            level_counts={"WARN": 75, "ERROR": 25},
        ),
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert not by_id["LOG-005"].passed
    assert any("No INFO logs" in ev for ev in by_id["LOG-005"].evidence)
    assert by_id["LOG-005"].score_ratio < 0.5
    assert not by_id["LOG-006"].passed
    assert "duplicates: 95%" in by_id["LOG-006"].summary


def test_spa_search_stats_and_unset_status_and_partial_crit_cap() -> None:
    cfg = _base_config()
    bundle = TelemetryBundle(
        target_key="appid",
        target_value="these",
        lookback="1h",
        traces=[
            TraceSummary(
                trace_id="t1",
                spans=[
                    SpanSummary(
                        trace_id="t1",
                        span_id="s1",
                        parent_span_id=None,
                        name="POST",
                        service_name="svc",
                        status_code="STATUS_CODE_UNSET",
                        span_attributes={},
                    )
                ],
            )
        ],
        trace_search_stats=TraceSearchStats(
            total_traces=10,
            missing_root_count=4,
            root_trace_names=["GET /detail/601482536", "GET /search/lamp?kwrd=lamp", "GET /home"],
        ),
    )
    report = evaluate_bundle(bundle, cfg)
    by_id = {r.rule_id: r for r in report.results}
    assert not by_id["SPA-001"].passed
    assert by_id["SPA-001"].score_ratio > 0.0
    assert not by_id["SPA-002"].passed
    assert by_id["SPA-002"].score_ratio == 0.6
    assert not by_id["SPA-003"].passed  # STATUS_CODE_UNSET must not count as populated
    assert report.overall_score <= 85.0  # partial CRITICAL failure cap
