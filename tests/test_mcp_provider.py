"""Unit tests for live mcp-grafana query builders and response parsers."""

from __future__ import annotations

from isc.providers.mcp_parsers import (
    build_label_selector,
    build_traceql_selector,
    parse_loki_levels,
    parse_loki_logs,
    parse_loki_volume,
    parse_prometheus_series,
    parse_pyroscope_result,
    parse_tempo_search_stats,
    parse_tempo_trace,
)


def test_query_builders_support_multiple_selectors() -> None:
    matchers = [("appid", "uxeng"), ("service_name", "uxeng-service-location")]
    assert build_label_selector(matchers) == '{appid="uxeng", service_name="uxeng-service-location"}'
    assert (
        build_traceql_selector([("service.name", "uxeng-service-location")])
        == '{ resource.service.name="uxeng-service-location" || span.service.name="uxeng-service-location" }'
    )
    assert (
        build_traceql_selector([("app.id", "uxeng"), ("service.name", "uxeng-service-location")])
        == '{ (resource.app.id="uxeng" || span.app.id="uxeng") && (resource.service.name="uxeng-service-location" || span.service.name="uxeng-service-location") }'
    )


def test_parse_prometheus_live_payload() -> None:
    payload = {
        "data": [
            {"metric": {"__name__": "http_server_duration_milliseconds_count"}, "value": [1795800524.7, "6782"]},
        ]
    }
    series = parse_prometheus_series(
        payload,
        metadata={"http_server_duration_milliseconds_count": [{"type": "counter", "unit": "ms", "help": "HTTP duration"}]},
        label_names=["__name__", "service_name", "deployment_environment", "http_status_code"],
        matcher_labels={"service_name": "uxeng-service-location"},
    )
    assert len(series) == 1
    assert series[0].name == "http_server_duration_milliseconds_count"
    assert series[0].unique_series_count == 6782
    assert series[0].help_text == "HTTP duration"
    assert "deployment_environment" in series[0].labels[0]
    assert series[0].labels[0]["service_name"] == "uxeng-service-location"


def test_parse_loki_live_payloads() -> None:
    vol_payload = {
        "data": [
            {"values": [{"timestamp": "1795794780.000", "value": 301}, {"timestamp": "1795794840.000", "value": 305}]}
        ]
    }
    assert parse_loki_volume(vol_payload) == [301, 305]

    lvl_payload = {
        "data": [
            {"labels": {"detected_level": "Error"}, "value": 132},
            {"labels": {"detected_level": "Information"}, "value": 20379},
        ]
    }
    assert parse_loki_levels(lvl_payload) == {"ERROR": 132, "INFORMATION": 20379}

    logs_payload = {
        "data": [
            {
                "timestamp": '"1795798415045853100"',
                "line": "HTTP GET /api/cities responded 200 in 19 ms",
                "labels": {"appid": "uxeng", "service_name": "uxeng-service-location"},
                "structuredMetadata": {
                    "severity_text": "Information",
                    "TraceId": "c3fe3da98f54bee740724cf51e738c2a",
                    "SpanId": "13d1b08d4279f67e",
                    "Http": '{"direction":"Inbound"}',
                },
            }
        ]
    }
    entries = parse_loki_logs(logs_payload)
    assert len(entries) == 1
    assert entries[0].level == "INFORMATION"
    assert entries[0].trace_id == "c3fe3da98f54bee740724cf51e738c2a"
    assert entries[0].span_id == "13d1b08d4279f67e"
    assert "Http" in entries[0].structured_fields

    # Live grafana-mcp omits "line" when a log record has an empty body
    no_line_payload = {
        "data": [
            {
                "timestamp": '"1795803120000000000"',
                "labels": {"appid": "these", "service_name": "these-service-digital-platform-bff-app"},
                "structuredMetadata": {"detected_level": "Warning", "trace_id": "abc", "span_id": "def"},
            }
        ]
    }
    no_line_entries = parse_loki_logs(no_line_payload)
    assert len(no_line_entries) == 1
    assert no_line_entries[0].line == ""
    assert no_line_entries[0].level == "WARNING"
    assert no_line_entries[0].trace_id == "abc"


def test_parse_tempo_get_trace_live_payload() -> None:
    trace_payload = {
        "trace": {
            "traceId": "cfc1d563190a8146fb89e1e0493d5304",
            "services": [
                {
                    "serviceName": "uxeng-service-location",
                    "resource": {"app.id": "uxeng", "service.version": "1.0.0", "deployment.environment": "prd"},
                    "scopes": [
                        {
                            "name": "Microsoft.AspNetCore",
                            "spans": [
                                {
                                    "spanId": "24b3019e496a379c",
                                    "parentSpanId": "31c65d2c147d7e54",
                                    "name": "GET api/place",
                                    "status": {"code": "STATUS_CODE_UNSET"},
                                    "attributes": {"http.request.method": "GET"},
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    }
    summary = parse_tempo_trace(trace_payload)
    assert summary is not None
    assert summary.trace_id == "cfc1d563190a8146fb89e1e0493d5304"
    assert len(summary.spans) == 1
    assert summary.spans[0].service_name == "uxeng-service-location"
    assert summary.spans[0].resource_attributes["app.id"] == "uxeng"
    assert summary.spans[0].span_attributes["http.request.method"] == "GET"


def test_parse_pyroscope_dot_and_metrics_payload() -> None:
    prof_payload = {
        "profile": 'digraph G { n0 [label="root\\n100%"]; n1 [label="main.Handle\\n40%"]; n2 [label="0x7f123456\\n5%"]; }',
        "metrics": [{"values": [{"value": 120}, {"value": 80}]}],
    }
    total, funcs = parse_pyroscope_result(prof_payload)
    assert total == 200
    assert funcs == ["main.Handle", "0x7f123456"]

    live_payload = {
        "profile": 'digraph G { n1 [label="SearchAsync\\n50%"]; }',
        "metrics": {"series": [{"points": [[1795800000, 1200], [1795800072, 800]]}]},
    }
    live_total, live_funcs = parse_pyroscope_result(live_payload)
    assert live_total == 2000
    assert live_funcs == ["SearchAsync"]


def test_parse_tempo_search_stats() -> None:
    search_payload = {
        "traces": [
            {"traceID": "t1", "rootServiceName": "svc-a", "rootTraceName": "GET /detail/12345"},
            {"traceID": "t2", "rootServiceName": "<root span not yet received>"},
            {"traceID": "t3", "rootServiceName": "svc-a", "rootTraceName": "GET /search/item?kwrd=lamp"},
        ]
    }
    stats = parse_tempo_search_stats(search_payload)
    assert stats.total_traces == 3
    assert stats.missing_root_count == 1
    assert stats.root_trace_names == ["GET /detail/12345", "GET /search/item?kwrd=lamp"]
