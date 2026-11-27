"""YAML configuration loading and validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from isc.models import (
    DatasourceConfig,
    LogQualityThresholds,
    MCPConfig,
    SelectorMapping,
    TargetConfig,
)


def parse_selector_spec(raw: Any) -> dict[str, str]:
    """Parse one or more target selectors from string, list, or mapping formats."""
    selectors: dict[str, str] = {}

    if isinstance(raw, str):
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if not parts:
            raise ValueError("Selector string cannot be empty")
        for part in parts:
            if "=" not in part:
                raise ValueError(f"Selector '{part}' must be in 'key=value' format")
            key, val = (p.strip() for p in part.split("=", 1))
            if not key or not val:
                raise ValueError(f"Selector '{part}' must have non-empty key and value")
            selectors[key] = val
        return selectors

    if isinstance(raw, list):
        if not raw:
            raise ValueError("Selector list cannot be empty")
        for item in raw:
            if not isinstance(item, str):
                raise ValueError("Each item in 'selectors' list must be a 'key=value' string")
            selectors.update(parse_selector_spec(item))
        return selectors

    if isinstance(raw, dict):
        if not raw:
            raise ValueError("Selector mapping cannot be empty")
        if set(raw.keys()) == {"key", "value"}:
            key = str(raw.get("key", "")).strip()
            val = str(raw.get("value", "")).strip()
            if not key or not val:
                raise ValueError("Selector {key, value} must have non-empty key and value")
            return {key: val}
        for raw_key, raw_val in raw.items():
            key = str(raw_key).strip()
            val = "" if raw_val is None else str(raw_val).strip()
            if not key or not val:
                raise ValueError(f"Selector '{raw_key}' must have non-empty key and value")
            selectors[key] = val
        return selectors

    raise ValueError(
        "Config 'selector'/'selectors' must be 'k=v' (comma-separated), a list of 'k=v', or a mapping"
    )


def _parse_label_map(raw_map: Any) -> dict[str, str | None]:
    if not isinstance(raw_map, dict):
        return {}
    parsed: dict[str, str | None] = {}
    for k, v in raw_map.items():
        key = str(k).strip()
        if not key:
            continue
        if v is None or str(v).strip() == "":
            parsed[key] = None
        else:
            parsed[key] = str(v).strip()
    return parsed


def load_config(path: str | Path, selector_override: str | list[str] | None = None) -> TargetConfig:
    """Load a TargetConfig from a YAML file."""
    content = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(content, dict):
        raise ValueError("Configuration root must be a YAML mapping")

    if selector_override:
        selectors = parse_selector_spec(selector_override)
    elif "selectors" in content and content["selectors"] is not None:
        selectors = parse_selector_spec(content["selectors"])
    else:
        selectors = parse_selector_spec(content.get("selector"))

    sel_key, sel_val = next(iter(selectors.items()))

    ds_raw = content.get("datasources") or {}
    datasources = DatasourceConfig(
        prometheus_uid=ds_raw.get("prometheus_uid") or ds_raw.get("mimir_uid"),
        loki_uid=ds_raw.get("loki_uid"),
        tempo_uid=ds_raw.get("tempo_uid"),
        pyroscope_uid=ds_raw.get("pyroscope_uid"),
    )

    map_raw = content.get("selector_mapping") or {}
    selector_mapping = SelectorMapping(
        prometheus_label=map_raw.get("prometheus_label"),
        loki_label=map_raw.get("loki_label"),
        tempo_attribute=map_raw.get("tempo_attribute"),
        pyroscope_label=map_raw.get("pyroscope_label"),
        prometheus_labels=_parse_label_map(map_raw.get("prometheus_labels")),
        loki_labels=_parse_label_map(map_raw.get("loki_labels")),
        tempo_attributes=_parse_label_map(map_raw.get("tempo_attributes")),
        pyroscope_labels=_parse_label_map(map_raw.get("pyroscope_labels")),
    )

    lt_raw = content.get("log_thresholds") or {}
    default_lt = LogQualityThresholds()
    log_thresholds = LogQualityThresholds(
        sample_limit=int(lt_raw.get("sample_limit", default_lt.sample_limit)),
        min_logs_per_hour=int(lt_raw.get("min_logs_per_hour", default_lt.min_logs_per_hour)),
        max_logs_per_minute=int(lt_raw.get("max_logs_per_minute", default_lt.max_logs_per_minute)),
        max_debug_ratio=float(lt_raw.get("max_debug_ratio", default_lt.max_debug_ratio)),
        max_error_ratio=float(lt_raw.get("max_error_ratio", default_lt.max_error_ratio)),
        max_duplicate_ratio=float(lt_raw.get("max_duplicate_ratio", default_lt.max_duplicate_ratio)),
        max_boilerplate_ratio=float(
            lt_raw.get("max_boilerplate_ratio", default_lt.max_boilerplate_ratio)
        ),
        min_structured_ratio=float(
            lt_raw.get("min_structured_ratio", default_lt.min_structured_ratio)
        ),
        min_trace_correlation_ratio=float(
            lt_raw.get("min_trace_correlation_ratio", default_lt.min_trace_correlation_ratio)
        ),
        max_metadata_keys=int(lt_raw.get("max_metadata_keys", default_lt.max_metadata_keys)),
        max_metadata_bytes=int(lt_raw.get("max_metadata_bytes", default_lt.max_metadata_bytes)),
        max_nested_json_ratio=float(
            lt_raw.get("max_nested_json_ratio", default_lt.max_nested_json_ratio)
        ),
        max_redundant_metadata_ratio=float(
            lt_raw.get("max_redundant_metadata_ratio", default_lt.max_redundant_metadata_ratio)
        ),
        boilerplate_patterns=list(
            lt_raw.get("boilerplate_patterns", default_lt.boilerplate_patterns)
        ),
    )

    mcp_raw = content.get("mcp") or {}
    default_mcp = MCPConfig()
    mcp_cfg = MCPConfig(
        transport=str(mcp_raw.get("transport", default_mcp.transport)),
        url=mcp_raw.get("url"),
        url_env=str(mcp_raw.get("url_env", default_mcp.url_env)),
        headers=dict(mcp_raw.get("headers") or {}),
        command=str(mcp_raw.get("command", default_mcp.command)),
        args=list(mcp_raw.get("args", default_mcp.args)),
        grafana_url_env=str(mcp_raw.get("grafana_url_env", default_mcp.grafana_url_env)),
        grafana_token_env=str(mcp_raw.get("grafana_token_env", default_mcp.grafana_token_env)),
        extra_env=dict(mcp_raw.get("extra_env", {})),
    )

    default_name = ", ".join(f"{k}={v}" for k, v in selectors.items())
    return TargetConfig(
        name=str(content.get("name") or default_name),
        selector_key=sel_key,
        selector_value=sel_val,
        lookback=str(content.get("lookback", "1h")),
        datasources=datasources,
        selector_mapping=selector_mapping,
        log_thresholds=log_thresholds,
        mcp=mcp_cfg,
        disabled_rules=list(content.get("disabled_rules") or []),
        selectors=selectors,
    )
