"""Resource attribute rules (RES-*) aligned with OTel semantic conventions."""

from __future__ import annotations

from isc.models import Impact, RuleResult, Signal, TargetConfig, TelemetryBundle
from isc.rules.base import register_rule, skipped_result


def _collect_resource_keys(bundle: TelemetryBundle) -> tuple[set[str], int]:
    """Gather observed resource/label keys across signals and count non-empty signals."""
    keys: set[str] = set()
    signals_present = 0

    if bundle.metrics:
        signals_present += 1
        for m in bundle.metrics:
            for lbl in m.labels:
                keys.update(lbl.keys())

    if bundle.logs:
        signals_present += 1
        for log in bundle.logs:
            keys.update(log.labels.keys())
            keys.update(log.structured_fields.keys())
            res = log.structured_fields.get("resource")
            if isinstance(res, dict):
                keys.update(res.keys())

    if bundle.traces:
        signals_present += 1
        for trace in bundle.traces:
            for span in trace.spans:
                if span.service_name:
                    keys.add("service.name")
                keys.update(span.resource_attributes.keys())

    return keys, signals_present


_SERVICE_NAME_KEYS = ("service.name", "service_name", "exported_service_name")


def _is_placeholder_service_name(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    lower = s.lower()
    return lower.startswith("unknown_service") or "${" in s or s == "present"


def _collect_service_names(bundle: TelemetryBundle) -> list[str]:
    names: list[str] = []
    for m in bundle.metrics:
        for lbl in m.labels:
            for k in _SERVICE_NAME_KEYS:
                if k in lbl and lbl[k] is not None:
                    names.append(str(lbl[k]))
    for log in bundle.logs:
        for k in ("service.name", "service_name"):
            if k in log.labels and log.labels[k] is not None:
                names.append(str(log.labels[k]))
            if k in log.structured_fields and log.structured_fields[k] is not None:
                names.append(str(log.structured_fields[k]))
        res = log.structured_fields.get("resource")
        if isinstance(res, dict):
            for k in ("service.name", "service_name"):
                if k in res and res[k] is not None:
                    names.append(str(res[k]))
    for trace in bundle.traces:
        for span in trace.spans:
            if span.service_name:
                names.append(span.service_name)
            for k in ("service.name", "service_name"):
                if k in span.resource_attributes and span.resource_attributes[k] is not None:
                    names.append(str(span.resource_attributes[k]))
    return names


@register_rule(
    rule_id="RES-001",
    signal=Signal.RESOURCE,
    title="service.name resource attribute present",
    impact=Impact.CRITICAL,
    description="Telemetry must identify the emitting service via service.name (or service_name).",
)
def check_service_name(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    keys, signals_present = _collect_resource_keys(bundle)
    if signals_present == 0:
        return skipped_result(
            "RES-001", Signal.RESOURCE, "service.name resource attribute present", Impact.CRITICAL,
            "No telemetry signals collected to evaluate resource attributes.",
        )

    has_key = any(k in keys for k in _SERVICE_NAME_KEYS)
    observed = _collect_service_names(bundle)
    real_values = [v for v in observed if v.strip() != "present"]
    invalid = sorted({v for v in real_values if _is_placeholder_service_name(v)})
    valid = sorted({v for v in real_values if not _is_placeholder_service_name(v)})

    if not has_key:
        passed = False
        score_ratio = 0.0
        summary = "Missing service.name / service_name across signals."
        evidence: list[str] = []
    elif invalid and not valid:
        passed = False
        score_ratio = 0.0
        summary = f"service.name uses unset/placeholder value(s): {', '.join(invalid[:3])}."
        evidence = invalid[:5]
    elif invalid:
        passed = False
        score_ratio = 0.5
        summary = f"service.name present ({', '.join(valid[:3])}) but also saw placeholder(s): {', '.join(invalid[:3])}."
        evidence = invalid[:5]
    else:
        passed = True
        score_ratio = 1.0
        summary = (
            f"service.name is present ({', '.join(valid[:3])})."
            if valid
            else "service.name is present."
        )
        evidence = []

    return RuleResult(
        rule_id="RES-001",
        signal=Signal.RESOURCE,
        title="service.name resource attribute present",
        impact=Impact.CRITICAL,
        passed=passed,
        score_ratio=score_ratio,
        summary=summary,
        evidence=evidence,
        remediation="Configure a real OTel Resource attribute `service.name` in your SDK or OTLP Collector resource processor.",
    )


@register_rule(
    rule_id="RES-002",
    signal=Signal.RESOURCE,
    title="service.version resource attribute present",
    impact=Impact.NORMAL,
    description="Telemetry should include service.version to correlate regressions with releases.",
)
def check_service_version(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    keys, signals_present = _collect_resource_keys(bundle)
    if signals_present == 0:
        return skipped_result(
            "RES-002", Signal.RESOURCE, "service.version resource attribute present", Impact.NORMAL,
            "No telemetry signals collected.",
        )

    has_version = any(k in keys for k in ("service.version", "service_version", "version"))
    return RuleResult(
        rule_id="RES-002",
        signal=Signal.RESOURCE,
        title="service.version resource attribute present",
        impact=Impact.NORMAL,
        passed=has_version,
        score_ratio=1.0 if has_version else 0.0,
        summary="service.version is present." if has_version else "Missing service.version attribute.",
        remediation="Set `service.version` via OTEL_RESOURCE_ATTRIBUTES or build-time injection.",
    )


@register_rule(
    rule_id="RES-003",
    signal=Signal.RESOURCE,
    title="deployment.environment attribute present",
    impact=Impact.IMPORTANT,
    description="Telemetry should identify deployment.environment (or env) to separate contexts.",
)
def check_deployment_env(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    keys, signals_present = _collect_resource_keys(bundle)
    if signals_present == 0:
        return skipped_result(
            "RES-003", Signal.RESOURCE, "deployment.environment attribute present", Impact.IMPORTANT,
            "No telemetry signals collected.",
        )

    has_env = any(
        k in keys
        for k in ("deployment.environment", "deployment.environment.name", "deployment_environment", "env", "environment")
    )
    return RuleResult(
        rule_id="RES-003",
        signal=Signal.RESOURCE,
        title="deployment.environment attribute present",
        impact=Impact.IMPORTANT,
        passed=has_env,
        score_ratio=1.0 if has_env else 0.0,
        summary="deployment.environment is present." if has_env else "Missing deployment.environment attribute.",
        remediation="Add `deployment.environment` in your OTLP Collector resource processor or OTEL_RESOURCE_ATTRIBUTES.",
    )
