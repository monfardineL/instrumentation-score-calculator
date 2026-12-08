"""Resource attribute rules (RES-*) aligned with OTel semantic conventions."""

from __future__ import annotations

from typing import Any

from isc.models import Impact, RuleResult, Signal, SpanSummary, TargetConfig, TelemetryBundle
from isc.rules.base import register_rule, skipped_result

_SERVICE_NAME_KEYS = ("service.name", "service_name", "exported_service_name")

_LANG_ALIASES = {
    "jav": "java",
    "java": "java",
    "dotnet": "dotnet",
    "csharp": "dotnet",
    "c#": "dotnet",
    "node": "nodejs",
    "nodejs": "nodejs",
    "js": "nodejs",
    "javascript": "nodejs",
    "py": "python",
    "python": "python",
    "go": "go",
    "golang": "go",
}
_PROD_ENVS = {"prd", "prod", "production"}
_NONPROD_ENVS = {"dev", "development", "stg", "staging", "uat", "test", "qa", "npr"}


def _scoped_trace_spans(bundle: TelemetryBundle, config: TargetConfig) -> list[SpanSummary]:
    """Return spans belonging to target services when service_name selectors are set."""
    all_spans = [s for t in bundle.traces for s in t.spans]
    targets = config.target_service_names()
    if not targets:
        return all_spans
    matched = [s for s in all_spans if s.service_name in targets]
    return matched if matched else all_spans


def _collect_resource_keys(bundle: TelemetryBundle, config: TargetConfig) -> tuple[set[str], int]:
    """Gather observed resource/label keys across target-scoped signals and count non-empty signals."""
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
        for span in _scoped_trace_spans(bundle, config):
            if span.service_name:
                keys.add("service.name")
            keys.update(span.resource_attributes.keys())

    return keys, signals_present


def _is_placeholder_service_name(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    lower = s.lower()
    return lower.startswith("unknown_service") or "${" in s or s == "present"


def _collect_service_names(bundle: TelemetryBundle, config: TargetConfig) -> list[str]:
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
    for span in _scoped_trace_spans(bundle, config):
        if span.service_name:
            names.append(span.service_name)
        for k in ("service.name", "service_name"):
            if k in span.resource_attributes and span.resource_attributes[k] is not None:
                names.append(str(span.resource_attributes[k]))
    return names


def _collect_resource_values(bundle: TelemetryBundle, config: TargetConfig) -> dict[str, set[str]]:
    """Collect distinct non-placeholder resource/label values across target-scoped signals."""
    values: dict[str, set[str]] = {}

    def _add(k: str, v: Any) -> None:
        if v is None:
            return
        sv = str(v).strip()
        if not sv or sv == "present":
            return
        values.setdefault(k, set()).add(sv)

    for m in bundle.metrics:
        for lbl in m.labels:
            for k, v in lbl.items():
                _add(k, v)

    for log in bundle.logs:
        for k, v in log.labels.items():
            _add(k, v)
        for k, v in log.structured_fields.items():
            if isinstance(v, dict) and k == "resource":
                for rk, rv in v.items():
                    _add(rk, rv)
            elif not isinstance(v, (dict, list)):
                _add(k, v)

    for span in _scoped_trace_spans(bundle, config):
        if span.service_name:
            _add("service.name", span.service_name)
        for k, v in span.resource_attributes.items():
            if not isinstance(v, (dict, list)):
                _add(k, v)

    return values


@register_rule(
    rule_id="RES-001",
    signal=Signal.RESOURCE,
    title="service.name resource attribute present",
    impact=Impact.CRITICAL,
    description="Telemetry must identify the emitting service via service.name (or service_name).",
)
def check_service_name(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    keys, signals_present = _collect_resource_keys(bundle, config)
    if signals_present == 0:
        return skipped_result(
            "RES-001", Signal.RESOURCE, "service.name resource attribute present", Impact.CRITICAL,
            "No telemetry signals collected to evaluate resource attributes.",
        )

    has_key = any(k in keys for k in _SERVICE_NAME_KEYS)
    observed = _collect_service_names(bundle, config)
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
    keys, signals_present = _collect_resource_keys(bundle, config)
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
    keys, signals_present = _collect_resource_keys(bundle, config)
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


@register_rule(
    rule_id="RES-004",
    signal=Signal.RESOURCE,
    title="Resource attribute accuracy & consistency",
    impact=Impact.IMPORTANT,
    description="Resource attributes should be consistent across SDK/language, environment/domain, and unique instance IDs.",
)
def check_resource_consistency(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    _, signals_present = _collect_resource_keys(bundle, config)
    if signals_present == 0:
        return skipped_result(
            "RES-004", Signal.RESOURCE, "Resource attribute accuracy & consistency", Impact.IMPORTANT,
            "No telemetry signals collected.",
        )

    vals = _collect_resource_values(bundle, config)
    issues: list[str] = []

    raw_langs = vals.get("language", set())
    raw_sdks = vals.get("telemetry.sdk.language", set()) | vals.get("telemetry_sdk_language", set())
    if raw_langs and raw_sdks:
        norm_langs = {_LANG_ALIASES.get(v.lower(), v.lower()) for v in raw_langs}
        norm_sdks = {_LANG_ALIASES.get(v.lower(), v.lower()) for v in raw_sdks}
        if not (norm_langs & norm_sdks):
            issues.append(
                f"Mismatched language={sorted(raw_langs)} vs telemetry.sdk.language={sorted(raw_sdks)}."
            )

    raw_envs = (
        vals.get("deployment.environment", set())
        | vals.get("deployment.environment.name", set())
        | vals.get("deployment_environment", set())
    )
    raw_domains = vals.get("domain", set())
    if raw_envs and raw_domains:
        env_lower = {v.lower() for v in raw_envs}
        dom_lower = {v.lower() for v in raw_domains}
        if ((env_lower & _PROD_ENVS) and (dom_lower & _NONPROD_ENVS)) or (
            (env_lower & _NONPROD_ENVS) and (dom_lower & _PROD_ENVS)
        ):
            issues.append(
                f"Contradictory deployment.environment={sorted(raw_envs)} vs domain={sorted(raw_domains)}."
            )

    inst_ids = vals.get("service.instance.id", set()) | vals.get("service_instance_id", set())
    pod_names = vals.get("k8s.pod.name", set()) | vals.get("k8s_pod_name", set())
    svc_names = vals.get("service.name", set()) | vals.get("service_name", set())
    if inst_ids:
        static_against_pods = len(inst_ids) == 1 and len(pod_names) >= 2
        static_matches_svc = False
        for iid in inst_ids:
            iid_l = iid.lower()
            for sn in svc_names:
                sn_l = sn.lower()
                if iid_l == sn_l or any(iid_l == f"{sn_l}-{ev.lower()}" for ev in raw_envs):
                    static_matches_svc = True
                    break
        if static_against_pods or static_matches_svc:
            issues.append(
                f"Non-unique/static service.instance.id ({', '.join(sorted(inst_ids)[:3])}) instead of per-instance UUID/pod."
            )

    passed = len(issues) == 0
    score_ratio = 1.0 if passed else max(0.0, round(1.0 - 0.35 * len(issues), 2))
    return RuleResult(
        rule_id="RES-004",
        signal=Signal.RESOURCE,
        title="Resource attribute accuracy & consistency",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=score_ratio,
        summary=(
            "Resource attributes are consistent across signals."
            if passed
            else f"Detected {len(issues)} resource attribute consistency issue(s)."
        ),
        evidence=issues[:5],
        remediation="Fix mismatched `language`/`domain` resource tags and set `service.instance.id` to a unique pod/UUID per replica.",
    )
