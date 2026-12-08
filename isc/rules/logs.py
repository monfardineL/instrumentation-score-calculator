"""Log quality rules (LOG-*) for Loki OTLP logs."""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from isc.models import Impact, LogEntry, RuleResult, Signal, TargetConfig, TelemetryBundle
from isc.rules.base import register_rule, skipped_result

_SECRET_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['\"]?[^\s'\"]{6,}", re.IGNORECASE),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|api_?key|access_?token|refresh_?token|private_?key|authorization)",
    re.IGNORECASE,
)
_REDACTED_VAL_RE = re.compile(r"^(\*+|\[?redacted\]?|xxx+|null|none|<redacted>)$", re.IGNORECASE)

_STANDARD_LEVELS = {"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "CRITICAL"}
_LEVEL_ALIASES = {
    "INFORMATION": "INFO",
    "WARNING": "WARN",
    "WRN": "WARN",
    "ERR": "ERROR",
    "DBG": "DEBUG",
    "VRB": "TRACE",
    "VERBOSE": "TRACE",
    "FTL": "FATAL",
    "CRIT": "CRITICAL",
}

_TRACE_INFRA_BLOAT_KEYS = {
    "http",
    "http_direction",
    "http_duration",
    "http_origin",
    "http_startdate",
    "http_status",
    "http_target_api",
    "http_target_method",
    "http_target_uri",
    "azure_resourcegroup_name",
    "azure_vm_name",
    "azure_vm_scaleset_name",
    "azure_vm_size",
    "k8s_deployment_uid",
    "k8s_pod_uid",
    "k8s_replicaset_uid",
    "customersession",
    "customersessionid",
    "customerip",
    "customeripaddress",
    "data",
}

_SEMANTIC_ALIAS_PAIRS = (
    ("customerip", "customeripaddress"),
    ("customersession", "customersessionid"),
    ("httpduration", "duration"),
    ("httpstatus", "status"),
    ("httptargeturi", "url"),
    ("httptargetmethod", "method"),
)


_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_QUERY_STR_RE = re.compile(r"\?[^\s]+")
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{6,}\b")
_NUM_TOKEN_RE = re.compile(r"\b\d+\b")


def _extract_message(entry: LogEntry) -> str:
    """Return the core message text of a log entry for noise/duplicate analysis."""
    if entry.structured_fields:
        for key in ("msg", "message", "body", "log"):
            val = entry.structured_fields.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return entry.line.strip()


def _extract_message_template(entry: LogEntry) -> str:
    """Return a normalized message template to catch parameterized/hash-varying log spam."""
    if entry.structured_fields:
        for key in ("_OriginalFormat_", "MessageTemplate", "message_template"):
            val = entry.structured_fields.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    msg = _extract_message(entry)
    msg = _UUID_RE.sub("<uuid>", msg)
    msg = _QUERY_STR_RE.sub("<query>", msg)
    msg = _IPV4_RE.sub("<ip>", msg)
    msg = _HEX_TOKEN_RE.sub("<hex>", msg)
    msg = _NUM_TOKEN_RE.sub("<num>", msg)
    return msg


def _iter_structured_kv(fields: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Flatten structured_fields key/value strings for secret scanning."""
    pairs: list[tuple[str, str]] = []
    for k, v in fields.items():
        full_key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            pairs.extend(_iter_structured_kv(v, full_key))
        elif isinstance(v, list):
            for idx, item in enumerate(v):
                if isinstance(item, dict):
                    pairs.extend(_iter_structured_kv(item, f"{full_key}[{idx}]"))
                elif item is not None:
                    pairs.append((full_key, str(item)))
        elif v is not None:
            pairs.append((full_key, str(v)))
    return pairs


def _is_nested_json_value(value: Any) -> bool:
    if isinstance(value, (dict, list)):
        return len(json.dumps(value, ensure_ascii=False)) >= 32
    if isinstance(value, str):
        s = value.strip()
        return len(s) >= 32 and (
            (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))
        )
    return False


def _detect_duplicate_aliases(keys: list[str]) -> list[str]:
    """Detect casing/separator duplicates or known synonymous field pairs within one log."""
    norm_groups: dict[str, list[str]] = {}
    for k in keys:
        norm = re.sub(r"[^a-z0-9]", "", k.lower())
        if norm:
            norm_groups.setdefault(norm, []).append(k)

    duplicates: list[str] = []
    for group in norm_groups.values():
        if len(group) > 1:
            duplicates.append("/".join(sorted(group)))

    norm_to_orig = {norm: origs[0] for norm, origs in norm_groups.items()}
    for left, right in _SEMANTIC_ALIAS_PAIRS:
        if left in norm_to_orig and right in norm_to_orig:
            duplicates.append(f"{norm_to_orig[left]}/{norm_to_orig[right]}")

    return duplicates


@register_rule(
    rule_id="LOG-001",
    signal=Signal.LOGS,
    title="Structured logging and OTel metadata attached",
    impact=Impact.IMPORTANT,
    description="Logs should be structured (JSON/fields) and carry OTel resource/stream metadata.",
)
def check_log_structure_and_metadata(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    if not bundle.logs:
        return skipped_result(
            "LOG-001", Signal.LOGS, "Structured logging and OTel metadata attached", Impact.IMPORTANT,
            "No sampled logs collected for target.",
        )

    th = config.log_thresholds
    target_log_labels = {k for k, _ in config.matchers_for(Signal.LOGS)}
    structured_count = sum(1 for log in bundle.logs if len(log.structured_fields) >= 2)
    metadata_count = sum(
        1
        for log in bundle.logs
        if len(log.labels) >= 1 and (
            "service.name" in log.labels
            or "service_name" in log.labels
            or "service.name" in log.structured_fields
            or "service_name" in log.structured_fields
            or any(lbl in log.labels for lbl in target_log_labels)
        )
    )

    struct_ratio = structured_count / len(bundle.logs)
    meta_ratio = metadata_count / len(bundle.logs)
    combined = (struct_ratio + meta_ratio) / 2.0
    passed = struct_ratio >= th.min_structured_ratio and meta_ratio >= 0.9

    evidence: list[str] = []
    if struct_ratio < th.min_structured_ratio:
        evidence.append(f"Structured JSON logs: {struct_ratio:.0%} (target >= {th.min_structured_ratio:.0%})")
    if meta_ratio < 0.9:
        evidence.append(f"Logs with service/target metadata: {meta_ratio:.0%} (target >= 90%)")

    return RuleResult(
        rule_id="LOG-001",
        signal=Signal.LOGS,
        title="Structured logging and OTel metadata attached",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=round(combined, 2),
        summary=f"Structured: {struct_ratio:.0%}, metadata attached: {meta_ratio:.0%} across {len(bundle.logs)} sampled logs.",
        evidence=evidence,
        remediation="Emit JSON logs and configure the OTLP Collector Loki exporter to preserve resource attributes as labels/structured metadata.",
    )


@register_rule(
    rule_id="LOG-002",
    signal=Signal.LOGS,
    title="Log-to-trace correlation (trace_id / span_id)",
    impact=Impact.IMPORTANT,
    description="Logs should carry trace_id and span_id for correlation with Tempo traces.",
)
def check_log_trace_correlation(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    if not bundle.logs:
        return skipped_result(
            "LOG-002", Signal.LOGS, "Log-to-trace correlation (trace_id / span_id)", Impact.IMPORTANT,
            "No sampled logs collected for target.",
        )

    th = config.log_thresholds
    correlated = sum(1 for log in bundle.logs if log.trace_id and log.span_id)
    ratio = correlated / len(bundle.logs)
    passed = ratio >= th.min_trace_correlation_ratio
    return RuleResult(
        rule_id="LOG-002",
        signal=Signal.LOGS,
        title="Log-to-trace correlation (trace_id / span_id)",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=round(min(1.0, ratio / max(th.min_trace_correlation_ratio, 0.01)), 2),
        summary=f"{correlated}/{len(bundle.logs)} sampled logs ({ratio:.0%}) include both trace_id and span_id.",
        evidence=[] if passed else [f"Target correlation ratio is >= {th.min_trace_correlation_ratio:.0%}"],
        remediation="Use OTel logging bridge/appender so active span context (trace_id, span_id) is injected into log records.",
    )


@register_rule(
    rule_id="LOG-003",
    signal=Signal.LOGS,
    title="No sensitive data or credentials in logs",
    impact=Impact.CRITICAL,
    description="Logs must not expose bearer tokens, passwords, API keys, or private keys in lines or structured metadata.",
)
def check_log_secrets(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    if not bundle.logs:
        return skipped_result(
            "LOG-003", Signal.LOGS, "No sensitive data or credentials in logs", Impact.CRITICAL,
            "No sampled logs collected for target.",
        )

    flagged: list[str] = []
    for log in bundle.logs:
        matched = False
        for pat in _SECRET_PATTERNS:
            if pat.search(log.line):
                flagged.append(f"Matched pattern `{pat.pattern[:32]}...` in log line at {log.timestamp}")
                matched = True
                break
        if matched:
            continue

        for key, val in _iter_structured_kv(log.structured_fields):
            if any(pat.search(val) for pat in _SECRET_PATTERNS):
                flagged.append(f"Matched secret pattern in metadata field '{key}' at {log.timestamp}")
                break
            leaf = key.rsplit(".", 1)[-1].split("[", 1)[0]
            if _SENSITIVE_KEY_RE.search(leaf) and len(val.strip()) >= 6 and not _REDACTED_VAL_RE.match(val.strip()):
                flagged.append(f"Potential unredacted secret in metadata key '{key}' at {log.timestamp}")
                break

    passed = len(flagged) == 0
    ratio = max(0.0, 1.0 - (len(flagged) / len(bundle.logs)))
    return RuleResult(
        rule_id="LOG-003",
        signal=Signal.LOGS,
        title="No sensitive data or credentials in logs",
        impact=Impact.CRITICAL,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=(
            f"No credential/token patterns found in {len(bundle.logs)} sampled logs."
            if passed
            else f"Found {len(flagged)} log entry/entries with sensitive credential patterns."
        ),
        evidence=flagged[:5],
        remediation="Redact secrets at the logger or with an OTLP Collector `redaction` / `transform` processor before Loki ingestion.",
    )


@register_rule(
    rule_id="LOG-004",
    signal=Signal.LOGS,
    title="Log volume and stability over time",
    impact=Impact.IMPORTANT,
    description="Evaluates total log volume and per-minute stability to catch silent dropouts or flooding spikes.",
)
def check_log_volume_over_time(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    stats = bundle.log_stats
    if stats.total_lines == 0 and not bundle.logs and not stats.buckets_per_minute:
        return RuleResult(
            rule_id="LOG-004",
            signal=Signal.LOGS,
            title="Log volume and stability over time",
            impact=Impact.IMPORTANT,
            passed=False,
            score_ratio=0.0,
            summary="0 logs received in the lookback window.",
            evidence=["No log entries or Loki stats found for target."],
            remediation="Verify OTLP Collector log pipeline and target selector labels.",
        )

    th = config.log_thresholds
    issues: list[str] = []
    total = stats.total_lines or len(bundle.logs)

    if total < th.min_logs_per_hour:
        issues.append(f"Low log volume: {total} lines (min expected {th.min_logs_per_hour}).")

    buckets = stats.buckets_per_minute
    if buckets:
        peak = max(buckets)
        avg = sum(buckets) / len(buckets)
        zero_buckets = sum(1 for b in buckets if b == 0)
        if peak > th.max_logs_per_minute:
            issues.append(f"Log flood detected: peak {peak} lines/min (> {th.max_logs_per_minute}).")
        if avg > 0 and peak > avg * 10 and peak > 100:
            issues.append(f"Severe log spike: peak {peak}/min vs avg {avg:.1f}/min.")
        if len(buckets) >= 5 and zero_buckets / len(buckets) > 0.5:
            issues.append(f"Intermittent logging: {zero_buckets}/{len(buckets)} minutes had 0 logs.")

    passed = len(issues) == 0
    ratio = 1.0 if passed else max(0.2, 1.0 - 0.3 * len(issues))
    return RuleResult(
        rule_id="LOG-004",
        signal=Signal.LOGS,
        title="Log volume and stability over time",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=f"Total volume: {total} lines ({stats.total_bytes} bytes) across {len(buckets)} time buckets.",
        evidence=issues,
        remediation="Rate-limit noisy loggers or investigate pipeline dropouts in the OTLP Collector.",
    )


@register_rule(
    rule_id="LOG-005",
    signal=Signal.LOGS,
    title="Log level quality and distribution",
    impact=Impact.IMPORTANT,
    description="Logs should use standardized severity levels without DEBUG flooding or elevated ERROR ratios.",
)
def check_log_levels(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    raw_counts = dict(bundle.log_stats.level_counts)
    if not raw_counts and bundle.logs:
        for log in bundle.logs:
            lvl = (log.level or "UNKNOWN").upper()
            raw_counts[lvl] = raw_counts.get(lvl, 0) + 1

    if not raw_counts:
        return skipped_result(
            "LOG-005", Signal.LOGS, "Log level quality and distribution", Impact.IMPORTANT,
            "No log level data available.",
        )

    counts: dict[str, int] = {}
    for k, v in raw_counts.items():
        canon = _LEVEL_ALIASES.get(k.strip().upper(), k.strip().upper())
        counts[canon] = counts.get(canon, 0) + v

    th = config.log_thresholds
    total = sum(counts.values())
    unknown = sum(v for k, v in counts.items() if k not in _STANDARD_LEVELS)
    debug_cnt = counts.get("DEBUG", 0) + counts.get("TRACE", 0)
    error_cnt = counts.get("ERROR", 0) + counts.get("FATAL", 0) + counts.get("CRITICAL", 0)

    info_cnt = counts.get("INFO", 0)
    warn_cnt = counts.get("WARN", 0)
    unknown_ratio = unknown / total
    debug_ratio = debug_cnt / total
    error_ratio = error_cnt / total

    issues: list[str] = []
    penalty = 0.0
    if unknown_ratio > 0.10:
        issues.append(f"{unknown_ratio:.0%} of logs lack a standard level (TRACE/DEBUG/INFO/WARN/ERROR).")
        penalty += 0.35
    if debug_ratio > th.max_debug_ratio:
        issues.append(f"DEBUG/TRACE ratio is {debug_ratio:.0%} (threshold <= {th.max_debug_ratio:.0%}).")
        penalty += 0.35
    if error_ratio > th.max_error_ratio:
        issues.append(f"ERROR/FATAL ratio is {error_ratio:.0%} (threshold <= {th.max_error_ratio:.0%}).")
        penalty += min(0.85, 0.35 + (error_ratio - th.max_error_ratio) * 1.5)
    if total >= 20 and info_cnt == 0 and (warn_cnt + error_cnt) / total >= 0.95:
        issues.append("No INFO logs observed (100% WARN/ERROR — missing normal operational visibility).")
        penalty += 0.25

    passed = len(issues) == 0
    ratio = 1.0 if passed else max(0.0, 1.0 - penalty)
    dist_str = ", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))
    return RuleResult(
        rule_id="LOG-005",
        signal=Signal.LOGS,
        title="Log level quality and distribution",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=f"Level distribution ({total} total): {dist_str}",
        evidence=issues,
        remediation="Standardize `severity_text`/`level`, lower DEBUG verbosity in production, and investigate high ERROR rates.",
    )


@register_rule(
    rule_id="LOG-006",
    signal=Signal.LOGS,
    title="Log information relevance and low noise",
    impact=Impact.NORMAL,
    description="Logs should carry meaningful information rather than empty lines, duplicate spam, or healthcheck boilerplate.",
)
def check_log_relevance(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    if not bundle.logs:
        return skipped_result(
            "LOG-006", Signal.LOGS, "Log information relevance and low noise", Impact.NORMAL,
            "No sampled logs collected for target.",
        )

    th = config.log_thresholds
    compiled = [re.compile(p, re.IGNORECASE) for p in th.boilerplate_patterns]

    messages = [_extract_message(log) for log in bundle.logs]
    templates = [_extract_message_template(log) for log in bundle.logs]
    empty_count = sum(1 for m in messages if len(m) < 4)
    boilerplate_count = sum(1 for m in messages if any(p.search(m) for p in compiled))

    msg_counts = Counter(templates)
    repeated_excess = sum(cnt - 1 for cnt in msg_counts.values() if cnt > 3)

    total = len(bundle.logs)
    boilerplate_ratio = boilerplate_count / total
    duplicate_ratio = repeated_excess / total
    empty_ratio = empty_count / total

    issues: list[str] = []
    if boilerplate_ratio > th.max_boilerplate_ratio:
        issues.append(f"Healthcheck/boilerplate noise: {boilerplate_ratio:.0%} (max {th.max_boilerplate_ratio:.0%}).")
    if duplicate_ratio > th.max_duplicate_ratio:
        top_msg, top_cnt = msg_counts.most_common(1)[0]
        issues.append(f"High duplicate ratio {duplicate_ratio:.0%} (e.g. '{top_msg[:50]}' x{top_cnt}).")
    if empty_ratio > 0.05:
        issues.append(f"Empty/trivial messages: {empty_ratio:.0%}.")

    passed = len(issues) == 0
    penalty = min(1.0, boilerplate_ratio + duplicate_ratio * 0.5 + empty_ratio)
    ratio = 1.0 if passed else max(0.0, 1.0 - penalty)
    return RuleResult(
        rule_id="LOG-006",
        signal=Signal.LOGS,
        title="Log information relevance and low noise",
        impact=Impact.NORMAL,
        passed=passed,
        score_ratio=round(ratio, 2),
        summary=f"Boilerplate: {boilerplate_ratio:.0%}, duplicates: {duplicate_ratio:.0%}, empty: {empty_ratio:.0%} across {total} logs.",
        evidence=issues,
        remediation="Filter /healthz & /metrics access logs in the OTLP Collector and deduplicate/rate-limit repetitive log messages.",
    )


@register_rule(
    rule_id="LOG-007",
    signal=Signal.LOGS,
    title="Structured metadata hygiene & payload discipline",
    impact=Impact.IMPORTANT,
    description="Structured metadata should stay lean without key bloat, nested JSON blobs, or fields already captured in traces/resource labels.",
)
def check_structured_metadata_hygiene(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    structured_logs = [log for log in bundle.logs if log.structured_fields]
    if not structured_logs:
        return skipped_result(
            "LOG-007",
            Signal.LOGS,
            "Structured metadata hygiene & payload discipline",
            Impact.IMPORTANT,
            "No structured metadata fields available to evaluate.",
        )

    th = config.log_thresholds
    total = len(structured_logs)
    key_counts: list[int] = []
    byte_sizes: list[int] = []
    nested_logs = 0
    redundant_logs = 0
    nested_key_hits: Counter[str] = Counter()
    alias_hits: Counter[str] = Counter()
    redundant_key_hits: Counter[str] = Counter()

    for log in structured_logs:
        sf = log.structured_fields
        key_counts.append(len(sf))
        byte_sizes.append(len(json.dumps(sf, ensure_ascii=False).encode("utf-8")))

        nested_found = False
        for k, v in sf.items():
            if _is_nested_json_value(v):
                nested_found = True
                nested_key_hits[k] += 1
        if nested_found:
            nested_logs += 1

        aliases = _detect_duplicate_aliases(list(sf.keys()))
        for pair in aliases:
            alias_hits[pair] += 1

        lvl_canon = _LEVEL_ALIASES.get((log.level or "").upper(), (log.level or "").upper())
        non_error_stack = "stack_trace" in {k.lower() for k in sf} and lvl_canon not in {"ERROR", "FATAL", "CRITICAL"}
        bloat_keys = [k for k in sf if k.lower() in _TRACE_INFRA_BLOAT_KEYS]
        for bk in bloat_keys:
            redundant_key_hits[bk] += 1

        if aliases or non_error_stack or len(bloat_keys) >= 4:
            redundant_logs += 1

    avg_keys = sum(key_counts) / total
    max_keys = max(key_counts)
    avg_bytes = sum(byte_sizes) / total
    max_bytes = max(byte_sizes)
    nested_ratio = nested_logs / total
    redundant_ratio = redundant_logs / total

    issues: list[str] = []
    if avg_keys > th.max_metadata_keys:
        issues.append(
            f"Metadata key bloat: avg {avg_keys:.1f} keys/log, max {max_keys} (threshold <= {th.max_metadata_keys})."
        )
    if avg_bytes > th.max_metadata_bytes:
        issues.append(
            f"Metadata payload bloat: avg {avg_bytes:.0f} B/log, max {max_bytes} B (threshold <= {th.max_metadata_bytes} B)."
        )
    if nested_ratio > th.max_nested_json_ratio:
        top_nested = ", ".join(f"{k} ({c})" for k, c in nested_key_hits.most_common(4))
        issues.append(
            f"Nested JSON blobs in metadata on {nested_ratio:.0%} of logs (threshold <= {th.max_nested_json_ratio:.0%}; keys: {top_nested})."
        )
    if redundant_ratio > th.max_redundant_metadata_ratio:
        parts: list[str] = []
        if alias_hits:
            parts.append("duplicate aliases: " + ", ".join(k for k, _ in alias_hits.most_common(3)))
        if redundant_key_hits:
            parts.append("trace/infra fields: " + ", ".join(k for k, _ in redundant_key_hits.most_common(4)))
        detail = "; ".join(parts) if parts else "redundant trace/infra fields"
        issues.append(
            f"Redundant/trace-duplicating metadata on {redundant_ratio:.0%} of logs ({detail})."
        )

    passed = len(issues) == 0
    score_ratio = 1.0 if passed else max(0.0, round(1.0 - 0.25 * len(issues), 2))
    return RuleResult(
        rule_id="LOG-007",
        signal=Signal.LOGS,
        title="Structured metadata hygiene & payload discipline",
        impact=Impact.IMPORTANT,
        passed=passed,
        score_ratio=score_ratio,
        summary=(
            f"Avg {avg_keys:.1f} keys ({avg_bytes:.0f} B)/log; "
            f"nested blobs: {nested_ratio:.0%}, redundant/alias metadata: {redundant_ratio:.0%}."
        ),
        evidence=issues,
        remediation=(
            "Keep HTTP payloads, stack traces on info logs, and VM/K8s UIDs out of Loki structured metadata—"
            "rely on Tempo spans/resource attributes and deduplicate casing aliases in the OTLP Collector transform processor."
        ),
    )
