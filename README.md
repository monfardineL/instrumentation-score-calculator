# instrumentation-score-calculator (`isc`)

CLI tool to evaluate telemetry instrumentation quality (`0–100`) across **Prometheus/Mimir**, **Loki**, **Tempo**, and **Pyroscope** via **`mcp-grafana`**, scoped by one or more key-value selectors (e.g., `appid=uxeng,service_name=uxeng-service-location`) and explicit Grafana datasource UIDs.

## Local Setup (`venv` + `requirements.txt`)

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate
# (Windows PowerShell: .venv\Scripts\Activate.ps1)

# 2. Install runtime + test dependencies and the `isc` CLI in editable mode
pip install -r requirements-dev.txt
pip install -e .

# 3. Verify the test suite
pytest -v
```

### Alternative: Using `uv`
```bash
uv sync --extra dev
uv run pytest -v
```

## Quickstart

### Run offline with the example fixtures
```bash
# Healthy reference fixture (tms)
isc score --config examples/isc.yaml --fixture examples/tms_fixture.json

# Multi-selector real-world fixture (uxeng-service-location)
isc score --config examples/uxeng_location.yaml --fixture examples/uxeng_location_fixture.json
```

### Run against a remote `mcp-grafana` web service (no auth required)
1. Create or edit `isc.yaml` (`isc init --selector appid=uxeng --selector service_name=uxeng-service-location`) with your Grafana datasource UIDs and your MCP service URL (e.g. `http://localhost:8000/mcp` or `http://localhost:8000/sse`), or set `GRAFANA_MCP_URL`:
   ```bash
   export GRAFANA_MCP_URL="http://your-mcp-grafana-host:8000/mcp"
   ```
   *(By default `transport: auto` uses SSE if the URL ends with `/sse`, otherwise Streamable HTTP; no auth headers are sent unless you configure `mcp.headers`.)*
2. Run the scorer:
   ```bash
   isc score --config isc.yaml
   ```

### Alternative: Run with local `mcp-grafana` (`stdio`)
If you don't have `mcp-grafana` running as a web service, leave `mcp.url` and `GRAFANA_MCP_URL` unset and provide your Grafana credentials so `isc` spawns `uvx mcp-grafana` locally:
```bash
export GRAFANA_URL="https://your-grafana.example.com"
export GRAFANA_SERVICE_ACCOUNT_TOKEN="glsa_..."
isc score --config isc.yaml
```

## Multi-Selector Scoping & Per-Signal Mapping

`isc` supports any number of `key=value` selectors in config (`selectors:`) or via repeatable/comma-separated `--selector` CLI flags:

```yaml
selectors:
  appid: "uxeng"
  service_name: "uxeng-service-location"

selector_mapping:
  # Set a key to null to exclude it from a datasource that opted out of that dimension
  prometheus_labels:
    appid: null
    service_name: "service_name"
  loki_labels:
    appid: "appid"
    service_name: "service_name"
  tempo_attributes:
    appid: "app.id"
    service_name: "service.name"
```

From the CLI:
```bash
isc score --config examples/uxeng_location.yaml -s appid=uxeng -s service_name=uxeng-service-location
# or comma-separated:
isc score --config examples/uxeng_location.yaml -s "appid=uxeng,service_name=uxeng-service-location"
```

## Useful options
- `--selector k=v` / `-s k=v` — override target selectors (repeatable or comma-separated)
- `--format json|markdown|table` — export results for CI or reports
- `--min-score 80` — exit with code `1` if the overall score is below `80`
- `isc rules` — list all registered rules (including `LOG-007` structured metadata hygiene)

### Generate an HTML report
Use the standalone [scripts/json_to_html.py](scripts/json_to_html.py) script (stdlib-only) to convert JSON output into a self-contained HTML report:

```bash
# Pipe directly from `isc`
isc score --config isc.yaml --format json | python3 scripts/json_to_html.py - -o report.html

# Or convert an existing JSON file
python3 scripts/json_to_html.py report.json -o report.html
```

## Adding New Rules

Rules live under `isc/rules/` grouped by signal category:
- `isc/rules/resource.py` (`RES-*`) — Resource attributes
- `isc/rules/metrics.py` (`MET-*`) — Prometheus / Mimir metrics
- `isc/rules/logs.py` (`LOG-*`) — Loki logs & structured metadata
- `isc/rules/traces.py` (`SPA-*`) — Tempo spans & trace propagation
- `isc/rules/profiling.py` (`PRO-*`) — Pyroscope continuous profiling

If you create a new module under `isc/rules/`, import it in `isc/rules/__init__.py` so its `@register_rule` decorators run on startup.

### Rule Conventions
- Decorate `(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult` with `@register_rule(rule_id=..., signal=..., title=..., impact=..., description=...)`.
- **Impact weights:** `Impact.CRITICAL` (`4`), `Impact.IMPORTANT` (`2`), `Impact.NORMAL` (`1`).
- **`score_ratio`:** `1.0` for full pass, `0.0` for fail, or a fractional float in `[0.0, 1.0]` for partial compliance.
- **Missing data:** return `skipped_result(...)` when the target has no data for that signal (unless the rule specifically asserts presence, like `LOG-004` or `PRO-001`).

### Example Rule

```python
from isc.models import Impact, RuleResult, Signal, TargetConfig, TelemetryBundle
from isc.rules.base import register_rule, skipped_result


@register_rule(
    rule_id="RES-004",
    signal=Signal.RESOURCE,
    title="service.namespace attribute present",
    impact=Impact.NORMAL,
    description="Telemetry should include service.namespace to group related services.",
)
def check_service_namespace(bundle: TelemetryBundle, config: TargetConfig) -> RuleResult:
    if not (bundle.metrics or bundle.logs or bundle.traces):
        return skipped_result(
            "RES-004", Signal.RESOURCE, "service.namespace attribute present", Impact.NORMAL,
            "No telemetry signals collected.",
        )
    # Inspect bundle signals and return RuleResult(..., passed=..., score_ratio=..., summary=..., remediation=...)
    return RuleResult(
        rule_id="RES-004",
        signal=Signal.RESOURCE,
        title="service.namespace attribute present",
        impact=Impact.NORMAL,
        passed=True,
        score_ratio=1.0,
        summary="service.namespace is present.",
    )
```

### Testing & Configuration
- Add passing and failing unit tests in `tests/test_rules.py`.
- Verify rule registration and tests:
  ```bash
  isc rules
  pytest -v
  ```
- Any rule can be opted out per target in `isc.yaml`:
  ```yaml
  disabled_rules:
    - "PRO-001"
  ```

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE) for the full text.
