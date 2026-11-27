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
