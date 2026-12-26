# Published Benchmark Configurations

Every router and competitor configuration used by Hallow's reproducible benchmark suites is published verbatim below (and also snapshotted into each run's `configs/` output directory with resolved endpoints).

## Output Format Parity

- **Edge CRI + PII Suite (`edge/`):** Hallow (`clickhouse` `format = "json_each_row"`), Fluent Bit Native C (`parser` + `modify`, `Format json_lines`), Fluent Bit Lua (`Format json_lines`), and Vector (`encoding.codec = "json"`, `framing.method = "newline_delimited"`) all emit **uncompressed HTTP JSON NDJSON** to the identical HTTP sink. OpenTelemetry Collector Contrib emits OTLP/HTTP JSON (`encoding: json`) because it has no plain NDJSON HTTP exporter.
- **Mixed Syslog + Splunk HEC Suite (`mixed/`):** Hallow JSON (`hallow-mixed-json.toml`), Vector (`vector-mixed.toml`), and optional Cribl Stream (`cribl-mixed-*.yml`) all emit **uncompressed HTTP JSON NDJSON** and redact emails + credit cards across all emitted fields (`0` leaks). Hallow ClickHouse `RowBinary` (`hallow-mixed-rowbinary.toml`) is run and reported separately.

## Directory Layout

- `edge/hallow-edge-w1.toml` — Hallow `--profile edge` (CRI tail + PII mask → HTTP JSON NDJSON)
- `edge/fluentbit-w1-native.conf` + `edge/fluentbit-w1-parsers.conf` — Fluent Bit `3.2` native C Onigmo `parser` + `modify` (0 Lua overhead, HTTP JSON NDJSON)
- `edge/fluentbit-w1-lua.conf` + `edge/fb_redact.lua` — Fluent Bit `3.2` Lua regex fallback (HTTP JSON NDJSON)
- `edge/vector-w1.toml` — Vector `0.64.0` VRL CRI parse + reduce + email/CC mask (HTTP JSON NDJSON)
- `edge/otelcol-w1.yaml` — OpenTelemetry Collector Contrib `0.167.0` filelog container + OTTL transform (`otlphttp` JSON)
- `mixed/hallow-mixed-json.toml` — Hallow 8-shard mixed Syslog + HEC → ClickHouse `JSONEachRow` + Splunk HEC JSON
- `mixed/hallow-mixed-rowbinary.toml` — Hallow 8-shard mixed Syslog + HEC → ClickHouse `RowBinary` + Splunk HEC JSON (reported separately)
- `mixed/vector-mixed.toml` — Vector `0.64.0` mixed Syslog + HEC → recursive VRL email/CC mask → 2× HTTP JSON NDJSON
- `mixed/cribl-mixed/` — Optional Cribl Stream `4.21.2` (`cribl.yml`, `inputs.yml`, `outputs.yml`, `pipelines/pii_mask/conf.yml`, `pipelines/route.yml`; off by default)
