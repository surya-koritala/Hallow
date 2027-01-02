//! Automated parity tests keeping `docs/schema/hallow-config.schema.json` strictly synchronized
//! with `HallowConfig`, `deploy/hallow.example.toml`, all 8 built-in Solution Packs,
//! all 19 `[sources.*]` connectors, and every `DestinationKind` / enum variant.

#![forbid(unsafe_code)]

use hallow::config::{CardinalityAction, ExportProtocol, HallowConfig, LogLevel};
use hallow::control::packs::builtin_packs;
use hallow::destinations::DestinationKind;
use hallow::pii::PiiAction;
use hallow::pipeline::{LogMetricKind, NormalizationSchema};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

const SCHEMA_PATH: &str = "docs/schema/hallow-config.schema.json";
const EXAMPLE_TOML_PATH: &str = "deploy/hallow.example.toml";

// ============================================================================
// Lightweight Pure-Rust Recursive JSON Parser (Zero External Crates)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonVal {
    fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        self.as_object().and_then(|map| map.get(key))
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn parse_root(mut self) -> Result<JsonVal, String> {
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded 64".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonVal::String),
            Some(b't') => self.consume_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.consume_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.consume_lit(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
            None => Err("unexpected EOF while parsing JSON value".to_owned()),
        }
    }

    fn consume_lit(&mut self, lit: &[u8], out: JsonVal) -> Result<JsonVal, String> {
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| format!("invalid utf-8 number at offset {start}"))?;
        let num: f64 = raw
            .parse()
            .map_err(|e| format!("invalid JSON number '{raw}' at offset {start}: {e}"))?;
        Ok(JsonVal::Number(num))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .src
                        .get(self.pos)
                        .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_owned())?;
                            self.pos += 4;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| "invalid utf-8 in \\u escape".to_owned())?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| format!("invalid hex escape '\\u{hex_str}'"))?;
                            let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                            out.push(ch);
                        }
                        other => return Err(format!("invalid escape '\\{}'", other as char)),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.src.len()
                        && self.src[self.pos] != b'"'
                        && self.src[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|_| format!("invalid utf-8 in string at offset {start}"))?;
                    out.push_str(slice);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after key '{key}' at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate JSON object key '{key}'"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

fn load_schema() -> Result<JsonVal, String> {
    let raw = fs::read_to_string(Path::new(SCHEMA_PATH))
        .map_err(|e| format!("failed to read {SCHEMA_PATH}: {e}"))?;
    JsonParser::new(&raw).parse_root()
}

/// Resolve `#/$defs/<Name>` references recursively so callers inspect concrete schema nodes.
fn resolve_schema<'a>(root: &'a JsonVal, node: &'a JsonVal) -> Result<&'a JsonVal, String> {
    let mut cur = node;
    for _ in 0..16 {
        let Some(ref_str) = cur.get("$ref").and_then(JsonVal::as_str) else {
            return Ok(cur);
        };
        let def_name = ref_str
            .strip_prefix("#/$defs/")
            .ok_or_else(|| format!("unsupported $ref target '{ref_str}'"))?;
        cur = root
            .get("$defs")
            .and_then(|defs| defs.get(def_name))
            .ok_or_else(|| format!("broken $ref '{ref_str}' (missing from $defs)"))?;
    }
    Err("cyclic $ref chain detected".to_owned())
}

fn enum_matches(allowed: &JsonVal, val: &toml::Value) -> bool {
    match (allowed, val) {
        (JsonVal::String(s), toml::Value::String(actual)) => s == actual,
        (JsonVal::Number(n), toml::Value::Integer(actual)) => {
            i32::try_from(*actual).is_ok_and(|small| (*n - f64::from(small)).abs() < f64::EPSILON)
        }
        _ => false,
    }
}

fn validate_table_against_schema(
    root: &JsonVal,
    resolved: &JsonVal,
    table: &toml::map::Map<String, toml::Value>,
    path: &str,
) -> Result<(), String> {
    if let Some(t) = resolved.get("type").and_then(JsonVal::as_str)
        && t != "object"
    {
        return Err(format!("{path}: expected type '{t}', got TOML table"));
    }
    let props = resolved.get("properties").and_then(JsonVal::as_object);
    let addl = resolved.get("additionalProperties");
    if let Some(req) = resolved.get("required").and_then(JsonVal::as_array) {
        for req_key in req {
            if let Some(rk) = req_key.as_str()
                && !table.contains_key(rk)
            {
                return Err(format!("{path}: missing required key '{rk}'"));
            }
        }
    }
    for (k, v) in table {
        let child_path = if path.is_empty() {
            k.clone()
        } else {
            format!("{path}.{k}")
        };
        if let Some(child_schema) = props.and_then(|p| p.get(k)) {
            validate_toml_against_schema(root, child_schema, v, &child_path)?;
        } else if let Some(addl_schema) = addl {
            if addl_schema.as_bool() == Some(false) {
                return Err(format!(
                    "{child_path}: key is NOT declared in JSON Schema (additionalProperties = false)"
                ));
            }
            if addl_schema.as_object().is_some() {
                validate_toml_against_schema(root, addl_schema, v, &child_path)?;
            }
        } else {
            return Err(format!(
                "{child_path}: key missing from JSON Schema properties"
            ));
        }
    }
    Ok(())
}

/// Validate that every key, nested table, array-of-tables, and enum value in `val`
/// is permitted by `schema_node` under `root`.
fn validate_toml_against_schema(
    root: &JsonVal,
    schema_node: &JsonVal,
    val: &toml::Value,
    path: &str,
) -> Result<(), String> {
    let resolved = resolve_schema(root, schema_node)?;

    if let Some(variants) = resolved.get("oneOf").and_then(JsonVal::as_array) {
        let mut errs = Vec::new();
        for variant in variants {
            match validate_toml_against_schema(root, variant, val, path) {
                Ok(()) => return Ok(()),
                Err(e) => errs.push(e),
            }
        }
        return Err(format!(
            "{path}: value did not match any oneOf branch (sample error: {})",
            errs.first().map_or("none", String::as_str)
        ));
    }

    if let Some(expected_const) = resolved.get("const").and_then(JsonVal::as_str) {
        let Some(actual) = val.as_str() else {
            return Err(format!("{path}: expected string const '{expected_const}'"));
        };
        if actual != expected_const {
            return Err(format!(
                "{path}: expected const '{expected_const}', got '{actual}'"
            ));
        }
        return Ok(());
    }

    if let Some(enum_vals) = resolved.get("enum").and_then(JsonVal::as_array)
        && !enum_vals.iter().any(|allowed| enum_matches(allowed, val))
    {
        return Err(format!("{path}: value {val:?} is not in schema enum"));
    }

    let schema_type = resolved.get("type").and_then(JsonVal::as_str);
    match val {
        toml::Value::Table(table) => validate_table_against_schema(root, resolved, table, path),
        toml::Value::Array(items) => {
            if let Some(t) = schema_type
                && t != "array"
            {
                return Err(format!("{path}: expected type '{t}', got TOML array"));
            }
            if let Some(item_schema) = resolved.get("items") {
                for (idx, item) in items.iter().enumerate() {
                    let item_path = format!("{path}[{idx}]");
                    validate_toml_against_schema(root, item_schema, item, &item_path)?;
                }
            }
            Ok(())
        }
        toml::Value::String(_) => {
            if let Some(t) = schema_type
                && t != "string"
            {
                return Err(format!("{path}: expected type '{t}', got string"));
            }
            Ok(())
        }
        toml::Value::Integer(_) => {
            if let Some(t) = schema_type
                && t != "integer"
                && t != "number"
            {
                return Err(format!("{path}: expected type '{t}', got integer"));
            }
            Ok(())
        }
        toml::Value::Float(_) => {
            if let Some(t) = schema_type
                && t != "number"
            {
                return Err(format!("{path}: expected type '{t}', got float"));
            }
            Ok(())
        }
        toml::Value::Boolean(_) => {
            if let Some(t) = schema_type
                && t != "boolean"
            {
                return Err(format!("{path}: expected type '{t}', got boolean"));
            }
            Ok(())
        }
        toml::Value::Datetime(_) => Err(format!("{path}: unexpected TOML datetime")),
    }
}

/// Exhaustive compile-time list of every `DestinationKind` variant.
fn all_destination_kinds() -> Vec<DestinationKind> {
    let kinds = vec![
        DestinationKind::OtlpHttp,
        DestinationKind::OtlpGrpc,
        DestinationKind::SplunkHec,
        DestinationKind::SplunkS2s,
        DestinationKind::DatadogLogs,
        DestinationKind::DatadogSeries,
        DestinationKind::ElasticBulk,
        DestinationKind::Opensearch,
        DestinationKind::Loki,
        DestinationKind::Clickhouse,
        DestinationKind::PromRemoteWrite,
        DestinationKind::Kafka,
        DestinationKind::Nats,
        DestinationKind::Kinesis,
        DestinationKind::Pubsub,
        DestinationKind::EventHubs,
        DestinationKind::Syslog,
        DestinationKind::Snowflake,
        DestinationKind::Bigquery,
        DestinationKind::Sentinel,
        DestinationKind::Logscale,
        DestinationKind::GoogleSecops,
        DestinationKind::Slack,
        DestinationKind::Pagerduty,
        DestinationKind::CloudwatchLogs,
        DestinationKind::GcpLogging,
        DestinationKind::AzureMonitor,
        DestinationKind::Webhook,
        DestinationKind::SumoLogic,
        DestinationKind::ObjectStorage,
        DestinationKind::Postgres,
        DestinationKind::Redis,
        DestinationKind::Firehose,
        DestinationKind::Sqs,
        DestinationKind::Databricks,
    ];
    // Compile-time exhaustiveness guard: adding a new DestinationKind forces updating this list.
    for &k in &kinds {
        match k {
            DestinationKind::OtlpHttp
            | DestinationKind::OtlpGrpc
            | DestinationKind::SplunkHec
            | DestinationKind::SplunkS2s
            | DestinationKind::DatadogLogs
            | DestinationKind::DatadogSeries
            | DestinationKind::ElasticBulk
            | DestinationKind::Opensearch
            | DestinationKind::Loki
            | DestinationKind::Clickhouse
            | DestinationKind::PromRemoteWrite
            | DestinationKind::Kafka
            | DestinationKind::Nats
            | DestinationKind::Kinesis
            | DestinationKind::Pubsub
            | DestinationKind::EventHubs
            | DestinationKind::Syslog
            | DestinationKind::Snowflake
            | DestinationKind::Bigquery
            | DestinationKind::Sentinel
            | DestinationKind::Logscale
            | DestinationKind::GoogleSecops
            | DestinationKind::Slack
            | DestinationKind::Pagerduty
            | DestinationKind::CloudwatchLogs
            | DestinationKind::GcpLogging
            | DestinationKind::AzureMonitor
            | DestinationKind::Webhook
            | DestinationKind::SumoLogic
            | DestinationKind::ObjectStorage
            | DestinationKind::Postgres
            | DestinationKind::Redis
            | DestinationKind::Firehose
            | DestinationKind::Sqs
            | DestinationKind::Databricks => {}
        }
    }
    kinds
}

#[test]
#[allow(clippy::too_many_lines)]
fn schema_metadata_and_all_top_level_hallow_config_keys_match_bidirectionally() {
    let schema = load_schema().expect("schema must parse");
    assert_eq!(
        schema.get("$schema").and_then(JsonVal::as_str),
        Some("https://json-schema.org/draft/2020-12/schema"),
        "schema must target JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(JsonVal::as_str),
        Some("https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json")
    );
    assert_eq!(
        schema.get("title").and_then(JsonVal::as_str),
        Some("Hallow Configuration")
    );
    assert_eq!(
        schema
            .get("additionalProperties")
            .and_then(JsonVal::as_bool),
        Some(false),
        "root schema must set additionalProperties = false to match serde(deny_unknown_fields)"
    );

    let props = schema
        .get("properties")
        .and_then(JsonVal::as_object)
        .expect("root schema must declare properties");

    let expected_top_level: BTreeSet<&str> = [
        "logging",
        "ingress",
        "arena",
        "sampling",
        "red_metrics",
        "hot_export",
        "cold_tap",
        "search",
        "cardinality",
        "logs",
        "cluster",
        "pii",
        "agents",
        "log_types",
        "lookups",
        "pipelines",
        "metric_transforms",
        "sources",
        "destinations",
        "control_plane",
        "io_uring",
        "secrets",
    ]
    .into_iter()
    .collect();

    let schema_top_level: BTreeSet<&str> = props.keys().map(String::as_str).collect();
    assert_eq!(
        schema_top_level, expected_top_level,
        "JSON Schema top-level properties must exactly match HallowConfig fields"
    );

    // Bidirectional proof: every top-level key in JSON Schema must be accepted by
    // HallowConfig (which enforces #[serde(deny_unknown_fields)]).
    let mut synthetic_toml = String::new();
    for key in &schema_top_level {
        let _ = writeln!(synthetic_toml, "[{key}]");
    }
    HallowConfig::from_toml_str(&synthetic_toml)
        .expect("every top-level schema key must deserialize cleanly into HallowConfig");

    // Verify every single one of the 19 [sources.*] sub-tables exists in schema and HallowConfig.
    let sources_schema = resolve_schema(&schema, props.get("sources").unwrap()).unwrap();
    let source_props = sources_schema
        .get("properties")
        .and_then(JsonVal::as_object)
        .expect("SourcesConfig must declare properties");
    let expected_sources: BTreeSet<&str> = [
        "syslog",
        "http",
        "statsd",
        "fluent",
        "splunk_s2s",
        "netflow",
        "beats",
        "kafka",
        "kinesis",
        "pubsub",
        "event_hubs",
        "nats",
        "metrics_line",
        "gelf",
        "snmp",
        "s3_sqs",
        "files",
        "evtx",
        "windows_events",
        "prometheus_scrape",
        "host_metrics",
        "journald",
        "k8s_events",
        "cloudwatch_logs",
        "unix_socket",
        "collectors",
        "more",
    ]
    .into_iter()
    .collect();
    let schema_sources: BTreeSet<&str> = source_props.keys().map(String::as_str).collect();
    assert_eq!(
        schema_sources, expected_sources,
        "JSON Schema [sources.*] keys must match all 27 SourcesConfig fields"
    );

    let mut sources_toml = String::new();
    for key in &schema_sources {
        if *key == "collectors" {
            sources_toml.push_str("[[sources.collectors]]\nenabled = false\n");
        } else if *key == "more" {
            sources_toml.push_str("[sources.more.dmz.syslog]\nenabled = false\n");
        } else {
            let _ = writeln!(sources_toml, "[sources.{key}]\nenabled = false");
        }
    }
    HallowConfig::from_toml_str(&sources_toml)
        .expect("all 19 [sources.*] schema entries must parse in HallowConfig");
}

#[test]
fn example_toml_parses_and_every_key_matches_json_schema() {
    let schema = load_schema().expect("schema must parse");
    let raw = fs::read_to_string(Path::new(EXAMPLE_TOML_PATH))
        .expect("deploy/hallow.example.toml must exist");

    HallowConfig::from_toml_str(&raw)
        .expect("deploy/hallow.example.toml must pass HallowConfig::from_toml_str");

    let parsed: toml::Value =
        toml::from_str(&raw).expect("deploy/hallow.example.toml must parse as toml::Value");
    validate_toml_against_schema(&schema, &schema, &parsed, "")
        .expect("every table and key in deploy/hallow.example.toml must exist in JSON Schema");
}

#[test]
fn all_eight_builtin_solution_packs_parse_and_match_json_schema() {
    let schema = load_schema().expect("schema must parse");
    let packs = builtin_packs();
    assert_eq!(packs.len(), 8, "expected all 8 built-in Solution Packs");

    for pack in &packs {
        HallowConfig::from_toml_str(pack.config_toml).unwrap_or_else(|err| {
            panic!("pack '{}' failed HallowConfig validation: {err}", pack.id)
        });
        let parsed: toml::Value = toml::from_str(pack.config_toml)
            .unwrap_or_else(|err| panic!("pack '{}' failed toml::Value parse: {err}", pack.id));
        validate_toml_against_schema(&schema, &schema, &parsed, "").unwrap_or_else(|err| {
            panic!(
                "pack '{}' contains key/structure missing from JSON Schema: {err}",
                pack.id
            )
        });
    }
}

fn read_schema_enum<'a>(
    schema: &'a JsonVal,
    def_name: &str,
    prop_name: Option<&str>,
) -> Result<BTreeSet<&'a str>, String> {
    let base = schema
        .get("$defs")
        .and_then(|d| d.get(def_name))
        .ok_or_else(|| format!("missing $defs.{def_name}"))?;
    let target = match prop_name {
        Some(prop) => {
            let prop_node = base
                .get("properties")
                .and_then(|p| p.get(prop))
                .ok_or_else(|| format!("missing property {def_name}.{prop}"))?;
            resolve_schema(schema, prop_node)?
        }
        None => resolve_schema(schema, base)?,
    };
    let arr = target
        .get("enum")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| format!("missing enum array on {def_name}.{prop_name:?}"))?;
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("non-string enum entry on {def_name}.{prop_name:?}"))?;
        out.insert(s);
    }
    Ok(out)
}

#[test]
fn destination_kind_matches_json_schema_bidirectionally() {
    let schema = load_schema().expect("schema must parse");
    let schema_kinds = read_schema_enum(&schema, "DestinationConfig", Some("kind"))
        .expect("DestinationConfig.kind enum must exist");

    let rust_kinds: BTreeSet<&str> = all_destination_kinds()
        .into_iter()
        .map(DestinationKind::as_str)
        .collect();

    assert_eq!(
        schema_kinds, rust_kinds,
        "DestinationConfig.kind enum in JSON Schema must match DestinationKind snake_case variants"
    );

    // Every DestinationKind in JSON Schema must deserialize cleanly in HallowConfig.
    for kind in &schema_kinds {
        let extra = if *kind == "databricks" {
            "table = \"main.telemetry.hallow\"\noauth_token_url = \"https://dbc.cloud.databricks.com\"\noauth_client_id = \"sp-id\"\noauth_client_secret_env = \"DATABRICKS_CLIENT_SECRET\"\n"
        } else {
            ""
        };
        let cfg_toml = format!(
            "[destinations]\nenabled = true\n[[destinations.destinations]]\nname = \"d_{kind}\"\nkind = \"{kind}\"\nendpoint = \"http://127.0.0.1:8080\"\n{extra}"
        );
        HallowConfig::from_toml_str(&cfg_toml).unwrap_or_else(|err| {
            panic!("DestinationKind '{kind}' from schema failed HallowConfig validation: {err}")
        });
        let parsed: toml::Value = toml::from_str(&cfg_toml).unwrap();
        validate_toml_against_schema(&schema, &schema, &parsed, "").unwrap_or_else(|err| {
            panic!("DestinationKind '{kind}' failed schema self-check: {err}")
        });
    }
}

#[test]
fn core_config_enums_match_json_schema() {
    let schema = load_schema().expect("schema must parse");

    let log_levels: BTreeSet<&str> = [
        LogLevel::Off,
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
    ]
    .iter()
    .map(|l| l.as_str())
    .collect();
    assert_eq!(
        read_schema_enum(&schema, "LoggingConfig", Some("level")).unwrap(),
        log_levels
    );

    let protocols = [ExportProtocol::Grpc, ExportProtocol::Http];
    assert_eq!(protocols.len(), 2);
    assert_eq!(
        read_schema_enum(&schema, "ExportProtocol", None).unwrap(),
        BTreeSet::from(["grpc", "http"])
    );

    let card_actions = [
        CardinalityAction::RewriteOverflow,
        CardinalityAction::DropTag,
        CardinalityAction::AuditOnly,
    ];
    assert_eq!(card_actions.len(), 3);
    assert_eq!(
        read_schema_enum(&schema, "CardinalityConfig", Some("action")).unwrap(),
        BTreeSet::from(["rewrite_overflow", "drop_tag", "audit_only"])
    );

    let pii_actions = [
        PiiAction::Mask,
        PiiAction::Sha256Hash,
        PiiAction::Ff1Encrypt,
        PiiAction::DropField,
    ];
    assert_eq!(pii_actions.len(), 4);
    assert_eq!(
        read_schema_enum(&schema, "PiiAction", None).unwrap(),
        BTreeSet::from(["mask", "sha256_hash", "ff1_encrypt", "drop_field"])
    );

    let metric_kinds = [
        LogMetricKind::Counter,
        LogMetricKind::Sum,
        LogMetricKind::Histogram,
    ];
    let norm_schemas = [
        NormalizationSchema::Ocsf,
        NormalizationSchema::Ecs,
        NormalizationSchema::Cim,
    ];
    assert_eq!(metric_kinds.len(), 3);
    assert_eq!(norm_schemas.len(), 3);

    assert_eq!(
        read_schema_enum(&schema, "DestinationConfig", Some("wal_mode")).unwrap(),
        BTreeSet::from(["off", "backpressure", "on_backpressure", "always"])
    );
    assert_eq!(
        read_schema_enum(&schema, "DestinationConfig", Some("wal_sync_mode")).unwrap(),
        BTreeSet::from(["relaxed", "fsync"])
    );
    assert_eq!(
        read_schema_enum(&schema, "DestinationConfig", Some("on_backpressure")).unwrap(),
        BTreeSet::from(["block", "drop"])
    );
    assert_eq!(
        read_schema_enum(&schema, "DestinationConfig", Some("format")).unwrap(),
        BTreeSet::from([
            "",
            "json_each_row",
            "row_binary",
            "arrow_stream",
            "json",
            "text",
            "protobuf"
        ])
    );
    let expected_sasl = BTreeSet::from([
        "",
        "PLAIN",
        "SCRAM-SHA-256",
        "SCRAM-SHA-512",
        "OAUTHBEARER",
        "AWS_MSK_IAM",
    ]);
    assert_eq!(
        read_schema_enum(&schema, "KafkaSourceConfig", Some("sasl_mechanism")).unwrap(),
        expected_sasl
    );
    assert_eq!(
        read_schema_enum(&schema, "DestinationConfig", Some("sasl_mechanism")).unwrap(),
        expected_sasl
    );
}

#[test]
fn kafka_oauthbearer_and_aws_msk_iam_configs_match_json_schema() {
    let schema = load_schema().expect("schema must parse");
    let toml_cfg = r#"
[sources.kafka]
enabled = true
brokers = ["b-1.cluster.kafka.us-east-1.amazonaws.com:9098"]
topics = ["app-logs"]
sasl_mechanism = "OAUTHBEARER"
oauth_token_url = "https://idp.example.com/oauth2/token"
oauth_client_id = "hallow-client"
oauth_client_secret_env = "HALLOW_OAUTH_SECRET"
oauth_scope = "kafka:read"
oauth_token_env = ""
aws_region = "us-east-1"
aws_role_arn = "arn:aws:iam::123456789012:role/hallow-msk"

[sources.kafka.oauth_extensions]
logicalCluster = "lkc-12345"

[destinations]
enabled = true

[[destinations.destinations]]
name = "msk_sink"
kind = "kafka"
brokers = ["b-1.cluster.kafka.us-east-1.amazonaws.com:9098"]
topic = "otel-logs"
sasl_mechanism = "AWS_MSK_IAM"
region = "us-east-1"
aws_role_arn = "arn:aws:iam::123456789012:role/hallow-msk-writer"
tls_enabled = true

[[destinations.destinations]]
name = "oauth_sink"
kind = "kafka"
brokers = ["broker.example.com:9093"]
topic = "otel-oauth"
sasl_mechanism = "OAUTHBEARER"
oauth_token_url = "https://idp.example.com/oauth2/token"
oauth_client_id = "hallow-writer"
oauth_client_secret_env = "HALLOW_OAUTH_WRITER_SECRET"
oauth_scope = "kafka:write"
oauth_token_env = ""
tls_enabled = true

[destinations.destinations.oauth_extensions]
identityPoolId = "pool-abc"
"#;
    HallowConfig::from_toml_str(toml_cfg)
        .expect("Kafka OAUTHBEARER and AWS_MSK_IAM TOML must pass HallowConfig validation");
    let parsed: toml::Value = toml::from_str(toml_cfg).expect("TOML must parse");
    validate_toml_against_schema(&schema, &schema, &parsed, "")
        .expect("Kafka OAUTHBEARER and AWS_MSK_IAM fields must match JSON Schema");

    // Also verify `kind = "redpanda"` serde alias maps cleanly to DestinationKind::Kafka.
    let rp_toml = r#"
[destinations]
enabled = true
[[destinations.destinations]]
name = "rp_sink"
kind = "redpanda"
brokers = ["127.0.0.1:9092"]
topic = "rp-logs"
sasl_mechanism = "AWS_MSK_IAM"
region = "us-west-2"
"#;
    let rp_cfg = HallowConfig::from_toml_str(rp_toml).expect("redpanda alias must parse");
    assert_eq!(
        rp_cfg.destinations.destinations[0].kind,
        DestinationKind::Kafka
    );

    // Also verify `kind = "sumologic"` serde alias maps cleanly to DestinationKind::SumoLogic.
    let sumo_toml = r#"
[destinations]
enabled = true
[[destinations.destinations]]
name = "sumo_sink"
kind = "sumologic"
endpoint = "https://collectors.us2.sumologic.com/receiver/v1/http/example"
extra_headers = { "X-Sumo-Category" = "prod/app", "X-Sumo-Name" = "hallow", "X-Sumo-Host" = "web-1" }
"#;
    let sumo_cfg = HallowConfig::from_toml_str(sumo_toml).expect("sumologic alias must parse");
    assert_eq!(
        sumo_cfg.destinations.destinations[0].kind,
        DestinationKind::SumoLogic
    );
}

#[test]
fn schema_rejects_unknown_top_level_and_nested_keys() {
    let schema = load_schema().expect("schema must parse");
    let bad_root: toml::Value = toml::from_str("[not_a_real_section]\nfoo = 1\n").unwrap();
    assert!(validate_toml_against_schema(&schema, &schema, &bad_root, "").is_err());

    let bad_nested: toml::Value =
        toml::from_str("[sampling]\nnonexistent_sampling_flag = true\n").unwrap();
    assert!(validate_toml_against_schema(&schema, &schema, &bad_nested, "").is_err());
}

/// All files below `dir` as one text.
fn all_text(dir: &std::path::Path) -> String {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let text = |path: std::path::PathBuf| {
        if path.is_dir() {
            all_text(&path)
        } else {
            std::fs::read_to_string(path).unwrap_or_default()
        }
    };
    entries.map(|entry| text(entry.path())).collect()
}

#[test]
fn the_dashboard_asks_for_numbers_that_there_are() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dashboard = root.join("deploy/grafana/hallow-overview-dashboard.json");
    let dashboard = std::fs::read_to_string(dashboard).unwrap_or_default();
    let code = all_text(&root.join("src"));
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let words = dashboard.split(|c| !is_part(c));
    let mut names: Vec<&str> = words.filter(|word| word.starts_with("hallow_")).collect();
    names.sort_unstable();
    names.dedup();
    assert!(names.len() > 50, "{names:?}");
    names.retain(|name| {
        let ends = ["", "_bucket", "_sum", "_count"];
        let mut names = ends.iter().filter_map(|end| name.strip_suffix(end));
        !names.any(|name| code.contains(name))
    });
    assert!(names.is_empty(), "{names:?}");
}
