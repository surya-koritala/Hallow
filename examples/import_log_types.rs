//! Offline converter that reads a local checkout of an upstream open-licensed log
//! pipeline repository (e.g. `DataDog/integrations-core`, `DataDog/integrations-extras`)
//! at a pinned commit and emits:
//! - one compact JSON log type definition per type under `assets/log_types/<id>.json`
//! - one compact JSON sample test suite per type under `tests/fixtures/log_types/<id>_tests.json`
//! - the list of names in `src/log_types/builtin.rs`
//!
//! Types that do not compile are left out. `web-access` is our own and stays as it is.
//! A tool for whoever updates the log types; it is not part of the `hallow` program.

#![forbid(unsafe_code)]

use clap::Parser;
use hallow::log_types::grok::CompiledGrokParser;
use hallow::log_types::{
    ArrayOp, CategoryRule, LogTypeDef, LogTypeRegistry, ProcessorDef, SchemaCategoryRule,
    SchemaMapperDef,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use yaml_rust2::{Yaml, YamlLoader};

#[derive(Debug, Parser)]
#[command(
    name = "import-log-types",
    about = "Convert upstream open-licensed log pipelines into compact Hallow definitions and tests."
)]
struct Cli {
    /// Local checkout path of the upstream repository.
    #[arg(long)]
    repo: PathBuf,
    /// Upstream repository identifier recorded in each generated file (e.g. DataDog/integrations-core).
    #[arg(long)]
    upstream_repo: String,
    /// SPDX license identifier recorded in each generated file (e.g. BSD-3-Clause).
    #[arg(long, default_value = "BSD-3-Clause")]
    license: String,
    /// Optional explicit commit SHA (defaults to `git -C <repo> rev-parse HEAD`).
    #[arg(long)]
    commit: Option<String>,
    /// Output directory for compact per-type definition JSON files.
    #[arg(long, default_value = "assets/log_types")]
    out_dir: PathBuf,
    /// Output directory for per-type upstream sample test JSON files.
    #[arg(long, default_value = "tests/fixtures/log_types")]
    tests_dir: PathBuf,
    /// The Rust file with the list of names.
    #[arg(long, default_value = "src/log_types/builtin.rs")]
    manifest: PathBuf,
    /// Optional comma-separated filter of integration directory names or pipeline IDs.
    #[arg(long)]
    only: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ConvertedTestFile {
    id: String,
    upstream_repo: String,
    upstream_commit: String,
    upstream_path: String,
    license: String,
    tests: Vec<ConvertedTestCase>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ConvertedTestCase {
    sample: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_service: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    input_tags: Vec<String>,
    #[serde(default)]
    expected_custom: Map<String, Value>,
    #[serde(default)]
    expected_message: Option<String>,
    #[serde(default)]
    expected_status: Option<String>,
    #[serde(default)]
    expected_service: Option<String>,
    #[serde(default)]
    expected_timestamp: Option<i64>,
    #[serde(default)]
    expected_tags: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(cli: &Cli) -> Result<(), String> {
    let commit = match &cli.commit {
        Some(c) if !c.trim().is_empty() => c.trim().to_owned(),
        _ => resolve_git_head(&cli.repo)?,
    };

    std::fs::create_dir_all(&cli.out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", cli.out_dir.display()))?;
    std::fs::create_dir_all(&cli.tests_dir)
        .map_err(|e| format!("failed to create '{}': {e}", cli.tests_dir.display()))?;

    let only_filter: HashSet<String> = cli
        .only
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let pipeline_files = discover_datadog_pipelines(&cli.repo)?;
    let mut converted_count = 0usize;
    let mut test_count = 0usize;
    let mut skipped_errors: Vec<(String, String)> = Vec::new();
    let mut unsupported_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (integration_dir, pipe_path) in pipeline_files {
        let stem = pipe_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        if !only_filter.is_empty()
            && !only_filter.contains(&integration_dir.to_ascii_lowercase())
            && !only_filter.contains(&stem.to_ascii_lowercase())
        {
            continue;
        }
        // When filtering by integration directory `nginx`, don't accidentally pull sibling files
        // from `nginx_ingress_controller`.
        let rel_path = pipe_path
            .strip_prefix(&cli.repo)
            .unwrap_or(&pipe_path)
            .to_string_lossy()
            .replace('\\', "/");

        let raw_yaml = std::fs::read_to_string(&pipe_path)
            .map_err(|e| format!("failed to read '{}': {e}", pipe_path.display()))?;
        let doc = match parse_yaml(&raw_yaml) {
            Ok(v) => v,
            Err(e) => {
                skipped_errors.push((rel_path, format!("YAML parse error: {e}")));
                continue;
            }
        };

        let mut unsupported_local = BTreeSet::new();
        let mut def = match convert_datadog_pipeline(
            &doc,
            &stem,
            &cli.upstream_repo,
            &commit,
            &rel_path,
            &cli.license,
            &mut unsupported_local,
        ) {
            Ok(d) => d,
            Err(e) => {
                skipped_errors.push((rel_path, e));
                continue;
            }
        };

        for u in &unsupported_local {
            *unsupported_counts.entry(u.clone()).or_insert(0) += 1;
        }

        let safe_id = sanitize_filename(&def.id);
        converted_count += 1;

        // Convert paired `<stem>_tests.yaml` if present.
        let test_yaml_path = pipe_path.with_file_name(format!("{stem}_tests.yaml"));
        if test_yaml_path.exists() {
            let test_rel = test_yaml_path
                .strip_prefix(&cli.repo)
                .unwrap_or(&test_yaml_path)
                .to_string_lossy()
                .replace('\\', "/");
            let raw_test_yaml = std::fs::read_to_string(&test_yaml_path)
                .map_err(|e| format!("failed to read '{}': {e}", test_yaml_path.display()))?;
            match parse_yaml(&raw_test_yaml) {
                Ok(test_doc) => {
                    let test_file = convert_datadog_tests(
                        &test_doc,
                        &def.id,
                        &cli.upstream_repo,
                        &commit,
                        &test_rel,
                        &cli.license,
                    );
                    test_count += test_file.tests.len();
                    def.detect_least = least_texts(&def.detect_literals, &test_file.tests);
                    let test_out = cli.tests_dir.join(format!("{safe_id}_tests.json"));
                    let tjson = serde_json::to_string_pretty(&test_file)
                        .map_err(|e| format!("failed to serialize tests for '{}': {e}", def.id))?;
                    std::fs::write(&test_out, tjson)
                        .map_err(|e| format!("failed to write '{}': {e}", test_out.display()))?;
                }
                Err(e) => {
                    skipped_errors.push((test_rel, format!("test YAML parse error: {e}")));
                }
            }
        }

        let out_path = cli.out_dir.join(format!("{safe_id}.json"));
        let json = serde_json::to_string(&def)
            .map_err(|e| format!("failed to serialize '{}': {e}", def.id))?;
        std::fs::write(&out_path, json)
            .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
    }

    write_names(cli)?;

    println!(
        "Converted {converted_count} log types ({test_count} test samples) from {} @ {}",
        cli.upstream_repo, commit
    );
    if !unsupported_counts.is_empty() {
        println!("Unsupported processors encountered:");
        for (proc_name, count) in &unsupported_counts {
            println!("  - {proc_name}: {count} pipelines");
        }
    }
    if !skipped_errors.is_empty() {
        println!("Errors/skipped ({}):", skipped_errors.len());
        for (p, err) in &skipped_errors {
            println!("  - {p}: {err}");
        }
    }
    Ok(())
}

fn resolve_git_head(repo: &Path) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("failed to run git rev-parse: {e}"))?;
    if !out.status.success() {
        return Err(format!("git rev-parse HEAD failed in '{}'", repo.display()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn discover_datadog_pipelines(repo: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut found = Vec::new();
    let rd = std::fs::read_dir(repo)
        .map_err(|e| format!("failed to read repo '{}': {e}", repo.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let int_path = entry.path();
        if !int_path.is_dir() {
            continue;
        }
        let int_name = entry.file_name().to_string_lossy().into_owned();
        let logs_dir = int_path.join("assets").join("logs");
        if !logs_dir.is_dir() {
            continue;
        }
        let logs_rd = std::fs::read_dir(&logs_dir)
            .map_err(|e| format!("failed to read '{}': {e}", logs_dir.display()))?;
        for f in logs_rd {
            let f = f.map_err(|e| format!("dir entry error: {e}"))?;
            let p = f.path();
            let fname = f.file_name().to_string_lossy().into_owned();
            if Path::new(&fname)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml"))
                && !fname.ends_with("_tests.yaml")
            {
                found.push((int_name.clone(), p));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(found)
}

fn sanitize_filename(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Writes the names of all types in `out_dir` that compile and removes the files of the others.
fn write_names(cli: &Cli) -> Result<(), String> {
    let list = std::fs::read_dir(&cli.out_dir)
        .map_err(|e| format!("failed to read '{}': {e}", cli.out_dir.display()))?;
    let mut names = Vec::new();
    for entry in list {
        let path = entry.map_err(|e| format!("dir entry error: {e}"))?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(name) = name.strip_suffix(".json") else {
            continue;
        };
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let def: LogTypeDef = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid generated JSON '{}': {e}", path.display()))?;
        if let Err(err) = LogTypeRegistry::from_defs(vec![def]) {
            let reason = err.lines().next().unwrap_or_default();
            println!("Left out {name}: {reason}");
            let tests = cli.tests_dir.join(format!("{name}_tests.json"));
            for file in [&path, &tests] {
                if file.exists() {
                    std::fs::remove_file(file)
                        .map_err(|e| format!("failed to remove '{}': {e}", file.display()))?;
                }
            }
            continue;
        }
        names.push(name.to_owned());
    }
    names.sort();

    let old = std::fs::read_to_string(&cli.manifest)
        .map_err(|e| format!("failed to read '{}': {e}", cli.manifest.display()))?;
    let start = "from_assets! {\n";
    let head = old
        .find(start)
        .map(|at| &old[..at + start.len()])
        .ok_or_else(|| format!("no list of names in '{}'", cli.manifest.display()))?;
    let mut code = head.to_owned();
    for name in &names {
        let _ = writeln!(code, "    {name:?}");
    }
    code.push_str("};\n");
    std::fs::write(&cli.manifest, code)
        .map_err(|e| format!("failed to write '{}': {e}", cli.manifest.display()))?;
    println!("{} types in {}", names.len(), cli.manifest.display());
    Ok(())
}

// ============================================================================
// Datadog Pipeline Conversion
// ============================================================================

#[allow(clippy::too_many_lines)]
fn convert_datadog_pipeline(
    doc: &Value,
    fallback_id: &str,
    upstream_repo: &str,
    commit: &str,
    rel_path: &str,
    license: &str,
    unsupported: &mut BTreeSet<String>,
) -> Result<LogTypeDef, String> {
    let id = doc
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(fallback_id)
        .trim()
        .to_owned();
    let pipe = doc
        .get("pipeline")
        .ok_or_else(|| format!("missing top-level 'pipeline' block in '{rel_path}'"))?;
    let name = pipe
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_owned();

    let mut sources = extract_sources_from_filter(
        pipe.get("filter")
            .and_then(|f| f.get("query"))
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if !sources.iter().any(|s| s.eq_ignore_ascii_case(&id)) {
        sources.push(id.clone());
    }

    let raw_procs = pipe
        .get("processors")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);

    let mut processors = Vec::new();
    let mut detect_literals = BTreeSet::new();
    let mut json_keys = BTreeSet::new();
    let mut kv_keys = BTreeSet::new();
    let mut query_values = BTreeSet::new();
    let mut written_top_keys = HashSet::new();
    let mut has_message_grok = false;
    let mut has_kv_filter = false;

    convert_processor_list(
        raw_procs,
        &mut processors,
        &mut detect_literals,
        &mut json_keys,
        &mut kv_keys,
        &mut query_values,
        &mut written_top_keys,
        &mut has_message_grok,
        &mut has_kv_filter,
        unsupported,
    );

    let json_hint = !has_message_grok;

    // Derive additional detection literals ONLY from pipeline metadata (source names, input
    // field names, and fixed query values) — never from sample log lines.
    if json_hint {
        for key in &json_keys {
            if is_generic_json_key(key) {
                continue;
            }
            detect_literals.insert(format!("\"{key}\""));
        }
        for val in &query_values {
            if !is_generic_json_key(&val.to_ascii_lowercase()) && val.len() >= 5 {
                detect_literals.insert(format!("\"{val}\""));
            }
        }
        if detect_literals.is_empty() {
            for key in &json_keys {
                if key.len() >= 4 {
                    detect_literals.insert(format!("\"{key}\""));
                }
            }
        }
    } else {
        // Text/syslog/KV pipelines: include KV key markers if a keyvalue filter is used, plus
        // structured source-name markers (e.g. `haproxy[`, `postfix/`) and JSON field names if
        // the pipeline also handles JSON fields.
        if has_kv_filter {
            for key in &kv_keys {
                if !is_generic_json_key(key) && key.len() >= 4 {
                    detect_literals.insert(format!("{key}="));
                }
            }
        }
        for key in &json_keys {
            if !is_generic_json_key(key) && key.len() >= 5 {
                detect_literals.insert(format!("\"{key}\""));
            }
        }
        for val in &query_values {
            if !is_generic_json_key(&val.to_ascii_lowercase()) && val.len() >= 6 {
                detect_literals.insert(val.clone());
            }
        }
        for src in &sources {
            if is_distinctive_source_name(src) {
                detect_literals.insert(format!("{src}["));
                detect_literals.insert(format!("{src}:"));
                detect_literals.insert(format!("{src}/"));
                if src.len() >= 5 {
                    detect_literals.insert(format!(".{src}."));
                }
            }
        }
    }

    let mut ranked_literals: Vec<String> = detect_literals.into_iter().collect();
    ranked_literals.sort_by(|a, b| {
        literal_specificity(b)
            .cmp(&literal_specificity(a))
            .then_with(|| a.cmp(b))
    });
    ranked_literals.truncate(96);

    Ok(LogTypeDef {
        id,
        name,
        upstream_repo: upstream_repo.to_owned(),
        upstream_commit: commit.to_owned(),
        upstream_path: rel_path.to_owned(),
        license: license.to_owned(),
        sources,
        detect_literals: ranked_literals,
        detect_least: 0,
        json_hint,
        processors,
        unsupported_processors: unsupported.iter().cloned().collect(),
    })
}

/// How many of its texts a log of the type must have: 70% of what each of its samples has, or 0
/// when a sample has less than four.
fn least_texts(texts: &[String], samples: &[ConvertedTestCase]) -> u32 {
    let texts: BTreeSet<_> = texts.iter().map(|text| text.trim()).collect();
    let count = |sample: &ConvertedTestCase| {
        let has = |text: &&&str| text.len() >= 3 && sample.sample.contains(**text);
        texts.iter().filter(has).count()
    };
    let least = samples.iter().map(count).min().unwrap_or(0);
    let wanted = if least < 4 {
        0
    } else {
        (least * 7).div_ceil(10).max(4)
    };
    u32::try_from(wanted).unwrap_or(0)
}

fn is_generic_json_key(k: &str) -> bool {
    matches!(
        k,
        "id" | "name"
            | "type"
            | "time"
            | "date"
            | "timestamp"
            | "message"
            | "msg"
            | "level"
            | "status"
            | "severity"
            | "service"
            | "source"
            | "host"
            | "hostname"
            | "env"
            | "tags"
            | "error"
            | "data"
            | "event"
            | "user"
            | "ip"
            | "port"
            | "url"
            | "path"
            | "method"
            | "code"
            | "action"
            | "result"
            | "version"
            | "description"
            | "details"
            | "metadata"
            | "context"
            | "attributes"
            | "log"
            | "logger"
    )
}

fn extract_sources_from_filter(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(pos) = query.find("source:") else {
        return out;
    };
    let rest = &query[pos + 7..];
    if let Some(inner) = rest.strip_prefix('(') {
        let end = inner.find(')').unwrap_or(inner.len());
        for part in inner[..end].split_whitespace() {
            if part == "OR" || part == "AND" {
                continue;
            }
            let clean = part.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
            if !clean.is_empty() && !out.iter().any(|s| s == clean) {
                out.push(clean.to_owned());
            }
        }
    } else {
        let tok = rest
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
        if !tok.is_empty() {
            out.push(tok.to_owned());
        }
    }
    out
}

fn is_distinctive_source_name(src: &str) -> bool {
    let lower = src.trim().to_ascii_lowercase();
    if lower.len() < 4
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    !matches!(
        lower.as_str(),
        "logs"
            | "http"
            | "https"
            | "auth"
            | "mail"
            | "audit"
            | "cloud"
            | "proxy"
            | "agent"
            | "event"
            | "events"
            | "system"
            | "server"
            | "network"
            | "security"
            | "access"
            | "service"
            | "monitor"
            | "metrics"
            | "traces"
            | "syslog"
            | "windows"
            | "linux"
            | "docker"
            | "custom"
            | "default"
            | "general"
            | "generic"
            | "database"
            | "storage"
            | "firewall"
            | "gateway"
            | "router"
            | "switch"
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn convert_processor_list(
    raw_procs: &[Value],
    out: &mut Vec<ProcessorDef>,
    detect_literals: &mut BTreeSet<String>,
    json_keys: &mut BTreeSet<String>,
    kv_keys: &mut BTreeSet<String>,
    query_values: &mut BTreeSet<String>,
    written_top_keys: &mut HashSet<String>,
    has_message_grok: &mut bool,
    has_kv_filter: &mut bool,
    unsupported: &mut BTreeSet<String>,
) {
    for p in raw_procs {
        let Some(obj) = p.as_object() else {
            continue;
        };
        let ptype = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let enabled = obj
            .get("isEnabled")
            .or_else(|| obj.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(true);

        match ptype {
            "pipeline" => {
                let filter = obj
                    .get("filter")
                    .and_then(|f| f.get("query"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if let Some(q) = &filter {
                    collect_from_query(q, json_keys, query_values, written_top_keys);
                }
                let sub_raw = obj
                    .get("processors")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                let mut sub_procs = Vec::new();
                convert_processor_list(
                    sub_raw,
                    &mut sub_procs,
                    detect_literals,
                    json_keys,
                    kv_keys,
                    query_values,
                    written_top_keys,
                    has_message_grok,
                    has_kv_filter,
                    unsupported,
                );
                out.push(ProcessorDef::Pipeline {
                    name,
                    enabled,
                    filter,
                    processors: sub_procs,
                });
            }
            "grok-parser" => {
                let source = obj
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("message")
                    .to_owned();
                let grok = obj.get("grok").and_then(Value::as_object);
                let support_rules = grok
                    .and_then(|g| g.get("supportRules"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let match_rules = grok
                    .and_then(|g| g.get("matchRules"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if support_rules.contains(":keyvalue") || match_rules.contains(":keyvalue") {
                    *has_kv_filter = true;
                }
                if enabled {
                    let is_bare_json_grok = match_rules.lines().all(|l| {
                        let t = l.trim();
                        t.is_empty()
                            || t.starts_with('#')
                            || t.ends_with("%{data::json}")
                            || t.ends_with("%{greedyData::json}")
                    });
                    if source == "message" && !is_bare_json_grok {
                        *has_message_grok = true;
                    }
                    if !is_bare_json_grok
                        && let Ok(compiled) =
                            CompiledGrokParser::compile_datadog(&support_rules, &match_rules)
                    {
                        for lit in compiled.anchor_literals() {
                            detect_literals.insert(lit);
                        }
                    }
                    if source != "message" {
                        record_input_key(&source, json_keys, kv_keys, written_top_keys);
                    }
                }
                record_grok_written_keys(&support_rules, written_top_keys);
                record_grok_written_keys(&match_rules, written_top_keys);
                out.push(ProcessorDef::GrokParser {
                    name,
                    enabled,
                    source,
                    support_rules,
                    match_rules,
                });
            }
            "attribute-remapper" => {
                let sources = str_vec(obj.get("sources"));
                let source_type = obj
                    .get("sourceType")
                    .and_then(Value::as_str)
                    .unwrap_or("attribute")
                    .to_owned();
                if !source_type.eq_ignore_ascii_case("tag") {
                    for s in &sources {
                        record_input_key(s, json_keys, kv_keys, written_top_keys);
                    }
                }
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_written_key(&target, written_top_keys);
                let target_type = obj
                    .get("targetType")
                    .and_then(Value::as_str)
                    .unwrap_or("attribute")
                    .to_owned();
                let preserve_source = obj
                    .get("preserveSource")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let override_on_conflict = obj
                    .get("overrideOnConflict")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let target_format = obj
                    .get("targetFormat")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                out.push(ProcessorDef::AttributeRemapper {
                    name,
                    enabled,
                    sources,
                    source_type,
                    target,
                    target_type,
                    preserve_source,
                    override_on_conflict,
                    target_format,
                });
            }
            "date-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::DateRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "status-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::StatusRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "message-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::MessageRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "service-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::ServiceRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "trace-id-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::TraceIdRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "span-id-remapper" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                out.push(ProcessorDef::SpanIdRemapper {
                    name,
                    enabled,
                    sources,
                });
            }
            "category-processor" => {
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let mut categories = Vec::new();
                if let Some(arr) = obj.get("categories").and_then(Value::as_array) {
                    for cat in arr {
                        let cname = cat
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let query = cat
                            .get("filter")
                            .and_then(|f| f.get("query"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        collect_from_query(&query, json_keys, query_values, written_top_keys);
                        categories.push(CategoryRule { name: cname, query });
                    }
                }
                record_written_key(&target, written_top_keys);
                out.push(ProcessorDef::CategoryProcessor {
                    name,
                    enabled,
                    target,
                    categories,
                });
            }
            "string-builder-processor" => {
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let template = match obj.get("template") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::Bool(b)) => b.to_string(),
                    _ => String::new(),
                };
                collect_template_keys(&template, json_keys, kv_keys, written_top_keys);
                record_written_key(&target, written_top_keys);
                let replace_missing = obj
                    .get("isReplaceMissing")
                    .or_else(|| obj.get("replaceMissing"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                out.push(ProcessorDef::StringBuilderProcessor {
                    name,
                    enabled,
                    target,
                    template,
                    replace_missing,
                });
            }
            "url-parser" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("http.url_details")
                    .to_owned();
                record_written_key(&target, written_top_keys);
                let normalize_ending_slashes = obj
                    .get("normalizeEndingSlashes")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                out.push(ProcessorDef::UrlParser {
                    name,
                    enabled,
                    sources,
                    target,
                    normalize_ending_slashes,
                });
            }
            "user-agent-parser" => {
                let sources = str_vec(obj.get("sources"));
                for s in &sources {
                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                }
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("http.useragent_details")
                    .to_owned();
                record_written_key(&target, written_top_keys);
                let encoded = obj
                    .get("isEncoded")
                    .or_else(|| obj.get("encoded"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                out.push(ProcessorDef::UserAgentParser {
                    name,
                    enabled,
                    sources,
                    target,
                    encoded,
                });
            }
            "schema-processor" => {
                let schema = obj.get("schema").and_then(Value::as_object);
                let schema_type = schema
                    .and_then(|s| s.get("schemaType"))
                    .and_then(Value::as_str)
                    .unwrap_or("ocsf")
                    .to_owned();
                let version = schema
                    .and_then(|s| s.get("version"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let class_name = schema
                    .and_then(|s| s.get("className"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let class_uid = schema
                    .and_then(|s| s.get("classUid"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let profiles = str_vec(schema.and_then(|s| s.get("profiles")));
                let mut mappers = Vec::new();
                if let Some(raw_mappers) = obj.get("mappers").and_then(Value::as_array) {
                    for m in raw_mappers {
                        let Some(mobj) = m.as_object() else {
                            continue;
                        };
                        let mtype = mobj.get("type").and_then(Value::as_str).unwrap_or("");
                        let mname = mobj
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        match mtype {
                            "schema-category-mapper" => {
                                let targets = mobj.get("targets").and_then(Value::as_object);
                                let target_name = targets
                                    .and_then(|t| t.get("name"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned();
                                let target_id = targets
                                    .and_then(|t| t.get("id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned();
                                let mut cats = Vec::new();
                                if let Some(carr) = mobj.get("categories").and_then(Value::as_array)
                                {
                                    for c in carr {
                                        let cname = c
                                            .get("name")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_owned();
                                        let cid = c.get("id").and_then(Value::as_i64).unwrap_or(0);
                                        let query = c
                                            .get("filter")
                                            .and_then(|f| f.get("query"))
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_owned();
                                        collect_from_query(
                                            &query,
                                            json_keys,
                                            query_values,
                                            written_top_keys,
                                        );
                                        cats.push(SchemaCategoryRule {
                                            name: cname,
                                            id: cid,
                                            query,
                                        });
                                    }
                                }
                                let fb = mobj.get("fallback").and_then(Value::as_object);
                                let fb_vals =
                                    fb.and_then(|f| f.get("values")).and_then(Value::as_object);
                                let fallback_name = fb_vals
                                    .and_then(|v| v.get(&target_name))
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                let fallback_id =
                                    fb_vals.and_then(|v| v.get(&target_id)).and_then(|x| {
                                        x.as_i64().or_else(|| {
                                            x.as_str().and_then(|s| s.parse::<i64>().ok())
                                        })
                                    });
                                let fallback_name_sources = fb
                                    .and_then(|f| f.get("sources"))
                                    .and_then(Value::as_object)
                                    .and_then(|s| s.get(&target_name))
                                    .map(|v| str_vec(Some(v)))
                                    .unwrap_or_default();
                                for s in &fallback_name_sources {
                                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                                }
                                mappers.push(SchemaMapperDef::SchemaCategoryMapper {
                                    name: mname,
                                    target_name,
                                    target_id,
                                    categories: cats,
                                    fallback_name,
                                    fallback_id,
                                    fallback_name_sources,
                                });
                            }
                            "schema-remapper" => {
                                let sources = str_vec(mobj.get("sources"));
                                for s in &sources {
                                    record_input_key(s, json_keys, kv_keys, written_top_keys);
                                }
                                let target = mobj
                                    .get("target")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned();
                                record_written_key(&target, written_top_keys);
                                let preserve_source = mobj
                                    .get("preserveSource")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(true);
                                let override_on_conflict = mobj
                                    .get("overrideOnConflict")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(true);
                                let target_format = mobj
                                    .get("targetFormat")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                mappers.push(SchemaMapperDef::SchemaRemapper {
                                    name: mname,
                                    sources,
                                    target,
                                    preserve_source,
                                    override_on_conflict,
                                    target_format,
                                });
                            }
                            other if !other.is_empty() => {
                                unsupported.insert(other.to_owned());
                            }
                            _ => {}
                        }
                    }
                }
                out.push(ProcessorDef::SchemaProcessor {
                    name,
                    enabled,
                    schema_type,
                    version,
                    class_name,
                    class_uid,
                    profiles,
                    mappers,
                });
            }
            "arithmetic-processor" => {
                let expression = obj
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let replace_missing = obj
                    .get("isReplaceMissing")
                    .or_else(|| obj.get("replaceMissing"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                out.push(ProcessorDef::ArithmeticProcessor {
                    name,
                    enabled,
                    expression,
                    target,
                    replace_missing,
                });
            }
            "lookup-processor" => {
                let source = obj
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_input_key(&source, json_keys, kv_keys, written_top_keys);
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_written_key(&target, written_top_keys);
                let default_lookup = obj
                    .get("defaultLookup")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let mut lookup_table = Vec::new();
                match obj.get("lookupTable") {
                    Some(Value::Array(arr)) => {
                        for row in arr {
                            if let Some(s) = row.as_str()
                                && let Some((k, v)) = s.split_once(',')
                            {
                                lookup_table.push((k.trim().to_owned(), v.trim().to_owned()));
                            }
                        }
                    }
                    Some(Value::String(text)) => {
                        for line in text.lines() {
                            if let Some((k, v)) = line.split_once(',') {
                                let key = k.trim();
                                if !key.is_empty() {
                                    lookup_table.push((key.to_owned(), v.trim().to_owned()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
                for (k, _) in &lookup_table {
                    if k.len() >= 7
                        && k.bytes().any(|b| matches!(b, b'_' | b'-' | b'.' | b'/'))
                        && k.chars().any(char::is_alphabetic)
                        && !k.contains(' ')
                    {
                        query_values.insert(k.clone());
                    }
                }
                out.push(ProcessorDef::LookupProcessor {
                    name,
                    enabled,
                    source,
                    target,
                    lookup_table,
                    default_lookup,
                });
            }
            "array-processor" => {
                if let Some(op_obj) = obj.get("operation").and_then(Value::as_object) {
                    let op_type = op_obj.get("type").and_then(Value::as_str).unwrap_or("");
                    let source = op_obj
                        .get("source")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    record_input_key(&source, json_keys, kv_keys, written_top_keys);
                    let target = op_obj
                        .get("target")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    record_written_key(&target, written_top_keys);
                    let parsed_op = match op_type {
                        "append" => {
                            let preserve_source = op_obj
                                .get("preserveSource")
                                .and_then(Value::as_bool)
                                .unwrap_or(true);
                            Some(ArrayOp::Append {
                                source,
                                target,
                                preserve_source,
                            })
                        }
                        "select" => {
                            let value_to_extract = op_obj
                                .get("valueToExtract")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            Some(ArrayOp::Select {
                                source,
                                target,
                                value_to_extract,
                            })
                        }
                        "length" => Some(ArrayOp::Length { source, target }),
                        other => {
                            unsupported.insert(format!("array-processor:{other}"));
                            None
                        }
                    };
                    if let Some(operation) = parsed_op {
                        out.push(ProcessorDef::ArrayProcessor {
                            name,
                            enabled,
                            operation,
                        });
                    }
                }
            }
            "array-map-processor" => {
                let source = obj
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_input_key(&source, json_keys, kv_keys, written_top_keys);
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_written_key(&target, written_top_keys);
                let preserve_source = obj
                    .get("preserveSource")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let sub_raw = obj
                    .get("processors")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                let mut sub_procs = Vec::new();
                let mut dummy_lits = BTreeSet::new();
                let mut dummy_json_keys = BTreeSet::new();
                let mut dummy_kv_keys = BTreeSet::new();
                let mut dummy_queries = BTreeSet::new();
                let mut dummy_written = HashSet::new();
                let mut dummy_mg = false;
                let mut dummy_kvf = false;
                convert_processor_list(
                    sub_raw,
                    &mut sub_procs,
                    &mut dummy_lits,
                    &mut dummy_json_keys,
                    &mut dummy_kv_keys,
                    &mut dummy_queries,
                    &mut dummy_written,
                    &mut dummy_mg,
                    &mut dummy_kvf,
                    unsupported,
                );
                out.push(ProcessorDef::ArrayMapProcessor {
                    name,
                    enabled,
                    source,
                    target,
                    preserve_source,
                    processors: sub_procs,
                });
            }
            "geo-ip-parser" => {
                let sources = str_vec(obj.get("sources"));
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .unwrap_or("network.client.geoip")
                    .to_owned();
                out.push(ProcessorDef::GeoIpParser {
                    name,
                    enabled,
                    sources,
                    target,
                });
            }
            "exclude-attribute" => {
                let attribute_to_exclude = obj
                    .get("attributeToExclude")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                record_input_key(&attribute_to_exclude, json_keys, kv_keys, written_top_keys);
                out.push(ProcessorDef::ExcludeAttribute {
                    name,
                    enabled,
                    attribute_to_exclude,
                });
            }
            other if !other.is_empty() => {
                unsupported.insert(other.to_owned());
            }
            _ => {}
        }
    }
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn record_written_key(path: &str, written_top_keys: &mut HashSet<String>) {
    if let Some(top) = path.split('.').next()
        && !top.is_empty()
    {
        written_top_keys.insert(top.to_owned());
    }
}

fn record_grok_written_keys(rules: &str, written_top_keys: &mut HashSet<String>) {
    let mut rest = rules;
    while let Some(pos) = rest.find("%{") {
        rest = &rest[pos + 2..];
        let Some(end) = rest.find('}') else {
            break;
        };
        let inner = &rest[..end];
        if let Some((_, after_colon)) = inner.split_once(':') {
            let dest = after_colon.split(':').next().unwrap_or("").trim();
            record_written_key(dest, written_top_keys);
        }
        rest = &rest[end + 1..];
    }
}

fn record_input_key(
    path: &str,
    json_keys: &mut BTreeSet<String>,
    kv_keys: &mut BTreeSet<String>,
    written_top_keys: &HashSet<String>,
) {
    let mut parts = path.split('.');
    let Some(top) = parts.next() else {
        return;
    };
    if top.is_empty()
        || matches!(top, "message" | "status" | "service" | "ocsf" | "dd")
        || written_top_keys.contains(top)
    {
        return;
    }
    json_keys.insert(top.to_owned());
    kv_keys.insert(top.to_owned());
    for seg in parts {
        if seg.len() >= 4 && !is_generic_json_key(seg) {
            json_keys.insert(seg.to_owned());
        }
    }
}

fn collect_template_keys(
    template: &str,
    json_keys: &mut BTreeSet<String>,
    kv_keys: &mut BTreeSet<String>,
    written_top_keys: &HashSet<String>,
) {
    let mut rest = template;
    while let Some(pos) = rest.find("%{") {
        rest = &rest[pos + 2..];
        let Some(end) = rest.find('}') else {
            break;
        };
        let field = rest[..end].trim();
        record_input_key(field, json_keys, kv_keys, written_top_keys);
        rest = &rest[end + 1..];
    }
}

fn collect_from_query(
    query: &str,
    json_keys: &mut BTreeSet<String>,
    query_values: &mut BTreeSet<String>,
    written_top_keys: &HashSet<String>,
) {
    let mut dummy_kv = BTreeSet::new();
    for tok in query.split_whitespace() {
        let t = tok.trim_start_matches(['-', '(', '!']);
        if let Some(after_at) = t.strip_prefix('@')
            && let Some((field, raw_val)) = after_at.split_once(':')
        {
            let top = field.split('.').next().unwrap_or("");
            let is_input_field = !written_top_keys.contains(top)
                && !matches!(top, "ocsf" | "dd" | "evt" | "http" | "network" | "usr");
            record_input_key(field, json_keys, &mut dummy_kv, written_top_keys);
            if is_input_field {
                let val = raw_val.trim_matches(|c| matches!(c, '"' | '\'' | ')' | '('));
                if val.len() >= 5
                    && !val.contains('*')
                    && !val.contains('[')
                    && !val.contains(']')
                    && val.chars().any(char::is_alphabetic)
                    && !matches!(
                        val.to_ascii_lowercase().as_str(),
                        "true"
                            | "false"
                            | "error"
                            | "warning"
                            | "debug"
                            | "notice"
                            | "success"
                            | "failure"
                            | "failed"
                            | "unknown"
                            | "other"
                            | "allow"
                            | "allowed"
                            | "denied"
                            | "blocked"
                            | "create"
                            | "delete"
                            | "update"
                            | "login"
                    )
                {
                    query_values.insert(val.to_owned());
                }
            }
        }
    }
}

fn literal_specificity(lit: &str) -> usize {
    let bonus = if lit.contains('=') || lit.contains('%') || lit.contains('[') || lit.contains('(')
    {
        8
    } else if lit.contains(':') || lit.contains('/') || lit.contains('"') {
        4
    } else {
        0
    };
    lit.len().min(24) + bonus
}

fn convert_datadog_tests(
    doc: &Value,
    type_id: &str,
    upstream_repo: &str,
    commit: &str,
    rel_path: &str,
    license: &str,
) -> ConvertedTestFile {
    let mut tests = Vec::new();
    if let Some(arr) = doc.get("tests").and_then(Value::as_array) {
        for item in arr {
            let Some(sample_val) = item.get("sample") else {
                continue;
            };
            let sample = match sample_val {
                Value::String(s) => s.clone(),
                Value::Object(_) | Value::Array(_) => {
                    serde_json::to_string(sample_val).unwrap_or_default()
                }
                other => other.to_string(),
            };
            let input_service = item
                .get("service")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let input_tags = str_vec(item.get("tags"));
            let result = item.get("result");
            let expected_custom = result
                .and_then(|r| r.get("custom"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let expected_message = result
                .and_then(|r| r.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let expected_status = result
                .and_then(|r| r.get("status"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let expected_service = result
                .and_then(|r| r.get("service"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let expected_timestamp = result
                .and_then(|r| r.get("timestamp"))
                .and_then(Value::as_i64);
            let expected_tags = str_vec(result.and_then(|r| r.get("tags")));
            tests.push(ConvertedTestCase {
                sample,
                input_service,
                input_tags,
                expected_custom,
                expected_message,
                expected_status,
                expected_service,
                expected_timestamp,
                expected_tags,
            });
        }
    }
    ConvertedTestFile {
        id: type_id.to_owned(),
        upstream_repo: upstream_repo.to_owned(),
        upstream_commit: commit.to_owned(),
        upstream_path: rel_path.to_owned(),
        license: license.to_owned(),
        tests,
    }
}

/// The first document of a YAML file as JSON.
fn parse_yaml(text: &str) -> Result<Value, String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    docs.into_iter()
        .next()
        .map(yaml_to_json)
        .ok_or_else(|| "the file is empty".to_owned())
}

fn yaml_to_json(yaml: Yaml) -> Value {
    match yaml {
        Yaml::Real(text) => match text.parse().ok().and_then(Number::from_f64) {
            Some(number) => Value::Number(number),
            None => Value::String(text),
        },
        Yaml::Integer(number) => number.into(),
        Yaml::String(text) => Value::String(text),
        Yaml::Boolean(value) => Value::Bool(value),
        Yaml::Array(items) => items.into_iter().map(yaml_to_json).collect(),
        Yaml::Hash(entries) => {
            let named = entries.into_iter().filter_map(|(key, value)| {
                let key = match key {
                    Yaml::String(text) | Yaml::Real(text) => text,
                    Yaml::Integer(number) => number.to_string(),
                    Yaml::Boolean(value) => value.to_string(),
                    _ => return None,
                };
                Some((key, yaml_to_json(value)))
            });
            Value::Object(named.collect())
        }
        Yaml::Null | Yaml::Alias(_) | Yaml::BadValue => Value::Null,
    }
}
