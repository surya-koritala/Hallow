//! End-to-end verification of all shipped log types against their upstream sample suites,
//! automatic no-hint detection accuracy, shape caching, and `[log_types]` configuration.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use hallow::config::HallowConfig;
use hallow::log_types::{LogShapeCache, LogTypeDef, LogTypeRegistry, LogTypesConfig};
use hallow::pii::PiiFirewall;
use hallow::tape::{EventKind, EventTape, FieldValue};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct TestFixtureFile {
    id: String,
    tests: Vec<TestFixtureCase>,
}

#[derive(Debug, Deserialize)]
struct TestFixtureCase {
    sample: String,
    #[serde(default)]
    input_service: Option<String>,
    #[serde(default)]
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

fn load_all_defs() -> Vec<LogTypeDef> {
    let dir = Path::new("assets/log_types");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let raw = std::fs::read_to_string(&p).unwrap();
            serde_json::from_str::<LogTypeDef>(&raw).expect("valid converted log type JSON")
        })
        .collect()
}

fn load_test_fixture(type_id: &str) -> Option<TestFixtureFile> {
    let safe: String = type_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let p = Path::new("tests/fixtures/log_types").join(format!("{safe}_tests.json"));
    let raw = std::fs::read_to_string(&p).ok()?;
    Some(serde_json::from_str(&raw).expect("valid converted fixture JSON"))
}

/// Reference receive time (`1971-01-01T00:00:00Z`) matching upstream test fixtures for yearless dates.
const HARNESS_RECEIVED_MS: i64 = 31_536_000_000;

/// Expected per-type passing sample counts committed as a regression baseline.
const BASELINE_PATH: &str = "tests/fixtures/log_types_baseline.json";

const BASELINE_UPDATE_HINT: &str = "To raise the baseline after an improvement, run:\n  UPDATE_LOG_TYPES_BASELINE=1 cargo test --test log_types all_shipped_types_verify_upstream_samples -- --nocapture";

fn check_baseline_regressions(
    baseline: &BTreeMap<String, usize>,
    actual: &BTreeMap<String, usize>,
) -> Result<Vec<(String, usize, usize)>, Vec<String>> {
    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    for (id, &expected) in baseline {
        let got = actual.get(id).copied().unwrap_or(0);
        if got < expected {
            regressions.push(format!(
                "{id}: passed {got} samples, expected at least {expected}"
            ));
        } else if got > expected {
            improvements.push((id.clone(), expected, got));
        }
    }
    for (id, &got) in actual {
        if !baseline.contains_key(id) && got > 0 {
            improvements.push((id.clone(), 0, got));
        }
    }
    if regressions.is_empty() {
        Ok(improvements)
    } else {
        Err(regressions)
    }
}

fn check_wrong_detection_rate(wrong: usize, total: usize) -> Result<(), String> {
    if total == 0 {
        return Err("no samples evaluated".to_owned());
    }
    // Eight of them are Artifactory logs in the samples of the whole JFrog platform.
    if wrong.saturating_mul(95) > total {
        #[allow(clippy::cast_precision_loss)]
        let pct = (wrong as f64) * 100.0 / (total as f64);
        return Err(format!(
            "too many logs with a wrong type: {wrong} of {total} ({pct:.2}%)"
        ));
    }
    Ok(())
}

fn diff_json_values(path: &str, expected: &Value, actual: &Value, diffs: &mut Vec<String>) {
    if diffs.len() >= 5 {
        return;
    }
    match (expected, actual) {
        (Value::Object(em), Value::Object(am)) => {
            for (k, ev) in em {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match am.get(k) {
                    Some(av) => diff_json_values(&p, ev, av, diffs),
                    None => diffs.push(format!("missing {p} (expected {ev})")),
                }
            }
            for (k, av) in am {
                if !em.contains_key(k) {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    diffs.push(format!("extra {p} = {av}"));
                }
            }
        }
        (Value::Array(ea), Value::Array(aa)) => {
            if ea.len() != aa.len() {
                diffs.push(format!(
                    "{path}: array len expected {} got {} (expected={expected}, actual={actual})",
                    ea.len(),
                    aa.len()
                ));
                return;
            }
            for (idx, (ev, av)) in ea.iter().zip(aa.iter()).enumerate() {
                diff_json_values(&format!("{path}[{idx}]"), ev, av, diffs);
            }
        }
        (Value::Number(en), Value::Number(an)) => {
            let ef = en.as_f64().unwrap_or(f64::NAN);
            let af = an.as_f64().unwrap_or(f64::NAN);
            let tol = ef.abs().max(1.0) * 1e-6;
            if (ef - af).abs() > tol {
                diffs.push(format!("{path}: expected {en}, got {an}"));
            }
        }
        _ => {
            if expected != actual {
                diffs.push(format!("{path}: expected {expected}, got {actual}"));
            }
        }
    }
}

fn check_sample(reg: &LogTypeRegistry, type_id: &str, tc: &TestFixtureCase) -> Vec<String> {
    let Some(parsed) = reg.parse_with_type_and_meta(
        type_id,
        &tc.sample,
        tc.input_service.as_deref(),
        &tc.input_tags,
        HARNESS_RECEIVED_MS,
    ) else {
        return vec![format!("type '{type_id}' not found in registry")];
    };

    let mut diffs = Vec::new();
    diff_json_values(
        "custom",
        &Value::Object(tc.expected_custom.clone()),
        &Value::Object(parsed.custom.clone()),
        &mut diffs,
    );
    if let Some(exp_msg) = &tc.expected_message
        && exp_msg != &parsed.message
    {
        // When both expected and actual messages are JSON objects (e.g. YAML map samples
        // pretty-printed with Jackson `" : "` spacing vs compact JSON), compare semantically.
        let json_equal = match (
            serde_json::from_str::<Value>(exp_msg),
            serde_json::from_str::<Value>(&parsed.message),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !json_equal {
            diffs.push(format!(
                "message: expected {:?}, got {:?}",
                exp_msg, parsed.message
            ));
        }
    }
    if let Some(exp_status) = &tc.expected_status
        && parsed.status.as_deref() != Some(exp_status.as_str())
    {
        diffs.push(format!(
            "status: expected {:?}, got {:?}",
            exp_status, parsed.status
        ));
    }
    if let Some(exp_svc) = &tc.expected_service
        && parsed.service.as_deref() != Some(exp_svc.as_str())
    {
        diffs.push(format!(
            "service: expected {:?}, got {:?}",
            exp_svc, parsed.service
        ));
    }
    if let Some(exp_ts) = tc.expected_timestamp {
        // Datadog's test runner seeds incoming test events with `timestamp: 1` when no
        // date-remapper matches the log.
        let actual_ts = parsed.timestamp_ms.unwrap_or(1);
        if actual_ts != exp_ts {
            diffs.push(format!(
                "timestamp: expected {exp_ts}, got {:?}",
                parsed.timestamp_ms
            ));
        }
    }
    for tag in &tc.expected_tags {
        if tag == "source:LOGS_SOURCE" {
            continue;
        }
        if !parsed.tags.iter().any(|t| t == tag) {
            diffs.push(format!("missing tag '{tag}' (got {:?})", parsed.tags));
        }
    }
    diffs
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_shipped_types_verify_upstream_samples() {
    let defs = load_all_defs();
    assert!(!defs.is_empty(), "expected at least one shipped log type");

    let mut all_pass = 0usize;
    let mut total_with_tests = 0usize;
    let mut total_samples = 0usize;
    let mut passing_samples = 0usize;
    let mut compile_failures: Vec<(String, String)> = Vec::new();
    let mut sample_failures: Vec<(String, usize, usize, String)> = Vec::new();
    let mut actual_by_type: BTreeMap<String, usize> = BTreeMap::new();

    for def in defs {
        let id = def.id.clone();
        let Some(fixture) = load_test_fixture(&id) else {
            continue;
        };
        if fixture.tests.is_empty() {
            continue;
        }
        total_with_tests += 1;
        let reg = match LogTypeRegistry::from_defs(vec![def]) {
            Ok(r) => r,
            Err(e) => {
                actual_by_type.insert(id.clone(), 0);
                compile_failures.push((id, e));
                continue;
            }
        };

        let mut type_passed = 0usize;
        let mut type_failed = 0usize;
        let mut first_reason = String::new();
        for (idx, tc) in fixture.tests.iter().enumerate() {
            total_samples += 1;
            let diffs = check_sample(&reg, &id, tc);
            if diffs.is_empty() {
                passing_samples += 1;
                type_passed += 1;
            } else {
                type_failed += 1;
                if first_reason.is_empty() {
                    first_reason = format!("sample[{idx}]: {}", diffs.join("; "));
                }
            }
        }
        actual_by_type.insert(id.clone(), type_passed);
        if type_failed == 0 {
            all_pass += 1;
        } else {
            sample_failures.push((id, type_failed, fixture.tests.len(), first_reason));
        }
    }

    println!("\n=== LOG TYPES SAMPLE VERIFICATION ===");
    println!("Types with ALL samples passing: {all_pass} / {total_with_tests}");
    println!("Individual samples passing:     {passing_samples} / {total_samples}");
    if !compile_failures.is_empty() {
        println!("\nCompile failures ({}):", compile_failures.len());
        for (id, err) in &compile_failures {
            println!("  - {id}: {err}");
        }
    }
    if !sample_failures.is_empty() {
        println!("\nTypes with sample diffs ({}):", sample_failures.len());
        for (id, failed, total, reason) in &sample_failures {
            println!("  - {id} ({failed}/{total} failed): {reason}");
        }
    }

    if std::env::var("UPDATE_LOG_TYPES_BASELINE").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&actual_by_type).unwrap();
        std::fs::write(BASELINE_PATH, format!("{json}\n")).unwrap();
        println!(
            "\nUpdated {BASELINE_PATH} with {} types.",
            actual_by_type.len()
        );
    }

    let baseline_raw = std::fs::read_to_string(BASELINE_PATH).unwrap_or_else(|e| {
        panic!("failed to read baseline '{BASELINE_PATH}': {e}\n{BASELINE_UPDATE_HINT}");
    });
    let baseline: BTreeMap<String, usize> =
        serde_json::from_str(&baseline_raw).expect("valid log types baseline JSON");
    assert!(
        !baseline.is_empty(),
        "baseline '{BASELINE_PATH}' must not be empty"
    );

    match check_baseline_regressions(&baseline, &actual_by_type) {
        Ok(improvements) => {
            if !improvements.is_empty() {
                println!(
                    "\n{} type(s) beat the committed baseline:",
                    improvements.len()
                );
                for (id, old, new) in &improvements {
                    println!("  + {id}: {old} -> {new}");
                }
                println!("{BASELINE_UPDATE_HINT}");
            }
        }
        Err(regressions) => {
            panic!(
                "log types sample verification regressed below '{BASELINE_PATH}' ({} type(s)):\n  - {}",
                regressions.len(),
                regressions.join("\n  - ")
            );
        }
    }
}

/// Whether all of `part` is in `whole`.
fn is_in(part: &Value, whole: &Value) -> bool {
    match (part, whole) {
        (Value::Object(part), Value::Object(whole)) => part
            .iter()
            .all(|(name, value)| whole.get(name).is_some_and(|other| is_in(value, other))),
        _ => part == whole,
    }
}

/// Without the OCSF copy, all else that is found in a log must be the same. Fields that would
/// have moved into the copy stay.
#[test]
fn ocsf_can_be_left_out() {
    let types = |ocsf| {
        let cfg = LogTypesConfig {
            enabled: true,
            only_sure: false,
            ocsf,
            ..LogTypesConfig::default()
        };
        LogTypeRegistry::compile(&cfg).unwrap()
    };
    let (with, without) = (types(true), types(false));
    let mut wrong = Vec::new();
    let mut copies = 0;
    for def in load_all_defs() {
        for case in load_test_fixture(&def.id).map_or_else(Vec::new, |f| f.tests) {
            let read = |types: &LogTypeRegistry| {
                let service = case.input_service.as_deref();
                let tags = &case.input_tags;
                types
                    .parse_with_type_and_meta(&def.id, &case.sample, service, tags, 1)
                    .unwrap()
            };
            let (mut all, less) = (read(&with), read(&without));
            copies += usize::from(all.custom.remove("ocsf").is_some());
            assert!(!less.custom.contains_key("ocsf"), "{}", def.id);
            let less_fields = Value::Object(less.custom.clone());
            let same_fields = is_in(&Value::Object(all.custom.clone()), &less_fields);
            all.custom.clone_from(&less.custom);
            // A type of JSON logs with nothing but that copy.
            all.matched &= less.matched;
            if !same_fields || all != less {
                wrong.push((def.id.clone(), all, less));
            }
        }
    }
    assert!(copies > 200, "{copies}");
    assert!(wrong.is_empty(), "{} differ: {:#?}", wrong.len(), wrong[0]);
}

#[test]
fn auto_detection_no_hint_report() {
    let defs = load_all_defs();
    let mut compilable = Vec::new();
    for def in defs {
        if LogTypeRegistry::from_defs(vec![def.clone()]).is_ok() {
            compilable.push(def);
        }
    }
    let reg = LogTypeRegistry::from_defs(compilable).unwrap();
    let mut cache = LogShapeCache::default();

    let mut total = 0usize;
    let mut right = 0usize;
    let mut web = 0usize;
    let mut wrong = 0usize;
    let mut ambiguous = 0usize;
    let mut unknown = 0usize;
    let mut wrong_breakdown: BTreeMap<(String, String), usize> = BTreeMap::new();

    for def in load_all_defs() {
        let Some(fixture) = load_test_fixture(&def.id) else {
            continue;
        };
        for tc in &fixture.tests {
            total += 1;
            let received_ms = tc.expected_timestamp.unwrap_or(HARNESS_RECEIVED_MS);
            let before = reg.stats_snapshot();
            match reg.detect_and_parse(None, b"", &tc.sample, received_ms, &mut cache) {
                Some((detected, _)) if detected.eq_ignore_ascii_case(&fixture.id) => {
                    right += 1;
                }
                // The format is the same for many servers.
                Some(("web-access", parsed)) if parsed.custom["http"]["status_code"].is_i64() => {
                    web += 1;
                }
                Some((detected, _)) => {
                    wrong += 1;
                    *wrong_breakdown
                        .entry((fixture.id.clone(), detected.to_owned()))
                        .or_insert(0) += 1;
                }
                None => {
                    let after = reg.stats_snapshot();
                    if after.ambiguous_total > before.ambiguous_total {
                        ambiguous += 1;
                    } else {
                        unknown += 1;
                    }
                }
            }
        }
    }

    let stats = reg.stats_snapshot();
    #[allow(clippy::cast_precision_loss)]
    let wrong_pct = (wrong as f64) * 100.0 / (total.max(1) as f64);
    println!("\n=== AUTO-DETECTION (NO HINT) TABLE ===");
    println!("Total samples: {total}");
    println!("Right type:    {right}");
    println!("Access logs:   {web}");
    println!("Wrong type:    {wrong} ({wrong_pct:.2}%)");
    println!("Ambiguous:     {ambiguous}");
    println!("Unknown:       {unknown}");
    println!(
        "Shape cache:   hits={}, rechecks={}",
        stats.cache_hits_total, stats.cache_rechecks_total
    );
    if !wrong_breakdown.is_empty() {
        println!("All misclassifications (expected -> detected: count):");
        let mut pairs: Vec<_> = wrong_breakdown.into_iter().collect();
        pairs.sort_by_key(|b| std::cmp::Reverse(b.1));
        for ((exp, got), cnt) in pairs {
            println!("  {exp} -> {got}: {cnt}");
        }
    }
    assert!(right > 0, "expected auto-detection to identify log types");
    if let Err(msg) = check_wrong_detection_rate(wrong, total) {
        panic!("{msg}");
    }
}

#[test]
fn baseline_and_wrong_rate_guards_fail_on_regression() {
    let mut baseline = BTreeMap::new();
    baseline.insert("nginx".to_owned(), 5);
    baseline.insert("postgres".to_owned(), 10);

    let mut regressed = baseline.clone();
    regressed.insert("nginx".to_owned(), 4);
    let err = check_baseline_regressions(&baseline, &regressed).unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("nginx"));

    let mut missing = BTreeMap::new();
    missing.insert("nginx".to_owned(), 5);
    let err_missing = check_baseline_regressions(&baseline, &missing).unwrap_err();
    assert_eq!(err_missing.len(), 1);
    assert!(err_missing[0].contains("postgres"));

    let mut improved = baseline.clone();
    improved.insert("postgres".to_owned(), 12);
    let gains = check_baseline_regressions(&baseline, &improved).unwrap();
    assert_eq!(gains, vec![("postgres".to_owned(), 10, 12)]);

    assert!(check_wrong_detection_rate(17, 1631).is_ok());
    assert!(check_wrong_detection_rate(18, 1631).is_err());
    assert!(check_wrong_detection_rate(0, 0).is_err());
}

#[test]
fn config_disabled_by_default_and_allow_list() {
    let default_cfg = HallowConfig::from_toml_str("").unwrap();
    assert!(!default_cfg.log_types.enabled);
    assert!(!default_cfg.log_types.replace_body);
    assert!(default_cfg.log_types.allow.is_empty());

    let replace_cfg = HallowConfig::from_toml_str(
        "[log_types]\nenabled = true\nreplace_body = true\nallow = [\"nginx\"]\n",
    )
    .unwrap();
    assert!(replace_cfg.log_types.enabled);
    assert!(replace_cfg.log_types.replace_body);

    let reg_off = LogTypeRegistry::compile(&default_cfg.log_types).unwrap();
    assert!(!reg_off.is_enabled());
    assert!(reg_off.is_empty());

    let allow_cfg = LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["nginx".to_owned()],
        ..LogTypesConfig::default()
    };
    let reg_allow = LogTypeRegistry::compile(&allow_cfg).unwrap();
    assert!(reg_allow.is_enabled());
    assert_eq!(reg_allow.len(), 1);

    // Full built-in registry with empty allow list compiles cleanly and recognizes logs.
    let all_cfg = LogTypesConfig {
        enabled: true,
        only_sure: false,
        ..LogTypesConfig::default()
    };
    let reg_all = LogTypeRegistry::compile(&all_cfg).unwrap();
    assert!(reg_all.is_enabled());
    assert!(reg_all.len() >= 200, "expected 200+ built-in log types");
    let mut cache = LogShapeCache::default();
    let recv_ms = 1_767_225_600_000_i64; // 2026-01-01T00:00:00Z
    let (hinted, parsed_hint) = reg_all
        .detect_and_parse(
            Some("nginx"),
            b"",
            r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /apache_pb.gif HTTP/1.0" 200 2326"#,
            recv_ms,
            &mut cache,
        )
        .unwrap();
    assert_eq!(hinted, "nginx");
    assert_eq!(parsed_hint.custom["http"]["status_code"], Value::from(200));

    let (detected, parsed) = reg_all
        .detect_and_parse(
            None,
            b"",
            "<190>2025-11-25T07:17:18Z: %ASA-4-733102: Threat-detection adds host 192.0.2.3 to shun list",
            recv_ms,
            &mut cache,
        )
        .unwrap();
    assert_eq!(detected, "cisco-asa");
    assert_eq!(parsed.custom["message_id"], Value::from("733102"));
    assert!(
        reg_all
            .detect_and_parse(
                None,
                b"",
                "unrecognized custom text xyz123",
                recv_ms,
                &mut cache
            )
            .is_none()
    );
    assert_eq!(reg_all.stats_snapshot().unknown_total, 1);
}

#[test]
fn pii_and_log_types_mask_email_card_and_urlencoded_email() {
    let cfg = HallowConfig::from_toml_str(
        r#"
[pii]
enabled = true

[log_types]
enabled = true
allow = ["nginx", "sonicwall-firewall"]
"#,
    )
    .unwrap();
    let reg = LogTypeRegistry::compile(&cfg.log_types).unwrap();
    let pii = PiiFirewall::compile(&cfg.pii).unwrap();
    let mut shape_cache = LogShapeCache::default();
    let mut pii_cache = pii.new_cache();
    let recv_ms = 1_767_225_600_000_i64;

    let secrets = [
        "alice@example.com",
        "bob%40example.com",
        "bob@example.com",
        "carol%40corp.org",
        "4532-0151-1283-0366",
        "4532015112830366",
        "dana@secret.io",
        "erin%40secret.io",
    ];

    let assert_no_leaks = |tape: &EventTape, ev_idx: usize, label: &str| {
        let ev = tape.event(ev_idx).unwrap();
        let body = String::from_utf8_lossy(tape.slice(ev.body));
        let svc = String::from_utf8_lossy(tape.slice(ev.service));
        for secret in secrets {
            assert!(
                !body.contains(secret),
                "{label}: leaked '{secret}' in body: {body}"
            );
            assert!(
                !svc.contains(secret),
                "{label}: leaked '{secret}' in service: {svc}"
            );
        }
        for (k, v) in tape.iter_fields(ev_idx) {
            let key_str = String::from_utf8_lossy(k);
            let val_str = match v {
                FieldValue::Str(r) | FieldValue::Json(r) => {
                    String::from_utf8_lossy(tape.slice(r)).into_owned()
                }
                FieldValue::Int(i) => i.to_string(),
                FieldValue::Float(f) => f.to_string(),
                FieldValue::Bool(b) => b.to_string(),
                FieldValue::Null => "null".to_owned(),
            };
            for secret in secrets {
                assert!(
                    !val_str.contains(secret),
                    "{label}: leaked '{secret}' in attribute '{key_str}' = {val_str}"
                );
            }
        }
    };

    // Case 1: Nginx combined access log with plain email, credit card, and URL-encoded emails
    // inside parsed URL query parameters (`http.url` and `http.url_details.queryString.*`).
    let mut tape = EventTape::with_capacity(8192, 128, 8);
    let nginx_line = r#"10.0.0.1 - alice@example.com [13/Jul/2016:10:55:36 +0000] "GET /pay?email=bob%40example.com&alt=carol%40corp.org&card=4532-0151-1283-0366 HTTP/1.1" 200 512 "https://shop.example/u/alice@example.com" "Mozilla/5.0""#;
    let idx1 = tape.push_event(EventKind::Log, 0, 0, b"nginx", nginx_line.as_bytes());
    assert!(reg.apply_to_tape(&mut tape, idx1, recv_ms, &mut shape_cache));
    // Verify fields actually got parsed by nginx before checking redaction.
    assert!(
        tape.get_str(idx1, b"http.url_details.queryString.email")
            .is_some()
    );
    assert!(
        tape.get_str(idx1, b"http.url_details.queryString.card")
            .is_some()
    );
    let _ = pii.redact_event_cached(&mut tape, idx1, &mut pii_cache);
    assert_no_leaks(&tape, idx1, "nginx");
    let red_email = String::from_utf8_lossy(
        tape.get_str(idx1, b"http.url_details.queryString.email")
            .unwrap(),
    );
    assert!(red_email.contains("[REDACTED:EMAIL]"), "got {red_email}");
    let red_card = String::from_utf8_lossy(
        tape.get_str(idx1, b"http.url_details.queryString.card")
            .unwrap(),
    );
    assert!(red_card.contains("[REDACTED:CC]"), "got {red_card}");

    // Case 2: Key-value firewall log where an unquoted 16-digit PAN is parsed as `FieldValue::Int`
    // alongside plain and URL-encoded emails.
    let kv_line = r#"<133>  id=firewall sn=0019206645 time="2024-09-03 10:42:36 UTC" fw=10.10.10.10 pan=4532015112830366 usr="dana@secret.io" msg="redirect=erin%40secret.io""#;
    let idx2 = tape.push_event(
        EventKind::Log,
        0,
        0,
        b"sonicwall-firewall",
        kv_line.as_bytes(),
    );
    assert!(reg.apply_to_tape(&mut tape, idx2, recv_ms, &mut shape_cache));
    let _ = pii.redact_event_cached(&mut tape, idx2, &mut pii_cache);
    assert_no_leaks(&tape, idx2, "sonicwall-kv");
}
