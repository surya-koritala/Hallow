#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::event::ParsedLogEvent;
use super::super::steps::exec_attribute_remapper;
use super::super::{
    CategoryRule, LogShapeCache, LogTypeDef, LogTypeRegistry, LogTypesConfig, ProcessorDef,
};
use super::{MAX_PLANS, MAX_ROUTES};
use crate::destinations::fields::FieldsText;
use crate::destinations::{DestinationConfig, DestinationKind, FieldsForm};
use crate::pii::{PiiConfig, PiiFirewall};
use crate::tape::{EventKind, EventTape, FieldValue};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

const RECV_MS: i64 = 1_767_225_600_000;
const MAX_DIFF_LINES: usize = 20;

#[derive(Deserialize)]
struct FixtureFile {
    id: String,
    tests: Vec<FixtureCase>,
}

#[derive(Deserialize)]
struct FixtureCase {
    sample: String,
}

#[derive(Debug, PartialEq, Eq)]
struct TapeSnap {
    applied: bool,
    body: Vec<u8>,
    timestamp_ns: u64,
    severity: u8,
    service: Vec<u8>,
    fields: Vec<(Vec<u8>, String)>,
    encoded_json: Vec<u8>,
}

fn json_form() -> FieldsForm {
    FieldsForm::of(&DestinationConfig {
        kind: DestinationKind::DatadogLogs,
        ..Default::default()
    })
}

fn format_field_val(tape: &EventTape, val: FieldValue) -> String {
    match val {
        FieldValue::Str(r) => format!("{:?}", String::from_utf8_lossy(tape.slice(r))),
        FieldValue::Json(r) => format!("json({})", String::from_utf8_lossy(tape.slice(r))),
        FieldValue::Int(i) => i.to_string(),
        FieldValue::Float(f) => format!("{f} (0x{:016x})", f.to_bits()),
        FieldValue::Bool(b) => b.to_string(),
        FieldValue::Null => "null".to_owned(),
    }
}

fn snap_tape(applied: bool, tape: &EventTape, ev: usize, form: &FieldsForm) -> TapeSnap {
    let meta = *tape.event(ev).unwrap();
    let fields = tape
        .iter_fields(ev)
        .map(|(k, v)| (k.to_vec(), format_field_val(tape, v)))
        .collect();
    let mut encoded = FieldsText::default();
    form.add_tape_fields(&mut encoded, tape, ev);
    TapeSnap {
        applied,
        body: tape.slice(meta.body).to_vec(),
        timestamp_ns: meta.timestamp_ns,
        severity: meta.severity,
        service: tape.slice(meta.service).to_vec(),
        fields,
        encoded_json: encoded.members().to_vec(),
    }
}

fn join_vals(vals: &[&str]) -> String {
    if vals.len() == 1 {
        vals[0].to_owned()
    } else {
        format!("[{}]", vals.join(", "))
    }
}

fn push_diff_line(lines: &mut Vec<String>, extra: &mut usize, line: String) {
    if lines.len() < MAX_DIFF_LINES {
        lines.push(line);
    } else {
        *extra += 1;
    }
}

/// Returns a short human-readable text showing only the metadata or fields that differ.
#[allow(clippy::too_many_lines)]
fn diff_snaps(plan: &TapeSnap, reference: &TapeSnap) -> Option<String> {
    if plan == reference {
        return None;
    }
    let mut lines = Vec::new();
    let mut extra = 0usize;

    if plan.applied != reference.applied {
        push_diff_line(
            &mut lines,
            &mut extra,
            format!("applied: plan={} ref={}", plan.applied, reference.applied),
        );
    }
    if plan.body != reference.body {
        push_diff_line(
            &mut lines,
            &mut extra,
            format!(
                "body: plan={:?} ref={:?}",
                String::from_utf8_lossy(&plan.body),
                String::from_utf8_lossy(&reference.body),
            ),
        );
    }
    if plan.timestamp_ns != reference.timestamp_ns {
        push_diff_line(
            &mut lines,
            &mut extra,
            format!(
                "timestamp_ns: plan={} ref={}",
                plan.timestamp_ns, reference.timestamp_ns
            ),
        );
    }
    if plan.severity != reference.severity {
        push_diff_line(
            &mut lines,
            &mut extra,
            format!(
                "severity: plan={} ref={}",
                plan.severity, reference.severity
            ),
        );
    }
    if plan.service != reference.service {
        push_diff_line(
            &mut lines,
            &mut extra,
            format!(
                "service: plan={:?} ref={:?}",
                String::from_utf8_lossy(&plan.service),
                String::from_utf8_lossy(&reference.service),
            ),
        );
    }

    let mut plan_map: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (k, v) in &plan.fields {
        plan_map
            .entry(String::from_utf8_lossy(k).into_owned())
            .or_default()
            .push(v.as_str());
    }
    let mut ref_map: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (k, v) in &reference.fields {
        ref_map
            .entry(String::from_utf8_lossy(k).into_owned())
            .or_default()
            .push(v.as_str());
    }

    let mut all_keys: Vec<&str> = plan_map
        .keys()
        .chain(ref_map.keys())
        .map(String::as_str)
        .collect();
    all_keys.sort_unstable();
    all_keys.dedup();

    let mut field_diffs = 0usize;
    for key in all_keys {
        let pv = plan_map.get(key).map_or(&[][..], Vec::as_slice);
        let rv = ref_map.get(key).map_or(&[][..], Vec::as_slice);
        if pv == rv {
            continue;
        }
        field_diffs += 1;
        let line = if pv.is_empty() {
            format!("missing field {key}: ref={}", join_vals(rv))
        } else if rv.is_empty() {
            format!("extra field {key}: plan={}", join_vals(pv))
        } else {
            format!("field {key}: plan={} ref={}", join_vals(pv), join_vals(rv))
        };
        push_diff_line(&mut lines, &mut extra, line);
    }

    if field_diffs == 0 && plan.fields != reference.fields {
        for (idx, ((pk, pv), (rk, rv))) in plan.fields.iter().zip(&reference.fields).enumerate() {
            if pk != rk || pv != rv {
                push_diff_line(
                    &mut lines,
                    &mut extra,
                    format!(
                        "field order at #{idx}: plan={}={} ref={}={}",
                        String::from_utf8_lossy(pk),
                        pv,
                        String::from_utf8_lossy(rk),
                        rv,
                    ),
                );
                break;
            }
        }
    }

    if plan.encoded_json != reference.encoded_json {
        let idx = plan
            .encoded_json
            .iter()
            .zip(&reference.encoded_json)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| plan.encoded_json.len().min(reference.encoded_json.len()));
        let start = idx.saturating_sub(20);
        let plan_end = (idx + 40).min(plan.encoded_json.len());
        let ref_end = (idx + 40).min(reference.encoded_json.len());
        push_diff_line(
            &mut lines,
            &mut extra,
            format!(
                "encoded_json at byte {idx}: plan={:?} ref={:?}",
                String::from_utf8_lossy(&plan.encoded_json[start..plan_end]),
                String::from_utf8_lossy(&reference.encoded_json[start..ref_end]),
            ),
        );
    }

    if extra > 0 {
        lines.push(format!("... (+{extra} more differences)"));
    }
    Some(lines.join("\n"))
}

fn assert_snaps_equal(label: &str, plan: &TapeSnap, reference: &TapeSnap) {
    let diff = diff_snaps(plan, reference);
    assert!(diff.is_none(), "{label}\n{}", diff.unwrap_or_default());
}

fn run_on_tape(
    reg: &LogTypeRegistry,
    tape: &mut EventTape,
    svc: &[u8],
    body: &str,
    pre_fields: &[(&[u8], &[u8])],
    cache: &mut LogShapeCache,
    form: &FieldsForm,
) -> TapeSnap {
    tape.clear();
    let ev = tape.push_event(EventKind::Log, 0, 9, svc, body.as_bytes());
    for &(k, v) in pre_fields {
        let _ = tape.set_str(ev, k, v);
    }
    let applied = reg.apply_to_tape(tape, ev, RECV_MS, cache);
    snap_tape(applied, tape, ev, form)
}

#[allow(clippy::too_many_arguments)]
fn run_pair(
    label: &str,
    reg: &LogTypeRegistry,
    svc: &[u8],
    body: &str,
    pre_fields: &[(&[u8], &[u8])],
    cache_on: &mut LogShapeCache,
    cache_off: &mut LogShapeCache,
    form: &FieldsForm,
) {
    let mut t_on = EventTape::default();
    let mut t_off = EventTape::default();
    let snap_on = run_on_tape(reg, &mut t_on, svc, body, pre_fields, cache_on, form);
    let snap_off = run_on_tape(reg, &mut t_off, svc, body, pre_fields, cache_off, form);
    assert_snaps_equal(label, &snap_on, &snap_off);
}

#[test]
fn what_cannot_be_converted_stays_in_the_log() {
    let sources = ["code".to_owned()];
    for (value, wanted) in [
        (r#""200""#, "200"),
        (r#""N/A""#, r#""N/A""#),
        (r#"{"x":1}"#, r#"{"x":1}"#),
    ] {
        let mut log = ParsedLogEvent::new("");
        let value = serde_json::from_str(value).unwrap();
        log.custom.insert("code".to_owned(), value);
        let format = Some("integer");
        assert!(exec_attribute_remapper(
            &mut log, &sources, false, "status", false, false, true, format
        ));
        let left = Value::Object(log.custom).to_string();
        assert_eq!(left, format!(r#"{{"status":{wanted}}}"#));
    }
}

#[test]
fn all_fixtures_and_builtins_match_reference_three_times() {
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let dir = Path::new("tests/fixtures/log_types");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();

    let mut total_samples = 0usize;
    for path in paths {
        let raw = std::fs::read_to_string(&path).unwrap();
        let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
        let hint_fields = [(b"hallow.log_type".as_slice(), fixture.id.as_bytes())];

        for (mode, pre) in [("auto", &[][..]), ("hint", &hint_fields[..])] {
            let mut cache_on = LogShapeCache::default();
            let mut cache_off = LogShapeCache::default();
            cache_off.set_plans_disabled(true);

            for run in 1..=3 {
                for (idx, case) in fixture.tests.iter().enumerate() {
                    if mode == "auto" && run == 1 {
                        total_samples += 1;
                    }
                    let label = format!("{}[{idx}] {mode} (run {run})", fixture.id);
                    run_pair(
                        &label,
                        &reg,
                        b"",
                        &case.sample,
                        pre,
                        &mut cache_on,
                        &mut cache_off,
                        &form,
                    );
                }
            }
        }
    }
    assert!(total_samples > 100);
}

#[test]
#[allow(clippy::too_many_lines)]
fn changed_values_and_edge_cases_match_reference() {
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let fg_base = concat!(
        r#"date=2025-05-10 time=12:15:35 devname="branch-fw" devid="FGT60D4614044725" "#,
        r#"logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" "#,
        r#"srcip=192.0.2.160 srcport=58436 srcintf="internal3" dstip=198.51.100.254 "#,
        r#"dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 "#,
        r#"service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 sentpkt=10 rcvdpkt=9"#,
    );
    let fg_words = concat!(
        r#"date=2025-05-10 time=12:15:35 devname="edge-fw" devid="FGT60D4614044725" "#,
        r#"logid="0000000013" type="traffic" subtype="forward" level="error" vd="root" "#,
        r#"srcip=10.1.2.3 srcport=notaport srcintf="lan" dstip=10.4.5.6 "#,
        r#"dstport=8080 dstintf="wan2" sessionid=abc proto=tcp action="deny" policyid=nine "#,
        r#"service="HTTP" duration=short sentbyte=none rcvdbyte=0 sentpkt=1 rcvdpkt=2"#,
    );
    let fg_escapes = concat!(
        r#"date=2025-05-10 time=12:15:35 devname="fw \"quoted\" café" devid="FGT60D4614044725" "#,
        r#"logid="0000000013" type="traffic" subtype="forward" level="warning" vd="" "#,
        r#"srcip=192.0.2.160 srcport=443 srcintf="a\\b" dstip=198.51.100.254 "#,
        r#"dstport=443 dstintf="wan1" sessionid=1 proto=6 action="close" policyid=1 "#,
        r#"service="HTTPS" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0"#,
    );
    let fg_missing = concat!(
        r#"date=2025-05-10 time=12:15:35 devname="branch-fw" devid="FGT60D4614044725" "#,
        r#"logid="0000000013" type="traffic" subtype="forward" level="notice" "#,
        r#"srcip=192.0.2.160 dstip=198.51.100.254 proto=6 action="close""#,
    );
    let fg_doubled = format!("{fg_base} srcip=10.9.8.7 action=\"deny\"");
    let fg_reordered = concat!(
        r#"rcvdbyte=4632 sentbyte=2190 duration=61 service="HTTPS" policyid=10 action="close" "#,
        r#"proto=6 sessionid=713111 dstintf="wan1" dstport=443 dstip=198.51.100.254 "#,
        r#"srcintf="internal3" srcport=58436 srcip=192.0.2.160 vd="root" level="notice" "#,
        r#"subtype="forward" type="traffic" logid="0000000013" devid="FGT60D4614044725" "#,
        r#"devname="branch-fw" time=12:15:35 date=2025-05-10"#,
    );

    let suri_base = concat!(
        r#"{"timestamp":"2024-04-25T03:06:41.058582+0530","flow_id":674704251484567,"#,
        r#""in_iface":"ens160","event_type":"flow","src_ip":"10.10.10.10","src_port":138,"#,
        r#""dest_ip":"20.20.20.20","dest_port":138,"proto":"UDP","app_proto":"failed","#,
        r#""flow":{"pkts_toserver":1,"pkts_toclient":0,"bytes_toserver":243,"bytes_toclient":0,"#,
        r#""start":"2024-04-25T03:06:02.353699+0530","end":"2024-04-25T03:06:02.353699+0530","#,
        r#""age":0,"state":"new","reason":"timeout","alerted":false}}"#,
    );
    let suri_http = concat!(
        r#"{"timestamp":"2024-04-25T03:06:53.130838+0530","flow_id":891677046600244,"#,
        r#""in_iface":"ens160","event_type":"http","src_ip":"10.10.10.10","src_port":44182,"#,
        r#""dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","http":{"hostname":"example.com","#,
        r#""url":"/a/b?x=1&y=2","http_user_agent":"Mozilla/5.0 Chrome/120.0","http_method":"GET","#,
        r#""protocol":"HTTP/1.1","status":404,"length":512}}"#,
    );
    let suri_doubled = concat!(
        r#"{"event_type":"flow","event_type":"alert","timestamp":"2024-04-25T03:06:41.058582+0530","#,
        r#""src_ip":"10.10.10.10","src_ip":"10.20.30.40","dest_ip":"20.20.20.20","proto":"TCP","#,
        r#""alert":{"severity":2,"signature":"test \"sig\" \u00e9","action":"blocked","#,
        r#""metadata":{"tags":["a","b"],"empty":[]}},"null_drop":null}"#,
    );
    let suri_missing = concat!(
        r#"{"timestamp":"2024-04-25T03:06:41.058582+0530","event_type":"flow","#,
        r#""in_iface":"eth0","proto":"TCP"}"#,
    );

    let mut fg_300 = fg_base.to_owned();
    for i in 0..300 {
        let _ = write!(fg_300, " extra_{i}=val_{i}");
    }
    let mut suri_300 = suri_missing.trim_end_matches('}').to_owned();
    for i in 0..300 {
        let _ = write!(suri_300, r#","extra_{i}":{i}"#);
    }
    suri_300.push('}');

    for (label, body) in [
        ("fg_base_1", fg_base),
        ("fg_base_2", fg_base),
        ("fg_words", fg_words),
        ("fg_escapes", fg_escapes),
        ("fg_missing", fg_missing),
        ("fg_doubled", &fg_doubled),
        ("fg_reordered", fg_reordered),
        ("suri_base_1", suri_base),
        ("suri_base_2", suri_base),
        ("suri_http", suri_http),
        ("suri_doubled", suri_doubled),
        ("suri_missing", suri_missing),
        ("fg_300", &fg_300),
        ("suri_300", &suri_300),
    ] {
        run_pair(
            label,
            &reg,
            b"",
            body,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }

    // Pre-existing fields and incoming service must be preserved identically.
    let pre = [
        (b"status".as_slice(), b"pre_status".as_slice()),
        (b"network.client.ip".as_slice(), b"keep-ip".as_slice()),
    ];
    for run in 1..=3 {
        run_pair(
            &format!("pre_fg_{run}"),
            &reg,
            b"existing_svc",
            fg_base,
            &pre,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        run_pair(
            &format!("pre_suri_{run}"),
            &reg,
            b"existing_svc",
            suri_base,
            &pre,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }

    // PII redaction after plan execution must match the reference path byte for byte.
    let pii = PiiFirewall::compile(&PiiConfig {
        enabled: true,
        detect_email: true,
        detect_ipv4: true,
        ..Default::default()
    })
    .unwrap();
    let pii_fg = format!("{fg_base} user=\"alice@example.com\"");
    let pii_suri = suri_http.replace("example.com", "bob@example.com");
    let mut scratch = Vec::new();
    for (label, body) in [("pii_fg", pii_fg.as_str()), ("pii_suri", pii_suri.as_str())] {
        for run in 1..=2 {
            let mut t_on = EventTape::default();
            let e_on = t_on.push_event(EventKind::Log, 0, 9, b"", body.as_bytes());
            let ok_on = reg.apply_to_tape(&mut t_on, e_on, RECV_MS, &mut cache_on);
            pii.redact_event(&mut t_on, e_on, &mut scratch);

            let mut t_off = EventTape::default();
            let e_off = t_off.push_event(EventKind::Log, 0, 9, b"", body.as_bytes());
            let ok_off = reg.apply_to_tape(&mut t_off, e_off, RECV_MS, &mut cache_off);
            pii.redact_event(&mut t_off, e_off, &mut scratch);

            assert_snaps_equal(
                &format!("{label}_{run}"),
                &snap_tape(ok_on, &t_on, e_on, &form),
                &snap_tape(ok_off, &t_off, e_off, &form),
            );
        }
    }
}

#[test]
fn fortigate_traffic_and_suricata_flow_use_plan_on_second_call() {
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let fg_logs = [
        concat!(
            r#"date=2025-05-10 time=12:15:35 devname="fw1" devid="FGT60D4614044725" "#,
            r#"logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" "#,
            r#"srcip=192.0.2.1 srcport=50001 dstip=198.51.100.1 dstport=443 proto=6 "#,
            r#"action="close" sentbyte=100 rcvdbyte=200"#,
        ),
        concat!(
            r#"date=2025-05-10 time=12:15:36 devname="fw2" devid="FGT60D4614044725" "#,
            r#"logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" "#,
            r#"srcip=192.0.2.2 srcport=50002 dstip=198.51.100.2 dstport=80 proto=6 "#,
            r#"action="accept" sentbyte=300 rcvdbyte=400"#,
        ),
        concat!(
            r#"date=2025-05-10 time=12:15:37 devname="fw3" devid="FGT60D4614044725" "#,
            r#"logid="0000000013" type="traffic" subtype="forward" level="error" vd="root" "#,
            r#"srcip=192.0.2.3 srcport=50003 dstip=198.51.100.3 dstport=22 proto=6 "#,
            r#"action="deny" sentbyte=500 rcvdbyte=600"#,
        ),
    ];
    for (idx, body) in fg_logs.iter().enumerate() {
        let before = cache_on.plan_hits();
        run_pair(
            &format!("fg_hit_{idx}"),
            &reg,
            b"",
            body,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        if idx >= 1 {
            assert_eq!(cache_on.plan_hits(), before + 1, "fg run {idx}");
        }
    }

    let suri_logs = [
        concat!(
            r#"{"timestamp":"2024-04-25T03:06:41.058582+0530","flow_id":1001,"#,
            r#""in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.1","src_port":1000,"#,
            r#""dest_ip":"20.0.0.1","dest_port":443,"proto":"TCP","flow":{"pkts_toserver":1,"#,
            r#""pkts_toclient":2,"bytes_toserver":10,"bytes_toclient":20}}"#,
        ),
        concat!(
            r#"{"timestamp":"2024-04-25T03:06:42.100000+0530","flow_id":1002,"#,
            r#""in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.2","src_port":2000,"#,
            r#""dest_ip":"20.0.0.2","dest_port":80,"proto":"UDP","flow":{"pkts_toserver":3,"#,
            r#""pkts_toclient":4,"bytes_toserver":30,"bytes_toclient":40}}"#,
        ),
        concat!(
            r#"{"timestamp":"2024-04-25T03:06:43.200000+0530","flow_id":1003,"#,
            r#""in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.3","src_port":3000,"#,
            r#""dest_ip":"20.0.0.3","dest_port":53,"proto":"UDP","flow":{"pkts_toserver":5,"#,
            r#""pkts_toclient":6,"bytes_toserver":50,"bytes_toclient":60}}"#,
        ),
    ];
    for (idx, body) in suri_logs.iter().enumerate() {
        let before = cache_on.plan_hits();
        run_pair(
            &format!("suri_hit_{idx}"),
            &reg,
            b"",
            body,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        if idx >= 1 {
            assert_eq!(cache_on.plan_hits(), before + 1, "suri run {idx}");
        }
    }

    // Cache bounds hold even when flooded with unique layouts.
    let mut tape = EventTape::default();
    for i in 0..(MAX_PLANS + 64) {
        let body = format!(
            r#"{{"timestamp":"2024-04-25T03:06:41.058582+0530","flow_id":{i},"in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.1","src_port":1000,"dest_ip":"20.0.0.1","dest_port":443,"proto":"TCP","flow":{{"pkts_toserver":1,"pkts_toclient":2,"bytes_toserver":10,"bytes_toclient":20}},"u_{i}":1}}"#
        );
        let _ = run_on_tape(&reg, &mut tape, b"", &body, &[], &mut cache_on, &form);
    }
    assert!(!cache_on.plans.entries.is_empty());
    assert!(cache_on.plans.entries.len() <= MAX_PLANS);
    assert!(cache_on.plans.routes.len() <= MAX_ROUTES);
}

#[test]
#[allow(clippy::too_many_lines)]
fn conditional_writes_and_step_edge_cases_match_reference() {
    let json_def = LogTypeDef {
        id: "edge_json".to_owned(),
        name: "Edge JSON".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "edge_json.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["edge_json".to_owned()],
        detect_literals: vec![
            "\"edge_mark_one\"".to_owned(),
            "\"edge_mark_two\"".to_owned(),
        ],
        detect_least: 2,
        json_hint: true,
        processors: vec![
            // Two chained category processors targeting the same field (`category`).
            ProcessorDef::CategoryProcessor {
                name: "cat1".to_owned(),
                enabled: true,
                target: "category".to_owned(),
                categories: vec![CategoryRule {
                    name: "dos".to_owned(),
                    query: "@msgid:DOS_EVENT".to_owned(),
                }],
            },
            ProcessorDef::CategoryProcessor {
                name: "cat2".to_owned(),
                enabled: true,
                target: "category".to_owned(),
                categories: vec![CategoryRule {
                    name: "auth".to_owned(),
                    query: "@msgid:AUTH_EVENT".to_owned(),
                }],
            },
            // Lookup without default preserving pre-existing `mapped`.
            ProcessorDef::LookupProcessor {
                name: "lookup".to_owned(),
                enabled: true,
                source: "code".to_owned(),
                target: "mapped".to_owned(),
                lookup_table: vec![("1.0".to_owned(), "one".to_owned())],
                default_lookup: None,
            },
            // Conditional StringBuilder referencing a MaybeLeaf (`maybe_tag`).
            ProcessorDef::CategoryProcessor {
                name: "maybe_cat".to_owned(),
                enabled: true,
                target: "maybe_tag".to_owned(),
                categories: vec![CategoryRule {
                    name: "hit".to_owned(),
                    query: "@flag:true".to_owned(),
                }],
            },
            ProcessorDef::StringBuilderProcessor {
                name: "sb".to_owned(),
                enabled: true,
                target: "built".to_owned(),
                template: "%{maybe_tag}-%{code}".to_owned(),
                replace_missing: false,
            },
            // Fallible cast preserving existing `num_out` when cast fails.
            ProcessorDef::AttributeRemapper {
                name: "cast".to_owned(),
                enabled: true,
                sources: vec!["raw_num".to_owned()],
                source_type: "attribute".to_owned(),
                target: "num_out".to_owned(),
                target_type: "attribute".to_owned(),
                preserve_source: true,
                override_on_conflict: true,
                target_format: Some("integer".to_owned()),
            },
            // Tag remapper on object/array + unknown target_format passthrough.
            ProcessorDef::AttributeRemapper {
                name: "obj_tag".to_owned(),
                enabled: true,
                sources: vec!["tag_src".to_owned()],
                source_type: "attribute".to_owned(),
                target: "env".to_owned(),
                target_type: "tag".to_owned(),
                preserve_source: false,
                override_on_conflict: true,
                target_format: Some("unknown_fmt".to_owned()),
            },
            // Numeric message & service remappers queried afterwards.
            ProcessorDef::MessageRemapper {
                name: "msg".to_owned(),
                enabled: true,
                sources: vec!["msg_src".to_owned()],
            },
            ProcessorDef::ServiceRemapper {
                name: "svc".to_owned(),
                enabled: true,
                sources: vec!["svc_src".to_owned()],
            },
            ProcessorDef::CategoryProcessor {
                name: "svc_msg_check".to_owned(),
                enabled: true,
                target: "checked".to_owned(),
                categories: vec![CategoryRule {
                    name: "matched".to_owned(),
                    query: "service:42 AND message:1.0".to_owned(),
                }],
            },
            // GeoIp + ExcludeAttribute on uncertain node + UrlParser child access.
            ProcessorDef::GeoIpParser {
                name: "geo".to_owned(),
                enabled: true,
                sources: vec!["ip".to_owned()],
                target: "geo.client".to_owned(),
            },
            ProcessorDef::CategoryProcessor {
                name: "drop_cat".to_owned(),
                enabled: true,
                target: "drop_target".to_owned(),
                categories: vec![CategoryRule {
                    name: "yes".to_owned(),
                    query: "@drop_flag:true".to_owned(),
                }],
            },
            ProcessorDef::ExcludeAttribute {
                name: "drop_maybe".to_owned(),
                enabled: true,
                attribute_to_exclude: "drop_target".to_owned(),
            },
            ProcessorDef::UrlParser {
                name: "url".to_owned(),
                enabled: true,
                sources: vec!["req_url".to_owned()],
                target: "http.url_details".to_owned(),
                normalize_ending_slashes: false,
            },
            ProcessorDef::AttributeRemapper {
                name: "url_child".to_owned(),
                enabled: true,
                sources: vec!["http.url_details.path".to_owned()],
                source_type: "attribute".to_owned(),
                target: "extracted_path".to_owned(),
                target_type: "attribute".to_owned(),
                preserve_source: true,
                override_on_conflict: false,
                target_format: None,
            },
        ],
        unsupported_processors: Vec::new(),
    };

    let kv_def = LogTypeDef {
        id: "edge_kv".to_owned(),
        name: "Edge KV".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "edge_kv.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["edge_kv".to_owned()],
        detect_literals: vec!["edge_kv_one=".to_owned(), "edge_kv_two=".to_owned()],
        detect_least: 2,
        json_hint: false,
        processors: vec![ProcessorDef::GrokParser {
            name: "kv".to_owned(),
            enabled: true,
            source: "message".to_owned(),
            support_rules: String::new(),
            match_rules: "r %{data::keyvalue}".to_owned(),
        }],
        unsupported_processors: Vec::new(),
    };

    let reg = LogTypeRegistry::from_defs(vec![json_def, kv_def]).unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let cases: &[(&str, &str)] = &[
        // Compiled plan: neither category matches -> keeps "network"; lookup misses -> keeps "keep".
        (
            "edge_json",
            r#"{"edge_mark_one":1,"edge_mark_two":2,"category":"network","msgid":"OTHER","code":2.0,"mapped":"keep","flag":false,"built":"orig","raw_num":"bad","num_out":7,"tag_src":{"k":1},"msg_src":1.0,"svc_src":42,"ip":"1.2.3.4"}"#,
        ),
        // Compiled plan: first category matches -> second must NOT erase "dos"; lookup hits "1.0".
        (
            "edge_json",
            r#"{"edge_mark_one":1,"edge_mark_two":2,"category":"network","msgid":"DOS_EVENT","code":1.0,"mapped":"keep","flag":true,"built":"orig","raw_num":"99","num_out":7,"tag_src":[1,2],"msg_src":1.0,"svc_src":42,"ip":""}"#,
        ),
        // Soundness fallback cases: object category target, scalar geo ancestor, uncertain exclude, URL child read.
        (
            "edge_json",
            r#"{"edge_mark_one":1,"edge_mark_two":2,"category":{"nested":1},"msgid":"AUTH_EVENT","code":1.0,"flag":true,"drop_flag":true,"geo":"scalar_ancestor","ip":"1.2.3.4","req_url":"http://example.com/p"}"#,
        ),
        // Compiled plan: multi-level duplicate JSON object replacement + empty object pruning.
        (
            "edge_json",
            r#"{"edge_mark_one":1,"edge_mark_two":2,"msgid":"OTHER","a":{"b":{"x":1}},"a":{"b":{"y":2}},"empty_parent":{}}"#,
        ),
        // Compiled plan: quoted KV key and leading-dot float.
        (
            "edge_kv",
            r#"edge_kv_one=a edge_kv_two=b "my key"=hello ratio=.5 empty_q="   " num=0013"#,
        ),
    ];

    for run in 1..=3 {
        for (idx, &(id, body)) in cases.iter().enumerate() {
            let hint = [(b"hallow.log_type".as_slice(), id.as_bytes())];
            run_pair(
                &format!("edge[{idx}] auto run {run}"),
                &reg,
                b"",
                body,
                &[],
                &mut cache_on,
                &mut cache_off,
                &form,
            );
            run_pair(
                &format!("edge[{idx}] hint run {run}"),
                &reg,
                b"",
                body,
                &hint,
                &mut cache_on,
                &mut cache_off,
                &form,
            );
        }
    }
    assert!(cache_on.plan_hits() >= 15);
}

// ============================================================================
// 20,000-Log Fixed-Seed Randomized Differential Test
// ============================================================================

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[derive(Clone)]
enum JsonMutVal {
    Obj(Vec<(String, Self)>),
    Raw(String),
}

impl JsonMutVal {
    fn from_value(v: Value) -> Self {
        match v {
            Value::Object(map) => Self::Obj(
                map.into_iter()
                    .map(|(k, val)| (k, Self::from_value(val)))
                    .collect(),
            ),
            other => Self::Raw(other.to_string()),
        }
    }

    fn render(&self, out: &mut String) {
        match self {
            Self::Raw(raw) => out.push_str(raw),
            Self::Obj(entries) => {
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push(':');
                    v.render(out);
                }
                out.push('}');
            }
        }
    }
}

enum SeedKind {
    Json(Vec<(String, JsonMutVal)>),
    Kv {
        header: String,
        sep: String,
        pairs: Vec<(String, String)>,
    },
    Text,
}

struct SeedLog {
    type_id: String,
    raw: String,
    kind: SeedKind,
}

type KvSeed = (String, String, Vec<(String, String)>);

fn split_kv_seed(raw: &str) -> Option<KvSeed> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return None;
    }
    let eq = trimmed.find('=')?;
    let pair_start = trimmed[..eq]
        .rfind(|c: char| c.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    let header = trimmed[..pair_start].to_owned();
    let rest = &trimmed[pair_start..];
    let sep = if rest.matches(", ").count() >= 3 {
        ", "
    } else {
        " "
    };

    let mut pairs = Vec::new();
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b',' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let key = rest[key_start..pos].trim();
        pos += 1; // '='
        let val_start = pos;
        if pos < bytes.len() && bytes[pos] == b'"' {
            pos += 1;
            while pos < bytes.len() {
                if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                    pos += 2;
                    continue;
                }
                if bytes[pos] == b'"' {
                    pos += 1;
                    break;
                }
                pos += 1;
            }
        } else if sep == ", " {
            while pos < bytes.len() && bytes[pos] != b',' {
                pos += 1;
            }
        } else {
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        if !key.is_empty() {
            pairs.push((key.to_owned(), rest[val_start..pos].to_owned()));
        }
    }
    (pairs.len() >= 3).then(|| (header, sep.to_owned(), pairs))
}

const JSON_SAME_LAYOUT_VALS: &[&str] = &[
    r#""""#,
    r#""   ""#,
    r#""network""#,
    r#""error""#,
    r#""warn""#,
    r#""info""#,
    r#""notice""#,
    r#""200""#,
    r#""404""#,
    r#""500""#,
    r#""10.20.30.40""#,
    r#""2025-05-10T12:15:35.123Z""#,
    r#""2025-05-10 12:15:35""#,
    r#""http://example.com:8080/a/b?k=1&v=2#frag""#,
    r#""Mozilla/5.0 (Windows NT 10.0) Chrome/120.0""#,
    r#""escaped \"quote\" \\ slash\nline""#,
    r#""caf\u00e9""#,
    "0",
    "-7",
    "6",
    "200",
    "1.0",
    "3.14",
    "1e8",
    "true",
    "false",
];

const JSON_STRUCT_VALS: &[&str] = &[
    r#""""#,
    "0",
    "-7",
    "6",
    "200",
    "1.0",
    "3.14",
    "true",
    "false",
    "null",
    "{}",
    r#"{"k":"v"}"#,
    r#"{"k":null}"#,
    r#"{"sub":{"x":1}}"#,
    "[]",
    r#"["a","b"]"#,
    "[1,2]",
    r#"[{"ip":"10.0.0.1"},{"ip":"10.0.0.2"}]"#,
];

const SYNTH_KEYS: &[&str] = &[
    "category",
    "status",
    "service",
    "message",
    "timestamp",
    "a.b",
    "extra",
    "",
];

fn random_json_val(rng: &mut Rng, allow_structural: bool) -> JsonMutVal {
    let raw = if allow_structural && rng.below(100) < 65 {
        *rng.pick(JSON_STRUCT_VALS)
    } else {
        *rng.pick(JSON_SAME_LAYOUT_VALS)
    };
    if allow_structural
        && raw.starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(raw)
    {
        return JsonMutVal::from_value(v);
    }
    JsonMutVal::Raw(raw.to_owned())
}

fn mutate_json_same_layout(entries: &mut [(String, JsonMutVal)], rng: &mut Rng) {
    if entries.is_empty() {
        return;
    }
    let edits = 1 + rng.below(3);
    for _ in 0..edits {
        let idx = rng.below(entries.len());
        let (key, val) = &mut entries[idx];
        match val {
            JsonMutVal::Obj(child) => mutate_json_same_layout(child, rng),
            JsonMutVal::Raw(raw) => {
                // Keep top-level special string keys as strings and arrays as arrays so layout matches.
                if matches!(key.as_str(), "message" | "status" | "service") && raw.starts_with('"')
                {
                    let s = *rng.pick(&JSON_SAME_LAYOUT_VALS[..17]);
                    *raw = s.to_owned();
                } else if raw.starts_with('[') {
                    *raw = (*rng.pick(&[r#"["x"]"#, "[1,2]", r#"["a","b"]"#])).to_owned();
                } else if raw != "null" {
                    *raw = (*rng.pick(JSON_SAME_LAYOUT_VALS)).to_owned();
                }
            }
        }
    }
}

fn mutate_json_structural(entries: &mut Vec<(String, JsonMutVal)>, rng: &mut Rng, depth: usize) {
    let ops = 1 + rng.below(4);
    for _ in 0..ops {
        if entries.is_empty() {
            entries.push((
                (*rng.pick(SYNTH_KEYS)).to_owned(),
                random_json_val(rng, true),
            ));
            continue;
        }
        match rng.below(7) {
            // Change value to empty string, number, bool, null, object, or array.
            0 | 1 => {
                let idx = rng.below(entries.len());
                if depth < 2
                    && rng.below(2) == 0
                    && let JsonMutVal::Obj(child) = &mut entries[idx].1
                {
                    mutate_json_structural(child, rng, depth + 1);
                } else {
                    entries[idx].1 = random_json_val(rng, true);
                }
            }
            // Remove a key.
            2 => {
                if entries.len() > 1 {
                    let idx = rng.below(entries.len());
                    entries.remove(idx);
                }
            }
            // Repeat an existing key (with same/different/null/object/array value).
            3 => {
                let src = rng.below(entries.len());
                let key = entries[src].0.clone();
                let val = if rng.below(3) == 0 {
                    entries[src].1.clone()
                } else {
                    random_json_val(rng, true)
                };
                let dst = rng.below(entries.len() + 1);
                entries.insert(dst, (key, val));
            }
            // Change key order (swap or rotate).
            4 => {
                let a = rng.below(entries.len());
                let b = rng.below(entries.len());
                entries.swap(a, b);
            }
            // Recurse into a nested object if present.
            5 => {
                if depth < 2 {
                    let idx = rng.below(entries.len());
                    if let JsonMutVal::Obj(child) = &mut entries[idx].1 {
                        mutate_json_structural(child, rng, depth + 1);
                    }
                }
            }
            // Insert a synthetic key with edge value.
            _ => {
                let key = (*rng.pick(SYNTH_KEYS)).to_owned();
                let dst = rng.below(entries.len() + 1);
                entries.insert(dst, (key, random_json_val(rng, true)));
            }
        }
    }
}

const KV_VALS: &[&str] = &[
    r#""""#,
    r#""   ""#,
    "0",
    "-7",
    "6",
    "200",
    "1.0",
    ".5",
    "3.14",
    "0000000013",
    "true",
    "false",
    "null",
    "error",
    "warn",
    "notice",
    "network",
    "10.20.30.40",
    r#""hello \"world\" \\ end""#,
    r#""café""#,
    "{a:1}",
    "[1,2]",
];

fn mutate_kv(
    header: &str,
    sep: &str,
    base: &[(String, String)],
    rng: &mut Rng,
    structural: bool,
) -> String {
    let mut pairs = base.to_vec();
    if structural {
        let ops = 1 + rng.below(4);
        for _ in 0..ops {
            if pairs.is_empty() {
                break;
            }
            match rng.below(5) {
                0 => {
                    let idx = rng.below(pairs.len());
                    pairs[idx].1 = (*rng.pick(KV_VALS)).to_owned();
                }
                1 => {
                    if pairs.len() > 1 {
                        let idx = rng.below(pairs.len());
                        pairs.remove(idx);
                    }
                }
                2 => {
                    let src = rng.below(pairs.len());
                    let key = if rng.below(4) == 0 {
                        format!("{}.sub", pairs[src].0)
                    } else {
                        pairs[src].0.clone()
                    };
                    let val = (*rng.pick(KV_VALS)).to_owned();
                    let dst = rng.below(pairs.len() + 1);
                    pairs.insert(dst, (key, val));
                }
                3 => {
                    let a = rng.below(pairs.len());
                    let b = rng.below(pairs.len());
                    pairs.swap(a, b);
                }
                _ => {
                    let key =
                        (*rng.pick(&["category", "status", "service", "\"my key\"", "extra"]))
                            .to_owned();
                    pairs.push((key, (*rng.pick(KV_VALS)).to_owned()));
                }
            }
        }
    } else {
        let edits = 1 + rng.below(3);
        for _ in 0..edits {
            if !pairs.is_empty() {
                let idx = rng.below(pairs.len());
                pairs[idx].1 = (*rng.pick(KV_VALS)).to_owned();
            }
        }
    }

    let mut out = String::with_capacity(header.len() + pairs.len() * 24);
    out.push_str(header);
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push_str(sep);
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn mutate_text(raw: &str, rng: &mut Rng) -> String {
    let mut parts: Vec<String> = raw.split(' ').map(str::to_owned).collect();
    if parts.is_empty() {
        return raw.to_owned();
    }
    let edits = 1 + rng.below(3);
    for _ in 0..edits {
        let idx = rng.below(parts.len());
        match rng.below(5) {
            0 => parts[idx] = (*rng.pick(&["200", "404", "500", "0", "1.0", "9999"])).to_owned(),
            1 => {
                parts[idx] = (*rng.pick(&[
                    "\"\"",
                    "true",
                    "null",
                    "{}",
                    "[]",
                    "10.1.2.3",
                    "/index.html",
                ]))
                .to_owned();
            }
            2 => {
                if parts.len() > 2 {
                    parts.remove(idx);
                }
            }
            3 => {
                let copy = parts[idx].clone();
                parts.insert(idx, copy);
            }
            _ => {
                let other = rng.below(parts.len());
                parts.swap(idx, other);
            }
        }
    }
    parts.join(" ")
}

#[test]
#[allow(clippy::too_many_lines)]
fn twenty_thousand_mutated_logs_match_reference() {
    // Load fixtures for FortiGate, Suricata, nginx, Cisco ASA, Palo Alto, Juniper, Windows,
    // and cloud/identity JSON types (plus CloudTrail/Okta if fixtures are present).
    let candidates = [
        "fortinet-fortigate",
        "suricata",
        "nginx",
        "cisco-asa",
        "pan.firewall",
        "juniper-srx-firewall",
        "microsoft-sysmon",
        "microsoft-dns",
        "iis",
        "auth0",
        "azure.activedirectory",
        "keycloak",
        "aws_neuron",
        "cloudtrail",
        "okta",
    ];
    let dir = Path::new("tests/fixtures/log_types");
    let mut loaded_ids = Vec::new();
    let mut seeds = Vec::new();
    for id in candidates {
        let path = dir.join(format!("{id}_tests.json"));
        if !path.exists() {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
        loaded_ids.push(fixture.id.clone());
        for case in fixture.tests {
            let kind = if case.sample.trim_start().starts_with('{')
                && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(case.sample.trim())
            {
                SeedKind::Json(
                    map.into_iter()
                        .map(|(k, v)| (k, JsonMutVal::from_value(v)))
                        .collect(),
                )
            } else if let Some((header, sep, pairs)) = split_kv_seed(&case.sample) {
                SeedKind::Kv { header, sep, pairs }
            } else {
                SeedKind::Text
            };
            seeds.push(SeedLog {
                type_id: fixture.id.clone(),
                raw: case.sample,
                kind,
            });
        }
    }
    assert!(loaded_ids.len() >= 8, "loaded only {loaded_ids:?}");
    assert!(!seeds.is_empty());

    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: loaded_ids.clone(),
        replace_body: false,
        ..Default::default()
    })
    .unwrap();
    let reg_replace = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: loaded_ids,
        replace_body: true,
        ..Default::default()
    })
    .unwrap();

    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let mut cache_on_r = LogShapeCache::default();
    let mut cache_off_r = LogShapeCache::default();
    cache_off_r.set_plans_disabled(true);

    let mut tape_on = EventTape::default();
    let mut tape_off = EventTape::default();
    let mut rng = Rng::new(0xA327_9E37_79B9_7F4A);

    for iter in 0..20_000usize {
        let seed = rng.pick(&seeds);
        let structural = rng.below(100) >= 35;
        let mutated = match &seed.kind {
            SeedKind::Json(base) => {
                let mut entries = base.clone();
                if structural {
                    mutate_json_structural(&mut entries, &mut rng, 0);
                } else {
                    mutate_json_same_layout(&mut entries, &mut rng);
                }
                let mut out = String::with_capacity(seed.raw.len() + 64);
                JsonMutVal::Obj(entries).render(&mut out);
                out
            }
            SeedKind::Kv { header, sep, pairs } => {
                mutate_kv(header, sep, pairs, &mut rng, structural)
            }
            SeedKind::Text => {
                if structural {
                    mutate_text(&seed.raw, &mut rng)
                } else {
                    seed.raw.clone()
                }
            }
        };

        let use_replace = iter.is_multiple_of(8);
        let use_hint = (iter % 3) == 0;
        let svc: &[u8] = if (iter % 11) == 0 { b"pre-svc" } else { b"" };
        let mut pre_fields: Vec<(&[u8], &[u8])> = Vec::new();
        if use_hint {
            pre_fields.push((b"hallow.log_type", seed.type_id.as_bytes()));
        }
        if (iter % 13) == 0 {
            pre_fields.push((b"existing_key", b"keep"));
            pre_fields.push((b"category", b"pre-cat"));
        }

        let (active_reg, c_on, c_off) = if use_replace {
            (&reg_replace, &mut cache_on_r, &mut cache_off_r)
        } else {
            (&reg, &mut cache_on, &mut cache_off)
        };
        let snap_on = run_on_tape(
            active_reg,
            &mut tape_on,
            svc,
            &mutated,
            &pre_fields,
            c_on,
            &form,
        );
        let snap_off = run_on_tape(
            active_reg,
            &mut tape_off,
            svc,
            &mutated,
            &pre_fields,
            c_off,
            &form,
        );
        let label = format!(
            "fuzz iter={iter} type={} replace={use_replace} hint={use_hint} body={mutated:?}",
            seed.type_id
        );
        assert_snaps_equal(&label, &snap_on, &snap_off);
    }

    assert!(
        cache_on.plan_hits() + cache_on_r.plan_hits() >= 1_000,
        "expected substantial plan hits across 20,000 logs, got {}",
        cache_on.plan_hits() + cache_on_r.plan_hits()
    );
    assert!(cache_on.plans.entries.len() <= MAX_PLANS);
    assert!(cache_on.plans.routes.len() <= MAX_ROUTES);
    assert!(cache_on_r.plans.entries.len() <= MAX_PLANS);
    assert!(cache_on_r.plans.routes.len() <= MAX_ROUTES);
}

#[test]
#[allow(clippy::too_many_lines)]
fn kv_bitmask_scanner_matches_reference() {
    use super::super::grok::CompiledGrokParser;
    use super::kv::{KvFastResult, scan_kv, scan_kv_fast, scan_kv_slow, trim_end_kv_ws};
    use super::values::PlanScratch;
    use crate::byte_marks::is_plain_ascii_no_bs;

    let assert_kv_equal = |label: &str,
                           input: &str,
                           kv_info: super::super::grok::KvRuleInfo<'_>,
                           s_fast: &mut PlanScratch,
                           s_slow: &mut PlanScratch| {
        s_fast.reset_scan();
        let h_fast = scan_kv(input, kv_info, s_fast);

        s_slow.reset_scan();
        let trimmed_end = trim_end_kv_ws(input.as_bytes());
        let trimmed_plain = is_plain_ascii_no_bs(&input.as_bytes()[..trimmed_end]);
        let h_slow = scan_kv_slow(input, kv_info, trimmed_plain, s_slow);

        assert_eq!(
            h_fast, h_slow,
            "{label}: layout hash mismatch for {input:?}"
        );
        assert_eq!(
            s_fast.kv_spans, s_slow.kv_spans,
            "{label}: span mismatch for {input:?}"
        );
        assert_eq!(
            s_fast.unescape_buf, s_slow.unescape_buf,
            "{label}: unescape_buf mismatch for {input:?}"
        );
    };

    let mut s_fast = PlanScratch::default();
    let mut s_slow = PlanScratch::default();

    // 1. All built-in log type fixtures that have a KV rule (and assert FortiGate stays on fast path).
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        ..Default::default()
    })
    .unwrap();
    let dir = Path::new("tests/fixtures/log_types");
    let mut kv_seeds = Vec::new();
    let mut fortigate_checked = 0usize;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
        let Some(kind) = reg.types.iter().find(|k| k.id == fixture.id) else {
            continue;
        };
        let Some(kv_info) = kind
            .compiled()
            .and_then(super::super::steps::CompiledLogType::message_kv_rule)
        else {
            continue;
        };
        for (idx, case) in fixture.tests.iter().enumerate() {
            let label = format!("fixture {}[{idx}]", fixture.id);
            assert_kv_equal(&label, &case.sample, kv_info, &mut s_fast, &mut s_slow);
            if fixture.id == "fortinet-fortigate" {
                s_fast.reset_scan();
                assert!(
                    matches!(
                        scan_kv_fast(&case.sample, kv_info, None, &mut s_fast),
                        KvFastResult::Done(Some(_))
                    ),
                    "expected bitmask fast path on {label}"
                );
                fortigate_checked += 1;
            }
            if let Some((header, sep, pairs)) = split_kv_seed(&case.sample) {
                kv_seeds.push((fixture.id.clone(), header, sep, pairs));
            }
        }
    }
    assert!(fortigate_checked >= 5);

    // 2. Changed KV logs from the randomized generator.
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);
    for iter in 0..2_000usize {
        let (id, header, sep, pairs) = rng.pick(&kv_seeds);
        let kind = reg.types.iter().find(|k| k.id == *id).unwrap();
        let kv_info = kind.compiled().unwrap().message_kv_rule().unwrap();
        let structural = rng.below(100) >= 35;
        let mutated = mutate_kv(header, sep, pairs, &mut rng, structural);
        assert_kv_equal(
            &format!("mutated[{iter}] {id}"),
            &mutated,
            kv_info,
            &mut s_fast,
            &mut s_slow,
        );
    }

    // 3. Random texts over the specified alphabet across multiple KV rule configurations.
    let rules = [
        r#"r %{data::keyvalueText("=", "/:=,{")}"#,
        r"r %{data::keyvalue}",
        r#"r %{data::keyvalue("=", " \"")}"#,
        r#"r %{data::keyvalue("=", "", "\"\"''<>", ",")}"#,
        r#"r %{data::keyvalue("=", "", "\"\"''<>", " ")}"#,
        r#"r %{data::keyvalue("=", "", "\"\"''<>", ";")}"#,
        r#"r (?:[^=]*\s)?%{data::keyvalue("=", ":")}"#,
    ];
    let parsers: Vec<CompiledGrokParser> = rules
        .iter()
        .map(|r| CompiledGrokParser::compile_datadog("", r).unwrap())
        .collect();
    let alphabet: &[&str] = &[
        "a", "Z", "0", "=", "\"", "'", ",", ";", "{", "}", "\\", " ", "\t", "é",
    ];
    // Test both the full alphabet (with escapes/tabs/UTF-8) and the plain ASCII subset so
    // the bitmask path exercises long multi-block texts as well as fallback boundaries.
    let plain_alphabet: &[&str] = &["a", "Z", "0", "=", "\"", "'", ",", ";", "{", "}", " "];

    let mut buf = String::new();
    for (r_idx, parser) in parsers.iter().enumerate() {
        let kv_info = parser.kv_rule_info().unwrap();
        for iter in 0..600usize {
            buf.clear();
            let chars = if (iter & 1) == 0 {
                alphabet
            } else {
                plain_alphabet
            };
            let len = rng.below(180);
            for _ in 0..len {
                buf.push_str(rng.pick(chars));
            }
            assert_kv_equal(
                &format!("rand rule={r_idx} iter={iter}"),
                &buf,
                kv_info,
                &mut s_fast,
                &mut s_slow,
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn json_bitmask_scanner_and_plan_prediction_match_reference() {
    use super::json::{JsonFastResult, scan_json, scan_json_fast, scan_json_slow};
    use super::values::PlanScratch;
    use crate::byte_marks::is_plain_ascii_no_bs;

    let assert_json_equal =
        |label: &str, input: &str, s_fast: &mut PlanScratch, s_slow: &mut PlanScratch| {
            s_fast.reset_scan();
            let h_fast = scan_json(input, s_fast);

            s_slow.reset_scan();
            let body_plain = is_plain_ascii_no_bs(input.as_bytes());
            let h_slow = scan_json_slow(input, body_plain, s_slow);

            assert_eq!(
                h_fast, h_slow,
                "{label}: layout hash mismatch for {input:?}"
            );
            if h_fast.is_some() {
                assert_eq!(
                    s_fast.json_spans.len(),
                    s_slow.json_spans.len(),
                    "{label}: span count mismatch for {input:?}"
                );
                for (idx, (a, b)) in s_fast.json_spans.iter().zip(&s_slow.json_spans).enumerate() {
                    assert_eq!(a.seg_start, b.seg_start, "{label}[{idx}] seg_start");
                    assert_eq!(a.seg_len, b.seg_len, "{label}[{idx}] seg_len");
                    assert_eq!(a.obj_id, b.obj_id, "{label}[{idx}] obj_id");
                    assert_eq!(a.val_start, b.val_start, "{label}[{idx}] val_start");
                    assert_eq!(a.val_len, b.val_len, "{label}[{idx}] val_len");
                    assert_eq!(a.kind, b.kind, "{label}[{idx}] kind");
                    assert_eq!(a.in_unescape, b.in_unescape, "{label}[{idx}] in_unescape");
                    assert_eq!(a.plain_val, b.plain_val, "{label}[{idx}] plain_val");
                    assert_eq!(a.layout_tag, b.layout_tag, "{label}[{idx}] layout_tag");
                    assert_eq!(a.int_val, b.int_val, "{label}[{idx}] int_val");
                    assert_eq!(
                        a.float_val.to_bits(),
                        b.float_val.to_bits(),
                        "{label}[{idx}] float_val"
                    );
                }
                assert_eq!(s_fast.span_segs, s_slow.span_segs, "{label}: span_segs");
                assert_eq!(s_fast.json_keys, s_slow.json_keys, "{label}: json_keys");
                assert_eq!(s_fast.key_unesc, s_slow.key_unesc, "{label}: key_unesc");
                assert_eq!(
                    s_fast.unescape_buf, s_slow.unescape_buf,
                    "{label}: unescape_buf"
                );
            }
        };

    let mut s_fast = PlanScratch::default();
    let mut s_slow = PlanScratch::default();

    // 1. All JSON fixtures in tests/fixtures/log_types/.
    let dir = Path::new("tests/fixtures/log_types");
    let mut json_seeds = Vec::new();
    let mut suricata_fast = 0usize;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
        for (idx, case) in fixture.tests.iter().enumerate() {
            if !case.sample.trim_start().starts_with('{') {
                continue;
            }
            let label = format!("json fixture {}[{idx}]", fixture.id);
            assert_json_equal(&label, &case.sample, &mut s_fast, &mut s_slow);
            if fixture.id == "suricata" {
                s_fast.reset_scan();
                assert!(
                    matches!(
                        scan_json_fast(&case.sample, None, &mut s_fast),
                        JsonFastResult::Hashed(_)
                    ),
                    "expected bitmask fast path on {label}"
                );
                suricata_fast += 1;
            }
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(case.sample.trim()) {
                json_seeds.push(
                    map.into_iter()
                        .map(|(k, v)| (k, JsonMutVal::from_value(v)))
                        .collect::<Vec<_>>(),
                );
            }
        }
    }
    assert!(suricata_fast >= 1);

    // 2. Mutated JSON logs (compact and pretty-printed).
    let mut rng = Rng::new(0xBEEF_CAFE_1357_2468);
    let mut rendered = String::new();
    for iter in 0..1_000usize {
        let mut entries = rng.pick(&json_seeds).clone();
        if (iter & 1) == 0 {
            mutate_json_same_layout(&mut entries, &mut rng);
        } else {
            mutate_json_structural(&mut entries, &mut rng, 0);
        }
        rendered.clear();
        JsonMutVal::Obj(entries).render(&mut rendered);
        assert_json_equal(
            &format!("mutated json[{iter}]"),
            &rendered,
            &mut s_fast,
            &mut s_slow,
        );
    }

    // 3. Edge cases: valid, escaped, non-ASCII, pretty-printed, and malformed JSON.
    let edge_cases = [
        "{}",
        "  { \n\t }  ",
        r#"{"a":{},"b":[],"c":null,"d":true,"e":false}"#,
        r#"{"a":{"b":{"c":1}},"a":{"b":{"d":2}}}"#,
        r#"{"i":0,"n":-0,"big":9223372036854775807,"min":-9223372036854775808,"f":1.25e-3}"#,
        r#"{"arr":[1,"x",{"k":[true,false,null,[]]},-42.5]}"#,
        "{\n  \"message\": \"hello\",\n  \"nested\": {\n    \"num\": 42\n  }\n}",
        r#"{"esc":"line1\nline2\"q\\","u":"\u00e9","utf8":"café"}"#,
        r#"{"a":}"#,
        r#"{"a":1,}"#,
        r#"{"a":[1,]}"#,
        r#"{"a":01}"#,
        r#"{"a":1} {"b":2}"#,
        r#"{"a":"unterminated}"#,
        r#"{"a":1 2}"#,
        r#"{"a":"ctrl\x01"}"#,
        "{\"a\":\"raw\nctrl\"}",
        "not json",
        "{",
        "}",
    ];
    for (idx, sample) in edge_cases.iter().enumerate() {
        assert_json_equal(
            &format!("json edge[{idx}]"),
            sample,
            &mut s_fast,
            &mut s_slow,
        );
    }

    // 4. Verify predicted-plan hits and misses on FortiGate KV and Suricata JSON.
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let fg_raw = std::fs::read_to_string(dir.join("fortinet-fortigate_tests.json")).unwrap();
    let fg: FixtureFile = serde_json::from_str(&fg_raw).unwrap();
    let suri_raw = std::fs::read_to_string(dir.join("suricata_tests.json")).unwrap();
    let suri: FixtureFile = serde_json::from_str(&suri_raw).unwrap();

    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    // Repeat FortiGate traffic and Suricata fixtures, then interleave other layouts (misses).
    for run in 0..4 {
        run_pair(
            &format!("pred fg traffic run {run}"),
            &reg,
            b"",
            &fg.tests[1].sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        run_pair(
            &format!("pred suricata run {run}"),
            &reg,
            b"",
            &suri.tests[0].sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    assert!(
        cache_on.plans.pred_hits >= 6,
        "expected predicted hits for repeated KV and JSON logs, got {}",
        cache_on.plans.pred_hits
    );

    // Interleave different FortiGate layouts (utm, event, prefix) to exercise prediction misses.
    for (idx, case) in fg.tests.iter().enumerate() {
        run_pair(
            &format!("pred miss fg[{idx}]"),
            &reg,
            b"",
            &case.sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    for (idx, case) in suri.tests.iter().enumerate() {
        run_pair(
            &format!("pred miss suri[{idx}]"),
            &reg,
            b"",
            &case.sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn positional_patterns_and_plans_match_reference() {
    use super::super::grok::{
        PosMatchOutcome, PosSpan, PosVal, parse_querystring_map, set_nested_value,
    };

    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["iis".to_owned(), "nginx".to_owned(), "apache".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();

    // 1. Verify IIS, nginx, and Apache all compile positional parsers and match the reference
    //    `MetaRegex` parser identically on fixtures and edge cases.
    let mut pos_spans: Vec<PosSpan> = Vec::new();
    let mut unescape_buf: Vec<u8> = Vec::new();
    for id in ["iis", "nginx", "apache"] {
        let kind = reg.types.iter().find(|k| k.id == id).unwrap();
        let compiled = kind.compiled().unwrap();
        let parser = compiled.message_positional_parser().unwrap();
        assert!(parser.has_positional_rules(), "{id}");
    }

    let check_pos_parser = |id: &str,
                            samples: &[&str],
                            spans: &mut Vec<PosSpan>,
                            unesc: &mut Vec<u8>| {
        let kind = reg.types.iter().find(|k| k.id == id).unwrap();
        let parser = kind
            .compiled()
            .unwrap()
            .message_positional_parser()
            .unwrap();
        for (idx, &sample) in samples.iter().enumerate() {
            spans.clear();
            unesc.clear();
            let outcome = parser.match_positional(sample, spans, unesc);
            let mut ref_map = serde_json::Map::new();
            let ref_match = parser.parse_into_detailed(sample, RECV_MS, &mut ref_map);
            match outcome {
                PosMatchOutcome::Matched { rule_idx, .. } => {
                    assert!(
                        ref_match.is_some(),
                        "{id}[{idx}] positional matched rule {rule_idx} but reference did not: {sample:?}"
                    );
                    let pos_rule = parser.positional_rule(rule_idx).unwrap();
                    let trimmed = sample.trim_end_matches([' ', '\t', '\r', '\n']);
                    let mut got_map = serde_json::Map::new();
                    for (binding, span) in pos_rule.bindings.iter().zip(spans.iter()) {
                        if !span.present {
                            continue;
                        }
                        let s = span.start as usize;
                        let e = s + span.len as usize;
                        let val = match span.val {
                            PosVal::Str => Value::String(trimmed[s..e].to_owned()),
                            PosVal::UnescapedStr => {
                                Value::String(std::str::from_utf8(&unesc[s..e]).unwrap().to_owned())
                            }
                            PosVal::Int(i) => Value::from(i),
                            PosVal::Float(f) => {
                                Value::Number(serde_json::Number::from_f64(f).unwrap())
                            }
                            PosVal::Bool(b) => Value::Bool(b),
                            PosVal::QueryString => {
                                Value::Object(parse_querystring_map(&trimmed[s..e]))
                            }
                        };
                        set_nested_value(&mut got_map, &binding.dest, val);
                    }
                    assert_eq!(
                        got_map, ref_map,
                        "{id}[{idx}] positional map mismatch for {sample:?}"
                    );
                }
                PosMatchOutcome::NoMatch => {
                    assert!(
                        ref_match.is_none(),
                        "{id}[{idx}] positional returned NoMatch but reference matched: {sample:?}"
                    );
                }
                PosMatchOutcome::Fallback => {
                    // Only non-positional rules (like nginx error.format) should fall back.
                    assert_eq!(id, "nginx", "{id}[{idx}] unexpected fallback on {sample:?}");
                }
            }
        }
    };

    let iis_edges = [
        // Default IIS with and without x_forwarded_for, spaces in UA, empty/odd query, odd url.
        "2002-05-02 17:42:15 172.22.255.255 GET /images/picture.jpg ?toto=tata 80 toto 123.123.123.123 Mozilla/4.0+(compatible;MSIE+5.5;+Windows+2000+Server) 200 211 322 1234",
        "2002-05-02 17:42:15 172.22.255.255 GET /images/picture.jpg ?toto=tata 80 - 123.123.123.123 Mozilla/5.0 (Windows NT 10.0) 200 0 0 15 75.177.176.102,+23.48.200.135",
        "2002-05-02 17:42:15 172.22.255.255 GET /index.html - 80 - 2001:db8::1 Mozilla/5.0 404 0 2 99 12345",
        "2002-05-02 17:42:15 host.example.com POST /api ? 443 alice [::1] - 500 0 0 12",
        "2002-05-02 17:42:15 172.22.255.255 GET ? ?a=1&b=2 80 bob 10.0.0.1 curl/8.0 200 0 0 5",
        // Fully expanded IIS with cookie querystring and HTTP version.
        "2024-05-02 17:42:15 - web01 10.0.0.1 GET /app/home ?x=1&y=2 443 alice 192.168.1.5 HTTP/1.1 Mozilla/5.0+(Win64) sid=abc&lang=en https://ref.example/ site.local 200 0 0 512 128 45",
        "2024-05-02 17:42:15 s1 web01 ::ffff:10.0.0.1 POST /login - 443 - ::1 HTTP/2.0 Mozilla/5.0 (Win) k=\"v\" - site.local 302 0 0 100 50 10 198.51.100.1",
        // Invalid date / non-matching lines.
        "2024-13-02 17:42:15 172.22.255.255 GET /x - 80 - 10.0.0.1 ua 200 0 0 1",
        "not an iis log line",
    ];
    let nginx_edges = [
        r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /apache_pb.gif HTTP/1.0" 200 2326"#,
        r#"127.0.0.1 - - [13/Jul/2016:10:55:36 -07:00] "/bare_url" 304 -"#,
        r#"2001:db8::1 - alice [13/Jul/2016:10:55:36 Z] "POST /api/v1?k=1 HTTP/1.1" 201 512 0.125 "https://example.com/" "Mozilla/5.0 (X11; Linux)" "10.0.0.1, 10.0.0.2" extra"#,
        r#"[::1] - - [13/Jul/2016:10:55:36 +02] "GET /x HTTP/2.0" 500 0 "-" "" "-""#,
        r"2017/09/26 14:36:50 [error] 8409#8409: *1 failed, client: 1.2.3.4, server: localhost",
        "totally unrelated text",
    ];
    let apache_edges = [
        r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /apache_pb.gif HTTP/1.0" 200 2326"#,
        r#"10.0.0.5 ident1 - [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 4096 "http://ref.example/" "Mozilla/5.0 (Macintosh)""#,
        r#"10.0.0.5 - - [10/Oct/2000:13:55:36 +0530] "/only-path" 404 - "-" """#,
        "not apache",
    ];
    check_pos_parser("iis", &iis_edges, &mut pos_spans, &mut unescape_buf);
    check_pos_parser("nginx", &nginx_edges, &mut pos_spans, &mut unescape_buf);
    check_pos_parser("apache", &apache_edges, &mut pos_spans, &mut unescape_buf);

    // 2. End-to-end `apply_to_tape` (plans ON vs plans OFF) on all IIS, nginx, and Apache
    //    fixtures and synthetic edge cases, asserting plan hits and predicted hits.
    let dir = Path::new("tests/fixtures/log_types");
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    for (id, edges) in [
        ("iis", iis_edges.as_slice()),
        ("nginx", nginx_edges.as_slice()),
        ("apache", apache_edges.as_slice()),
    ] {
        let raw = std::fs::read_to_string(dir.join(format!("{id}_tests.json"))).unwrap();
        let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
        let hint = [(b"hallow.log_type".as_slice(), id.as_bytes())];

        let hits_before = cache_on.plan_hits();
        let pred_before = cache_on.plans.pred_hits;
        for run in 0..3 {
            for (idx, case) in fixture.tests.iter().enumerate() {
                run_pair(
                    &format!("pos {id}[{idx}] hint run {run}"),
                    &reg,
                    b"",
                    &case.sample,
                    &hint,
                    &mut cache_on,
                    &mut cache_off,
                    &form,
                );
                run_pair(
                    &format!("pos {id}[{idx}] svc run {run}"),
                    &reg,
                    id.as_bytes(),
                    &case.sample,
                    &[],
                    &mut cache_on,
                    &mut cache_off,
                    &form,
                );
            }
            for (idx, &sample) in edges.iter().enumerate() {
                run_pair(
                    &format!("pos {id} edge[{idx}] hint run {run}"),
                    &reg,
                    b"",
                    sample,
                    &hint,
                    &mut cache_on,
                    &mut cache_off,
                    &form,
                );
            }
        }
        assert!(
            cache_on.plan_hits() > hits_before,
            "expected compiled plan hits for {id}"
        );
        assert!(
            cache_on.plans.pred_hits > pred_before,
            "expected predicted plan hits for {id}"
        );
    }

    // 3. Verify auto-detected positional route hits (`try_apply_pos_route`) without hints.
    //    `apache` carries a unique non-generic detect literal (`.apache.`), unlike plain-text `iis`
    //    whose only plain-text literal (`HTTP/`) is generic and intentionally never auto-detected.
    let reg_apache = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["apache".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let mut route_on = LogShapeCache::default();
    let mut route_off = LogShapeCache::default();
    route_off.set_plans_disabled(true);
    let apache_route_samples = [
        r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /www.apache.org/home HTTP/1.1" 200 2326"#,
        r#"127.0.0.2 - alice [13/Jul/2016:10:55:37 +0000] "POST /www.apache.org/save HTTP/1.1" 201 1024"#,
        r#"127.0.0.3 - bob [13/Jul/2016:10:55:38 +0000] "GET /www.apache.org/item HTTP/1.1" 404 512"#,
        r#"127.0.0.4 - - [13/Jul/2016:10:55:39 +0000] "GET /www.apache.org/public HTTP/1.1" 200 256"#,
        r#"127.0.0.5 - - [13/Jul/2016:10:55:40 +0000] "GET /www.apache.org/health HTTP/1.1" 200 128"#,
    ];
    let mut t_on = EventTape::default();
    let mut t_off = EventTape::default();
    for (idx, sample) in apache_route_samples.iter().enumerate() {
        let snap_on = run_on_tape(
            &reg_apache,
            &mut t_on,
            b"",
            sample,
            &[],
            &mut route_on,
            &form,
        );
        let snap_off = run_on_tape(
            &reg_apache,
            &mut t_off,
            b"",
            sample,
            &[],
            &mut route_off,
            &form,
        );
        assert!(
            snap_on.applied,
            "expected apache route sample[{idx}] to apply"
        );
        assert_snaps_equal(&format!("pos route apache[{idx}]"), &snap_on, &snap_off);
    }
    assert!(
        route_on.plan_hits() >= 4,
        "expected positional route plan hits, got {}",
        route_on.plan_hits()
    );
    assert!(
        route_on.plans.pred_hits >= 3,
        "expected predicted positional route hits, got {}",
        route_on.plans.pred_hits
    );
}

#[test]
fn pretty_json_single_scalar_arrays_and_whitespace_match_reference() {
    use super::json::{JsonFastResult, scan_json, scan_json_fast, scan_json_slow};
    use super::values::PlanScratch;

    let samples = [
        "{\n  \"id\" : [ 11169 ],\n  \"flag\" : [ true ],\n  \"none\" : [ null ],\n  \"neg\" : [ -42.5 ],\n  \"nested\" : [ [ 42 ] ],\n  \"empty\" : [ \n\t ],\n  \"msg\" : \"ok\"\n}",
        "{\r\n\t\"a\"\t:\r\n[\r\n  0\r\n],\r\n\t\"b\" : [ false ]\r\n}",
    ];
    let mut s_fast = PlanScratch::default();
    let mut s_slow = PlanScratch::default();
    for (idx, sample) in samples.iter().enumerate() {
        s_fast.reset_scan();
        assert!(
            matches!(
                scan_json_fast(sample, None, &mut s_fast),
                JsonFastResult::Hashed(_)
            ),
            "expected bitmask fast path on pretty sample[{idx}]"
        );
        s_fast.reset_scan();
        let h_fast = scan_json(sample, &mut s_fast);
        s_slow.reset_scan();
        let h_slow = scan_json_slow(sample, false, &mut s_slow);
        assert_eq!(h_fast, h_slow, "pretty sample[{idx}] hash");
        assert!(h_fast.is_some());
        assert_eq!(
            s_fast.json_spans, s_slow.json_spans,
            "pretty sample[{idx}] spans"
        );
    }

    // Verify appomni fixture 0 (pretty-printed JSON with `"id" : [ 11169 ]`) end-to-end.
    let raw =
        std::fs::read_to_string(Path::new("tests/fixtures/log_types/appomni_tests.json")).unwrap();
    let fixture: FixtureFile = serde_json::from_str(&raw).unwrap();
    s_fast.reset_scan();
    assert!(
        matches!(
            scan_json_fast(&fixture.tests[0].sample, None, &mut s_fast),
            JsonFastResult::Hashed(_)
        ),
        "expected bitmask fast path on appomni[0]"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn structure_signature_predicts_interleaved_suricata_and_fortigate_layouts() {
    let dir = Path::new("tests/fixtures/log_types");
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let suri: FixtureFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("suricata_tests.json")).unwrap())
            .unwrap();
    let fg: FixtureFile = serde_json::from_str(
        &std::fs::read_to_string(dir.join("fortinet-fortigate_tests.json")).unwrap(),
    )
    .unwrap();
    assert!(suri.tests.len() >= 4);
    assert!(fg.tests.len() >= 4);

    // Interleave all Suricata layouts round-robin (a 1-slot predictor would get 0 hits).
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);
    for (idx, case) in suri.tests.iter().enumerate() {
        run_pair(
            &format!("sig warmup suri[{idx}]"),
            &reg,
            b"",
            &case.sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    let suri_pred_before = cache_on.plans.pred_hits;
    for run in 0..3 {
        for (idx, case) in suri.tests.iter().enumerate() {
            run_pair(
                &format!("sig round {run} suri[{idx}]"),
                &reg,
                b"",
                &case.sample,
                &[],
                &mut cache_on,
                &mut cache_off,
                &form,
            );
        }
    }
    let suri_pred_hits = cache_on.plans.pred_hits - suri_pred_before;
    let suri_min = u64::try_from(suri.tests.len().saturating_sub(2)).unwrap() * 3;
    assert!(
        suri_pred_hits >= suri_min,
        "expected >= {suri_min} predicted hits across interleaved Suricata layouts, got {suri_pred_hits}"
    );

    // Interleave all FortiGate layouts round-robin.
    for (idx, case) in fg.tests.iter().enumerate() {
        run_pair(
            &format!("sig warmup fg[{idx}]"),
            &reg,
            b"",
            &case.sample,
            &[],
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    let fg_pred_before = cache_on.plans.pred_hits;
    for run in 0..3 {
        for (idx, case) in fg.tests.iter().enumerate() {
            run_pair(
                &format!("sig round {run} fg[{idx}]"),
                &reg,
                b"",
                &case.sample,
                &[],
                &mut cache_on,
                &mut cache_off,
                &form,
            );
        }
    }
    let fg_pred_hits = cache_on.plans.pred_hits - fg_pred_before;
    let fg_min = u64::try_from(fg.tests.len().saturating_sub(2)).unwrap() * 3;
    assert!(
        fg_pred_hits >= fg_min,
        "expected >= {fg_min} predicted hits across interleaved FortiGate layouts, got {fg_pred_hits}"
    );

    // Interleaved Suricata layouts via the hinted `try_apply_for_type` path.
    let mut hint_on = LogShapeCache::default();
    let mut hint_off = LogShapeCache::default();
    hint_off.set_plans_disabled(true);
    let suri_hint = [(b"hallow.log_type".as_slice(), b"suricata".as_slice())];
    for case in &suri.tests {
        run_pair(
            "sig hint warmup",
            &reg,
            b"",
            &case.sample,
            &suri_hint,
            &mut hint_on,
            &mut hint_off,
            &form,
        );
    }
    let hint_before = hint_on.plans.pred_hits;
    for run in 0..2 {
        for (idx, case) in suri.tests.iter().enumerate() {
            run_pair(
                &format!("sig hint round {run} suri[{idx}]"),
                &reg,
                b"",
                &case.sample,
                &suri_hint,
                &mut hint_on,
                &mut hint_off,
                &form,
            );
        }
    }
    let hint_hits = hint_on.plans.pred_hits - hint_before;
    assert!(
        hint_hits >= u64::try_from(suri.tests.len().saturating_sub(2)).unwrap() * 2,
        "expected signature predicted hits on hinted interleaved Suricata logs, got {hint_hits}"
    );
}

#[test]
fn swar_number_parsing_matches_reference_edge_cases() {
    use super::json::{JsonKind, parse_json_number_in_buf};
    use super::kv::{KvParsedVal, parse_kv_unquoted_scalar};
    use super::values::parse_u64_swar_in_buf;

    // 1..=19 digit unsigned integers both mid-buffer and right at the end of the slice.
    for digits in [
        "0",
        "7",
        "42",
        "1234567",
        "12345678",
        "123456789",
        "1234567890123456",
        "12345678901234567",
        "123456789012345678",
        "9223372036854775807",
        "9999999999999999999",
    ] {
        let want: u64 = digits.parse().unwrap();
        assert_eq!(
            parse_u64_swar_in_buf(digits.as_bytes(), 0, digits.len()),
            Some(want),
            "tail {digits}"
        );
        let padded = format!("xx{digits}yyyyyyyy");
        assert_eq!(
            parse_u64_swar_in_buf(padded.as_bytes(), 2, digits.len()),
            Some(want),
            "mid {digits}"
        );
    }
    assert_eq!(parse_u64_swar_in_buf(b"12a4", 0, 4), None);
    assert_eq!(parse_u64_swar_in_buf(b"12345678901234567890", 0, 20), None);

    // JSON numbers: signed extremes, -0, leading zero rejection, floats.
    for (raw, want) in [
        ("0", Some((JsonKind::Int, 0i64))),
        ("-0", Some((JsonKind::Int, 0i64))),
        ("9223372036854775807", Some((JsonKind::Int, i64::MAX))),
        ("-9223372036854775808", Some((JsonKind::Int, i64::MIN))),
        ("9223372036854775808", None),
        ("-9223372036854775809", None),
        ("01", None),
    ] {
        let got = parse_json_number_in_buf(raw.as_bytes(), 0, raw.len()).map(|(k, i, _)| (k, i));
        assert_eq!(got, want, "json int {raw}");
    }
    let flt = parse_json_number_in_buf(b"1.25e-3", 0, 7).unwrap();
    assert_eq!(flt.0, JsonKind::Float);
    assert!((flt.2 - 1.25e-3).abs() < 1e-12);

    // KV unquoted scalars: keeps_zeros, invalid octal leading zero, >19 digits with leading zeros, floats, IPs/dates.
    for (raw, keeps_zeros, want) in [
        ("0", false, "int:0"),
        ("-0", false, "int:0"),
        ("+42", false, "int:42"),
        ("9223372036854775807", false, "int:9223372036854775807"),
        ("-9223372036854775808", false, "int:-9223372036854775808"),
        ("9223372036854775808", false, "str"),
        ("0013", false, "int:13"),
        ("0013", true, "str"),
        ("08", false, "str"),
        ("018", false, "str"),
        ("000000000000000000001", false, "int:1"),
        ("000000000000000000008", false, "str"),
        ("0.5", true, "float:0.5"),
        ("00.5", true, "str"),
        (".5", false, "float:0.5"),
        ("08.5", false, "float:8.5"),
        ("10.0.0.1", false, "str"),
        ("2019-05-10", false, "str"),
        ("true", false, "bool:true"),
        ("false", false, "bool:false"),
    ] {
        let got = match parse_kv_unquoted_scalar(raw.as_bytes(), 0, raw.len(), keeps_zeros) {
            KvParsedVal::Str => "str".to_owned(),
            KvParsedVal::Int(i) => format!("int:{i}"),
            KvParsedVal::Float(f) => format!("float:{f}"),
            KvParsedVal::Bool(b) => format!("bool:{b}"),
        };
        assert_eq!(got, want, "kv scalar {raw} keeps_zeros={keeps_zeros}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn value_query_category_and_wildcard_caches_match_reference() {
    let def = LogTypeDef {
        id: "val_cache_json".to_owned(),
        name: "Value Cache JSON".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "val_cache_json.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["val_cache_json".to_owned()],
        detect_literals: vec!["\"vc_mark_a\"".to_owned(), "\"vc_mark_b\"".to_owned()],
        detect_least: 2,
        json_hint: true,
        processors: vec![
            ProcessorDef::Pipeline {
                name: "kind_pipe".to_owned(),
                enabled: true,
                filter: Some("@kind:flow*".to_owned()),
                processors: vec![ProcessorDef::CategoryProcessor {
                    name: "wild_cat".to_owned(),
                    enabled: true,
                    target: "bucket".to_owned(),
                    categories: vec![
                        CategoryRule {
                            name: "web".to_owned(),
                            query: "@proto:http* OR @proto:tls".to_owned(),
                        },
                        CategoryRule {
                            name: "dns".to_owned(),
                            query: "@proto:dns?".to_owned(),
                        },
                    ],
                }],
            },
            ProcessorDef::CategoryProcessor {
                name: "code_cat".to_owned(),
                enabled: true,
                target: "code_class".to_owned(),
                categories: vec![
                    CategoryRule {
                        name: "ok".to_owned(),
                        query: "@code:[200 TO 299]".to_owned(),
                    },
                    CategoryRule {
                        name: "err".to_owned(),
                        query: "@code:>=500".to_owned(),
                    },
                ],
            },
            ProcessorDef::LookupProcessor {
                name: "env_lookup".to_owned(),
                enabled: true,
                source: "env_code".to_owned(),
                target: "env_name".to_owned(),
                lookup_table: vec![
                    ("p".to_owned(), "prod".to_owned()),
                    ("s".to_owned(), "staging".to_owned()),
                ],
                default_lookup: Some("other".to_owned()),
            },
            ProcessorDef::CategoryProcessor {
                name: "msg_cat".to_owned(),
                enabled: true,
                target: "msg_hit".to_owned(),
                categories: vec![CategoryRule {
                    name: "denied".to_owned(),
                    query: "*denied*".to_owned(),
                }],
            },
        ],
        unsupported_processors: Vec::new(),
    };

    let reg = LogTypeRegistry::from_defs(vec![def]).unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    // Repeat identical values (cache hit), then flip each value (cache miss + update),
    // including a >32-byte value that bypasses the inline ValKey cache.
    let long_proto = "http_very_long_protocol_identifier_past_thirty_two_bytes";
    let samples = [
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_tcp","proto":"http2","code":200,"env_code":"p","message":"access allowed"}"#.to_owned(),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_tcp","proto":"http2","code":200,"env_code":"p","message":"access allowed"}"#.to_owned(),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_udp","proto":"dns4","code":503,"env_code":"s","message":"request DENIED here"}"#.to_owned(),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_udp","proto":"dns4","code":503,"env_code":"s","message":"request DENIED here"}"#.to_owned(),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_icmp","proto":"icmp","code":404,"env_code":"x","message":"normal"}"#.to_owned(),
        format!(r#"{{"vc_mark_a":1,"vc_mark_b":2,"kind":"flow_long","proto":"{long_proto}","code":204,"env_code":"p","message":"still ok"}}"#),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"alert","proto":"http","code":200,"env_code":"p","message":"denied"}"#.to_owned(),
        r#"{"vc_mark_a":1,"vc_mark_b":2,"kind":"alert","proto":"http","code":200,"env_code":"p","message":"denied"}"#.to_owned(),
    ];

    let hint = [(b"hallow.log_type".as_slice(), b"val_cache_json".as_slice())];
    for (idx, body) in samples.iter().enumerate() {
        run_pair(
            &format!("val_cache[{idx}]"),
            &reg,
            b"",
            body,
            &hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    assert!(cache_on.plan_hits() >= u64::try_from(samples.len()).unwrap());
}

#[test]
fn block_copy_phase2_matches_reference_across_batch_and_collisions() {
    type BatchCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);

    let dir = Path::new("tests/fixtures/log_types");
    let reg = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec![
            "fortinet-fortigate".to_owned(),
            "suricata".to_owned(),
            "iis".to_owned(),
        ],
        ..Default::default()
    })
    .unwrap();
    let form = json_form();
    let fg: FixtureFile = serde_json::from_str(
        &std::fs::read_to_string(dir.join("fortinet-fortigate_tests.json")).unwrap(),
    )
    .unwrap();
    let suri: FixtureFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("suricata_tests.json")).unwrap())
            .unwrap();
    let iis: FixtureFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("iis_tests.json")).unwrap())
            .unwrap();

    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    // Append many events into the same tape across two full batches without clearing between events,
    // mixing clean events, non-colliding incoming fields, and colliding incoming fields.
    let mut tape_on = EventTape::default();
    let mut tape_off = EventTape::default();
    let cases: [BatchCase<'_>; 6] = [
        (&fg.tests[1].sample, &[]),
        (&suri.tests[1].sample, &[]),
        (
            &iis.tests[0].sample,
            &[(b"hallow.log_type".as_slice(), b"iis".as_slice())],
        ),
        (
            &fg.tests[1].sample,
            &[(b"custom_pre".as_slice(), b"v1".as_slice())],
        ),
        (
            &suri.tests[1].sample,
            &[(b"event_type".as_slice(), b"keep_existing".as_slice())],
        ),
        (
            &fg.tests[2].sample,
            &[(b"action".as_slice(), b"keep_action".as_slice())],
        ),
    ];

    for batch_num in 0..3 {
        tape_on.clear();
        tape_off.clear();
        for rep in 0..2 {
            for (idx, &(sample, pre)) in cases.iter().enumerate() {
                let ev_on = tape_on.push_event(EventKind::Log, 0, 9, b"", sample.as_bytes());
                let ev_off = tape_off.push_event(EventKind::Log, 0, 9, b"", sample.as_bytes());
                for &(k, v) in pre {
                    let _ = tape_on.set_str(ev_on, k, v);
                    let _ = tape_off.set_str(ev_off, k, v);
                }
                let app_on = reg.apply_to_tape(&mut tape_on, ev_on, RECV_MS, &mut cache_on);
                let app_off = reg.apply_to_tape(&mut tape_off, ev_off, RECV_MS, &mut cache_off);
                let snap_on = snap_tape(app_on, &tape_on, ev_on, &form);
                let snap_off = snap_tape(app_off, &tape_off, ev_off, &form);
                assert_snaps_equal(
                    &format!("batch={batch_num} rep={rep} case={idx}"),
                    &snap_on,
                    &snap_off,
                );
            }
        }
    }
    assert!(cache_on.plan_hits() >= 24);
}

#[test]
#[allow(clippy::too_many_lines)]
fn reused_cache_resets_when_registry_settings_change() {
    use super::super::DirectEval;

    let fg = concat!(
        r#"date=2025-05-10 time=12:15:35 devname="branch-fw" devid="FGT60D4614044725" "#,
        r#"logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" "#,
        r#"srcip=192.0.2.160 srcport=58436 srcintf="internal3" dstip=198.51.100.254 "#,
        r#"dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 "#,
        r#"service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 sentpkt=10 rcvdpkt=9"#,
    );
    let suri = concat!(
        r#"{"timestamp":"2024-04-25T03:06:41.058582+0530","flow_id":674704251484567,"#,
        r#""in_iface":"ens160","event_type":"flow","src_ip":"10.10.10.10","src_port":138,"#,
        r#""dest_ip":"20.20.20.20","dest_port":138,"proto":"UDP","app_proto":"failed","#,
        r#""ocsf":{"class_uid":4001},"#,
        r#""flow":{"pkts_toserver":1,"pkts_toclient":0,"bytes_toserver":243,"bytes_toclient":0,"#,
        r#""start":"2024-04-25T03:06:02.353699+0530","end":"2024-04-25T03:06:02.353699+0530","#,
        r#""age":0,"state":"new","reason":"timeout","alerted":false}}"#,
    );

    let reg_both_ocsf = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
        ocsf: true,
        ..Default::default()
    })
    .unwrap();
    let reg_suri_no_ocsf = LogTypeRegistry::compile(&LogTypesConfig {
        enabled: true,
        only_sure: false,
        allow: vec!["suricata".to_owned()],
        ocsf: false,
        ..Default::default()
    })
    .unwrap();

    let form = json_form();
    let mut shared_cache = LogShapeCache::default();
    let mut tape = EventTape::default();

    // Warm compiled plans, routes, and recent entries (`fortinet-fortigate` = 0, `suricata` = 1).
    for _ in 0..2 {
        let s1 = run_on_tape(
            &reg_both_ocsf,
            &mut tape,
            b"",
            fg,
            &[],
            &mut shared_cache,
            &form,
        );
        let s2 = run_on_tape(
            &reg_both_ocsf,
            &mut tape,
            b"",
            suri,
            &[],
            &mut shared_cache,
            &form,
        );
        assert!(s1.applied && s2.applied);
        assert!(s2.fields.iter().any(|(k, _)| k == b"ocsf.class_uid"));
    }
    assert!(shared_cache.plan_hits() >= 2);

    // Reuse the same cache with `reg_suri_no_ocsf` (`suricata` moves from index 1 to 0, OCSF off).
    let mut ref_cache = LogShapeCache::default();
    ref_cache.set_plans_disabled(true);
    let mut ref_tape = EventTape::default();

    let got_suri = run_on_tape(
        &reg_suri_no_ocsf,
        &mut tape,
        b"",
        suri,
        &[],
        &mut shared_cache,
        &form,
    );
    let want_suri = run_on_tape(
        &reg_suri_no_ocsf,
        &mut ref_tape,
        b"",
        suri,
        &[],
        &mut ref_cache,
        &form,
    );
    assert!(got_suri.applied);
    assert_snaps_equal("reloaded suricata without ocsf", &got_suri, &want_suri);
    assert!(
        !got_suri.fields.iter().any(|(k, _)| k.starts_with(b"ocsf.")),
        "stale OCSF fields emitted after reload"
    );
    let got_fg = run_on_tape(
        &reg_suri_no_ocsf,
        &mut tape,
        b"",
        fg,
        &[],
        &mut shared_cache,
        &form,
    );
    assert!(!got_fg.applied);

    // Also verify `eval_direct` resets stale routes before indexing `self.types[type_idx]`.
    let mut direct_cache = LogShapeCache::default();
    for _ in 0..2 {
        let _ = run_on_tape(
            &reg_both_ocsf,
            &mut tape,
            b"",
            fg,
            &[],
            &mut direct_cache,
            &form,
        );
        let _ = run_on_tape(
            &reg_both_ocsf,
            &mut tape,
            b"",
            suri,
            &[],
            &mut direct_cache,
            &form,
        );
    }
    assert!(matches!(
        reg_suri_no_ocsf.eval_direct(
            b"",
            fg.as_bytes(),
            None,
            None,
            &[],
            RECV_MS,
            &mut direct_cache
        ),
        DirectEval::NotMatched
    ));
    assert!(matches!(
        reg_suri_no_ocsf.eval_direct(
            b"",
            suri.as_bytes(),
            None,
            None,
            &[],
            RECV_MS,
            &mut direct_cache
        ),
        DirectEval::Fallback
    ));
    let before = reg_both_ocsf.stats_snapshot();
    reg_both_ocsf.flush_counts(&mut direct_cache);
    assert_eq!(reg_both_ocsf.stats_snapshot(), before);
}

#[test]
#[allow(clippy::too_many_lines)]
fn sixteen_megabyte_logs_and_string_builder_match_reference_and_shrink_scratch() {
    let json_def = LogTypeDef {
        id: "big_json".to_owned(),
        name: "Big JSON".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "big_json.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["big_json".to_owned()],
        detect_literals: vec!["\"big_j_mark\"".to_owned()],
        detect_least: 1,
        json_hint: true,
        processors: vec![
            ProcessorDef::AttributeRemapper {
                name: "remap_tag".to_owned(),
                enabled: true,
                sources: vec!["tag".to_owned()],
                source_type: "attribute".to_owned(),
                target: "mapped_tag".to_owned(),
                target_type: "attribute".to_owned(),
                preserve_source: false,
                override_on_conflict: true,
                target_format: None,
            },
            ProcessorDef::StringBuilderProcessor {
                name: "sb_big".to_owned(),
                enabled: true,
                target: "echo".to_owned(),
                template: "p:%{payload}".to_owned(),
                replace_missing: false,
            },
        ],
        unsupported_processors: Vec::new(),
    };
    let kv_def = LogTypeDef {
        id: "big_kv".to_owned(),
        name: "Big KV".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "big_kv.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["big_kv".to_owned()],
        detect_literals: vec!["big_kv_mark=".to_owned()],
        detect_least: 1,
        json_hint: false,
        processors: vec![
            ProcessorDef::GrokParser {
                name: "kv".to_owned(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules: "r %{data::keyvalue}".to_owned(),
            },
            ProcessorDef::AttributeRemapper {
                name: "remap_tag".to_owned(),
                enabled: true,
                sources: vec!["tag".to_owned()],
                source_type: "attribute".to_owned(),
                target: "mapped_tag".to_owned(),
                target_type: "attribute".to_owned(),
                preserve_source: false,
                override_on_conflict: true,
                target_format: None,
            },
        ],
        unsupported_processors: Vec::new(),
    };

    let reg = LogTypeRegistry::from_defs(vec![json_def, kv_def]).unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let payload = "a".repeat(16 * 1024 * 1024);
    let big_json = format!(r#"{{"big_j_mark":1,"tag":"ok","payload":"{payload}"}}"#);
    let big_kv = format!(r#"big_kv_mark=1 tag="ok" payload="{payload}""#);
    let json_hint = [(b"hallow.log_type".as_slice(), b"big_json".as_slice())];
    let kv_hint = [(b"hallow.log_type".as_slice(), b"big_kv".as_slice())];

    for run in 0..2 {
        run_pair(
            &format!("16mb json run {run}"),
            &reg,
            b"",
            &big_json,
            &json_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        run_pair(
            &format!("16mb kv run {run}"),
            &reg,
            b"",
            &big_kv,
            &kv_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    assert!(cache_on.plan_hits() >= 4);

    // Next small log must shrink oversized scratch buffers back to bounded capacities.
    run_pair(
        "small json after 16mb",
        &reg,
        b"",
        r#"{"big_j_mark":1,"tag":"ok","payload":"tiny"}"#,
        &json_hint,
        &mut cache_on,
        &mut cache_off,
        &form,
    );
    run_pair(
        "small kv after 16mb",
        &reg,
        b"",
        r#"big_kv_mark=1 tag="ok" payload="tiny""#,
        &kv_hint,
        &mut cache_on,
        &mut cache_off,
        &form,
    );
    assert!(cache_on.plans.scratch.kv_masks.capacity() < 8 * 1024);
    assert!(cache_on.plans.scratch.json_marks.capacity() < 256 * 1024);
    assert!(cache_on.plans.scratch.op_buf.capacity() < 1024 * 1024);
}

#[test]
#[allow(clippy::too_many_lines)]
fn thousand_field_json_and_kv_types_compile_plans_and_match_reference() {
    let json_def = LogTypeDef {
        id: "wide_json".to_owned(),
        name: "Wide JSON".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "wide_json.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["wide_json".to_owned()],
        detect_literals: vec!["\"wide_j\"".to_owned()],
        detect_least: 1,
        json_hint: true,
        processors: vec![ProcessorDef::AttributeRemapper {
            name: "remap_f0".to_owned(),
            enabled: true,
            sources: vec!["f0".to_owned()],
            source_type: "attribute".to_owned(),
            target: "first_val".to_owned(),
            target_type: "attribute".to_owned(),
            preserve_source: false,
            override_on_conflict: true,
            target_format: None,
        }],
        unsupported_processors: Vec::new(),
    };
    let kv_def = LogTypeDef {
        id: "wide_kv".to_owned(),
        name: "Wide KV".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "wide_kv.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["wide_kv".to_owned()],
        detect_literals: vec!["wide_k=".to_owned()],
        detect_least: 1,
        json_hint: false,
        processors: vec![
            ProcessorDef::GrokParser {
                name: "kv".to_owned(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules: "r %{data::keyvalue}".to_owned(),
            },
            ProcessorDef::AttributeRemapper {
                name: "remap_f0".to_owned(),
                enabled: true,
                sources: vec!["f0".to_owned()],
                source_type: "attribute".to_owned(),
                target: "first_val".to_owned(),
                target_type: "attribute".to_owned(),
                preserve_source: false,
                override_on_conflict: true,
                target_format: None,
            },
        ],
        unsupported_processors: Vec::new(),
    };

    let build_wide_json = |n: usize| {
        let mut s = String::from(r#"{"wide_j":1"#);
        for i in 0..n {
            let _ = write!(s, r#","f{i}":{i}"#);
        }
        s.push('}');
        s
    };
    let build_wide_kv = |n: usize| {
        let mut s = String::from("wide_k=1");
        for i in 0..n {
            let _ = write!(s, " f{i}={i}");
        }
        s
    };

    let reg = LogTypeRegistry::from_defs(vec![json_def, kv_def]).unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    let wide_json_1000 = build_wide_json(1_000);
    let wide_kv_1000 = build_wide_kv(1_000);
    let json_hint = [(b"hallow.log_type".as_slice(), b"wide_json".as_slice())];
    let kv_hint = [(b"hallow.log_type".as_slice(), b"wide_kv".as_slice())];

    for run in 0..3 {
        run_pair(
            &format!("1000-field json run {run}"),
            &reg,
            b"",
            &wide_json_1000,
            &json_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        run_pair(
            &format!("1000-field kv run {run}"),
            &reg,
            b"",
            &wide_kv_1000,
            &kv_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    assert!(
        cache_on.plan_hits() >= 6,
        "expected 1000-field plans to compile and hit, got {}",
        cache_on.plan_hits()
    );

    // Also verify logs exceeding MAX_FIELDS_PER_EVENT (1024) match reference cleanly.
    let wide_json_1050 = build_wide_json(1_050);
    let wide_kv_1050 = build_wide_kv(1_050);
    for run in 0..2 {
        run_pair(
            &format!("1050-field json run {run}"),
            &reg,
            b"",
            &wide_json_1050,
            &json_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
        run_pair(
            &format!("1050-field kv run {run}"),
            &reg,
            b"",
            &wide_kv_1050,
            &kv_hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
}

#[test]
fn oversized_keys_and_cache_metadata_stay_bounded() {
    use crate::destinations::fields::LogFields;

    let json_def = LogTypeDef {
        id: "huge_key_json".to_owned(),
        name: "Huge Key JSON".to_owned(),
        upstream_repo: "test".to_owned(),
        upstream_commit: "0000".to_owned(),
        upstream_path: "huge_key_json.json".to_owned(),
        license: "Apache-2.0".to_owned(),
        sources: vec!["huge_key_json".to_owned()],
        detect_literals: vec!["\"hk_mark\"".to_owned()],
        detect_least: 1,
        json_hint: true,
        processors: vec![ProcessorDef::AttributeRemapper {
            name: "remap".to_owned(),
            enabled: true,
            sources: vec!["hk_mark".to_owned()],
            source_type: "attribute".to_owned(),
            target: "seen".to_owned(),
            target_type: "attribute".to_owned(),
            preserve_source: true,
            override_on_conflict: true,
            target_format: None,
        }],
        unsupported_processors: Vec::new(),
    };
    let reg = LogTypeRegistry::from_defs(vec![json_def]).unwrap();
    let form = json_form();
    let mut cache_on = LogShapeCache::default();
    let mut cache_off = LogShapeCache::default();
    cache_off.set_plans_disabled(true);

    // 8 keys of 20 KiB each (~160 KiB > MAX_PLAN_SLAB_BYTES): must fall back, never cache a giant slab.
    let mut huge_json = String::from(r#"{"hk_mark":1"#);
    for i in 0..8 {
        let key = format!("k{i}_{}", "z".repeat(20 * 1024));
        let _ = write!(huge_json, r#","{key}":1"#);
    }
    huge_json.push('}');
    let hint = [(b"hallow.log_type".as_slice(), b"huge_key_json".as_slice())];
    for run in 0..2 {
        run_pair(
            &format!("oversized keys run {run}"),
            &reg,
            b"",
            &huge_json,
            &hint,
            &mut cache_on,
            &mut cache_off,
            &form,
        );
    }
    assert_eq!(
        cache_on.plans.plans.iter().flatten().count(),
        0,
        "oversized key layout should fall back instead of caching a huge plan"
    );

    // Oversized service, file path, and OTLP attribute record must not be retained in LogShapeCache.
    let long_svc = vec![b's'; 512];
    let long_path = format!("/var/log/{}/app.log", "d".repeat(2048));
    let long_record = vec![b'r'; 8192];
    let fields = LogFields {
        record: &long_record,
        ..Default::default()
    };
    let _ = reg.may_know(&long_svc, &fields, b"{}", &mut cache_on);
    let mut tape = EventTape::default();
    let _ = run_on_tape(
        &reg,
        &mut tape,
        &long_svc,
        r#"{"hk_mark":1}"#,
        &[(b"log.file.path", long_path.as_bytes())],
        &mut cache_on,
        &form,
    );
    assert!(cache_on.file.0.len() <= 1024);
    assert!(cache_on.record.0.len() <= 4096);
    assert!(cache_on.recent.iter().all(|r| r.service.len() <= 256));
}
