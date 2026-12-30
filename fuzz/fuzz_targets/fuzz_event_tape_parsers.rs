#![no_main]

use hallow::pipeline::{
    PipelineDef, PipelineEngine, PipelineVmState, PipelinesConfig, RouteConfig, TransformStep,
};
use hallow::tape::{
    EventKind, EventTape, MultilineAssembler, parse_cef_into, parse_csv_into, parse_json_into,
    parse_kv_into, parse_leef_into, parse_syslog_into, parse_timestamp_ns, parse_xml_into,
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static GROK_ENGINE: LazyLock<PipelineEngine> = LazyLock::new(|| {
    let cfg = PipelinesConfig {
        enabled: true,
        routes: vec![RouteConfig {
            name: "grok".to_owned(),
            filter: "true".to_owned(),
            pipeline: "grok_pipe".to_owned(),
            output: "default".to_owned(),
            final_route: true,
            copy: false,
        }],
        pipelines: vec![PipelineDef {
            name: "grok_pipe".to_owned(),
            steps: vec![TransformStep::RegexExtract {
                source: String::new(),
                pattern: r#"^([0-9a-zA-Z.:_-]+) ([0-9a-zA-Z._-]+) ([0-9a-zA-Z._-]+) \[([0-9a-zA-Z/: +_-]+)\] "([A-Z]+) ([0-9a-zA-Z/._?=&%-]*) ([A-Z0-9/.]+)" ([0-9]{3}) ([0-9-]+)"#
                    .to_owned(),
                fields: vec![
                    "client_ip".to_owned(),
                    "ident".to_owned(),
                    "auth".to_owned(),
                    "timestamp".to_owned(),
                    "method".to_owned(),
                    "path".to_owned(),
                    "proto".to_owned(),
                    "status".to_owned(),
                    "bytes".to_owned(),
                ],
            }],
        }],
    };
    PipelineEngine::compile(&cfg).expect("static grok pipeline compiles")
});

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    let mut tape = EventTape::with_capacity(4096, 64, 4);
    let ev = tape.push_event(EventKind::Log, 0, 9, b"tape-fuzz", payload);
    let mut out = Vec::with_capacity(512);

    match sel % 10 {
        0 => {
            let _ = std::hint::black_box(parse_json_into(&mut tape, ev, payload));
            tape.serialize_json_into(ev, &mut out);
        }
        1 => {
            let _ = std::hint::black_box(parse_kv_into(&mut tape, ev, payload));
            tape.serialize_kv_into(ev, &mut out);
        }
        2 => {
            let delim = match sel / 10 % 3 {
                0 => b',',
                1 => b'\t',
                _ => b';',
            };
            let _ = std::hint::black_box(parse_csv_into(
                &mut tape,
                ev,
                payload,
                &["ts", "level", "svc", "msg"],
                delim,
            ));
            tape.serialize_json_into(ev, &mut out);
        }
        3 => {
            let _ = std::hint::black_box(parse_cef_into(&mut tape, ev, payload));
            tape.serialize_json_into(ev, &mut out);
        }
        4 => {
            let _ = std::hint::black_box(parse_leef_into(&mut tape, ev, payload));
            tape.serialize_kv_into(ev, &mut out);
        }
        5 => {
            let _ = std::hint::black_box(parse_xml_into(&mut tape, ev, payload));
            tape.serialize_json_into(ev, &mut out);
        }
        6 => {
            let _ = std::hint::black_box(parse_syslog_into(&mut tape, ev, payload, 2026));
            tape.serialize_json_into(ev, &mut out);
        }
        7 => {
            let _ = std::hint::black_box(parse_timestamp_ns(payload, 2026));
        }
        8 => {
            // Grok-style RegexExtract capture pipeline execution.
            let engine = &*GROK_ENGINE;
            let mut vm = PipelineVmState::new(engine, None);
            let outcome = engine.execute_event(&mut tape, ev, &mut vm, None, None, 1_700_000_000);
            std::hint::black_box(outcome.matched_any_route);
            tape.serialize_json_into(ev, &mut out);
        }
        _ => {
            // Multiline stack-trace assembler across arbitrary lines.
            let mut asm = MultilineAssembler::new(16, 4096);
            for line in payload.split(|&b| b == b'\n') {
                asm.push_line(line, |msg| {
                    std::hint::black_box(msg.len());
                });
            }
            asm.flush(|msg| {
                std::hint::black_box(msg.len());
            });
        }
    }

    std::hint::black_box(out.len());
});
