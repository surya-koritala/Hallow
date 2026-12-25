#![no_main]

use hallow::expr::{CompiledExpr, has_template_vars, interpolate_template, unwind_json_array};
use hallow::pii::{
    Ff1Cipher, PiiAction, PiiConfig, PiiFirewall, is_valid_luhn_pan, is_valid_us_ssn,
};
use hallow::tape::{EventKind, EventTape, FieldValue};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const TEST_FF1_KEY_HEX: &str = "00112233445566778899aabbccddeeff";

static PII_MASK: LazyLock<PiiFirewall> = LazyLock::new(|| {
    let cfg = PiiConfig {
        enabled: true,
        default_action: PiiAction::Mask,
        detect_ipv4: true,
        detect_phone: true,
        mask_keep_last: 4,
        ..PiiConfig::default()
    };
    PiiFirewall::compile(&cfg).expect("mask pii firewall compiles")
});

static PII_FF1: LazyLock<PiiFirewall> = LazyLock::new(|| {
    let cfg = PiiConfig {
        enabled: true,
        default_action: PiiAction::Ff1Encrypt,
        detect_ipv4: true,
        detect_phone: true,
        ff1_key_hex: TEST_FF1_KEY_HEX.to_owned(),
        ff1_tweak: "fuzz-tweak".to_owned(),
        ..PiiConfig::default()
    };
    PiiFirewall::compile(&cfg).expect("ff1 pii firewall compiles")
});

static FF1_CIPHER: LazyLock<Ff1Cipher> = LazyLock::new(|| {
    Ff1Cipher::from_hex(TEST_FF1_KEY_HEX, b"fuzz-tweak").expect("ff1 cipher builds")
});

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 5 {
        0 => {
            // Single-pass multi-pattern PII DFA (Mask mode) on raw slice & EventTape.
            let mut cache = PII_MASK.new_cache();
            let _ = std::hint::black_box(PII_MASK.redact_slice_cached(payload, &mut cache));

            let mut tape = EventTape::with_capacity(4096, 32, 2);
            let ev = tape.push_event(EventKind::Log, 0, 9, b"pii-fuzz", payload);
            let _ = tape.set_str(ev, b"msg", payload);
            let _ = std::hint::black_box(PII_MASK.redact_event_cached(&mut tape, ev, &mut cache));
        }
        1 => {
            // Single-pass PII DFA (FF1 format-preserving encryption) + validators + roundtrip.
            let mut cache = PII_FF1.new_cache();
            let _ = std::hint::black_box(PII_FF1.redact_slice_cached(payload, &mut cache));
            let _ = std::hint::black_box(is_valid_us_ssn(payload));
            let _ = std::hint::black_box(is_valid_luhn_pan(payload));

            let mut enc = Vec::with_capacity(payload.len());
            if FF1_CIPHER.encrypt_preserving_format_into(payload, &mut enc) {
                let mut dec = Vec::with_capacity(enc.len());
                assert!(FF1_CIPHER.decrypt_preserving_format_into(&enc, &mut dec));
                assert_eq!(dec.as_slice(), payload);
            }
        }
        2 => {
            // Hallow-QL lexer, recursive-descent parser, compiler, and VM evaluation.
            if let Ok(src) = std::str::from_utf8(payload) {
                if let Ok(expr) = CompiledExpr::compile(src) {
                    let mut tape = EventTape::with_capacity(2048, 32, 2);
                    let ev = tape.push_event(
                        EventKind::Log,
                        1_700_000_000_000_000_000,
                        17,
                        b"checkout",
                        br#"{"user":{"id":42,"ip":"10.0.0.5"},"tags":["a","b"]}"#,
                    );
                    let _ = tape.set_field(ev, b"status", FieldValue::Int(500));
                    let _ = tape.set_field(ev, b"latency_ms", FieldValue::Float(12.5));
                    let _ = tape.set_field(ev, b"ok", FieldValue::Bool(false));
                    let _ = tape.set_str(ev, b"host", b"prod-01.internal");
                    let val = expr.eval(&tape, ev);
                    std::hint::black_box(expr.eval_bool(&tape, ev));
                    val.to_field_value(&mut tape, ev, b"computed");
                }
            }
        }
        3 => {
            // Split payload into expression + untrusted event body for dynamic json_get / regex paths.
            let (expr_bytes, body_bytes) = match payload.iter().position(|&b| b == 0) {
                Some(idx) => (&payload[..idx], &payload[idx + 1..]),
                None => (payload, payload),
            };
            if let Ok(src) = std::str::from_utf8(expr_bytes) {
                if let Ok(expr) = CompiledExpr::compile(src) {
                    let mut tape = EventTape::with_capacity(2048, 32, 2);
                    let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body_bytes);
                    let _ = tape.set_str(ev, b"payload", body_bytes);
                    let _ = std::hint::black_box(expr.eval(&tape, ev));
                }
            }
        }
        _ => {
            // Template interpolation sanitizer & bounded JSON array unwind.
            if let Ok(tmpl) = std::str::from_utf8(payload) {
                std::hint::black_box(has_template_vars(tmpl));
                let rendered = interpolate_template(tmpl, |_| Some(tmpl), "default");
                std::hint::black_box(rendered.len());
            }
            let items = unwind_json_array(payload, 32);
            std::hint::black_box(items.len());
        }
    }
});
