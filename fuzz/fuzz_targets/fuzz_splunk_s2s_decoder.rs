#![no_main]

use hallow::sources::OtlpLogBatchEncoder;
use hallow::sources::wire_protocols::decode_s2s_event_frame;
use libfuzzer_sys::fuzz_target;

const S2S_SIG_LEN: usize = 256;
const MAX_FRAME_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let mut enc = OtlpLogBatchEncoder::new("fuzz.splunk_s2s");

    // 1. Direct single-frame decode (after 4-byte length prefix).
    let _ = std::hint::black_box(decode_s2s_event_frame(data, "s2s", &mut enc));

    // 2. Framed TCP stream decode (optional 256-byte cooked-mode header + length-prefixed frames).
    let mut rest = data;
    if rest.starts_with(b"--splunk-cooked-mode-") {
        if rest.len() < S2S_SIG_LEN {
            return;
        }
        rest = &rest[S2S_SIG_LEN..];
    }
    while rest.len() >= 4 {
        let frame_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if frame_len == 0 || frame_len > MAX_FRAME_BYTES || rest.len() < 4 + frame_len {
            break;
        }
        let _ = std::hint::black_box(decode_s2s_event_frame(
            &rest[4..4 + frame_len],
            "s2s",
            &mut enc,
        ));
        rest = &rest[4 + frame_len..];
    }

    let _ = std::hint::black_box(enc.finish());
});
