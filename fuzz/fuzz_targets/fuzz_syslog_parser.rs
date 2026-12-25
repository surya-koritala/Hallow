#![no_main]

use hallow::sources::OtlpLogBatchEncoder;
use hallow::sources::syslog::{SyslogStreamFramer, encode_syslog_frame};
use hallow::tape::{EventKind, EventTape, parse_syslog_into};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut tape = EventTape::with_capacity(4096, 64, 4);
    let mut enc = OtlpLogBatchEncoder::new("fuzz.syslog");

    // 1. Direct RFC 5424 / RFC 3164 parsing via EventTape.
    let ev = tape.push_event(EventKind::Log, 0, 9, b"syslog", data);
    let _ = std::hint::black_box(parse_syslog_into(&mut tape, ev, data, 2026));
    encode_syslog_frame(data, b"syslog", &mut tape, &mut enc);

    // 2. RFC 6587 octet-counting & newline stream framing across variable chunk boundaries.
    if let Some(&first) = data.first() {
        let payload = &data[1..];
        let chunk_size = usize::from(first % 37) + 1;
        let mut framer = SyslogStreamFramer::new(4096);
        for chunk in payload.chunks(chunk_size) {
            framer.push_bytes(chunk, |frame| {
                encode_syslog_frame(frame, b"syslog", &mut tape, &mut enc);
            });
        }
        framer.finish(|frame| {
            encode_syslog_frame(frame, b"syslog", &mut tape, &mut enc);
        });
    }

    let _ = std::hint::black_box(enc.finish());
});
