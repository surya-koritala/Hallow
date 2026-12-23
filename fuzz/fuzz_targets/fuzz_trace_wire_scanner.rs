#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hallow::wire::scan_export_trace_request(data, |span| {
        std::hint::black_box(span.trace_id);
        std::hint::black_box(span.status_code);
    });
});
