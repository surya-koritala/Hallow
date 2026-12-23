#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hallow::wire::scan_export_logs_request(data, |log| {
        let tok = hallow::logs::tokenize_log_body(log.body);
        std::hint::black_box(tok.len());
    });
    let direct = hallow::logs::tokenize_log_body(data);
    std::hint::black_box(direct.len());
});
