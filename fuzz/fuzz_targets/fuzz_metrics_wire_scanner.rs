#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hallow::wire::scan_export_metrics_request(data, |lbl| {
        std::hint::black_box(lbl.label_key_hash ^ lbl.label_value_hash);
    });
});
