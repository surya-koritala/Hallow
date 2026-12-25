#![no_main]

use hallow::sources::wire_protocols::{decode_prom_remote_write, snappy_decompress};
use libfuzzer_sys::fuzz_target;

const MAX_DECOMP: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    // 1. Raw Snappy block decompressor.
    if let Ok(decompressed) = snappy_decompress(data, MAX_DECOMP) {
        std::hint::black_box(decompressed.len());
    }

    // 2. Full Snappy + prompb.WriteRequest protobuf decoder.
    let _ = std::hint::black_box(decode_prom_remote_write(data, true, MAX_DECOMP));

    // 3. Direct prompb.WriteRequest protobuf decoder (bypasses Snappy framing so
    //    libFuzzer directly explores nested TimeSeries/Label/Sample varints).
    let _ = std::hint::black_box(decode_prom_remote_write(data, false, MAX_DECOMP));
});
