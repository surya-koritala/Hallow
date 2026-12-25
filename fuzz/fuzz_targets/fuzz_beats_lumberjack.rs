#![no_main]

use hallow::sources::beats::{FrameStatus, decode_lumberjack_v2_frames, inspect_lumberjack_frame};
use libfuzzer_sys::fuzz_target;

const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_DECOMP_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    // 1. Direct Lumberjack v2 frame decoder (`2W`, `2J`, `2D`, `2C` zlib).
    if let Ok(batch) = decode_lumberjack_v2_frames(data, MAX_DECOMP_BYTES) {
        std::hint::black_box((batch.max_seq, batch.events.len()));
    }

    // 2. Streaming frame-boundary inspector + per-frame decode (mirrors TCP reader loop).
    let mut off = 0usize;
    let mut count = 0usize;
    while off < data.len() && count < 64 {
        match inspect_lumberjack_frame(&data[off..], MAX_FRAME_BYTES) {
            FrameStatus::Complete(n) if n > 0 && off + n <= data.len() => {
                let _ = std::hint::black_box(decode_lumberjack_v2_frames(
                    &data[off..off + n],
                    MAX_DECOMP_BYTES,
                ));
                off += n;
                count += 1;
            }
            FrameStatus::Complete(_) | FrameStatus::Incomplete | FrameStatus::Invalid => break,
        }
    }
});
