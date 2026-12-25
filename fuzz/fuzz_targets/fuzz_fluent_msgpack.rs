#![no_main]

use hallow::sources::wire_protocols::{
    MsgPackDecode, decode_fluent_frame, decode_msgpack, encode_fluent_ack,
};
use libfuzzer_sys::fuzz_target;

const MAX_DECOMP: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let mut off = 0usize;
    let mut frames = 0usize;
    while off < data.len() && frames < 16 {
        match decode_msgpack(&data[off..]) {
            MsgPackDecode::Ok(val, consumed) => {
                if consumed == 0 {
                    break;
                }
                off += consumed;
                frames += 1;
                if let Some((wire, count, ack_chunk)) =
                    decode_fluent_frame(&val, "fluent", MAX_DECOMP)
                {
                    std::hint::black_box((wire.len(), count));
                    if let Some(chunk) = ack_chunk {
                        let ack = encode_fluent_ack(&chunk);
                        let _ = std::hint::black_box(decode_msgpack(&ack));
                    }
                }
            }
            MsgPackDecode::Incomplete | MsgPackDecode::Invalid => break,
        }
    }
});
