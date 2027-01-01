#![no_main]

use hallow::sources::wire_protocols::{
    MsgPackDecode, MsgPackVal, decode_msgpack, encode_fluent_ack, read_fluent_message,
};
use libfuzzer_sys::fuzz_target;

const MAX_DECOMP: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let _ = std::hint::black_box(read_fluent_message(data, "fluent", MAX_DECOMP));
    let mut rest = data;
    for _ in 0..16 {
        let MsgPackDecode::Ok(value, len @ 1..) = decode_msgpack(rest) else {
            break;
        };
        if let MsgPackVal::Str(chunk) = &value {
            let ack = encode_fluent_ack(chunk);
            let _ = std::hint::black_box(decode_msgpack(&ack));
        }
        let _ = std::hint::black_box(read_fluent_message(&rest[..len], "fluent", MAX_DECOMP));
        rest = &rest[len..];
    }
});
