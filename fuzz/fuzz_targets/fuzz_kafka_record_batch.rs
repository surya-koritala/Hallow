#![no_main]

use hallow::sources::OtlpLogBatchEncoder;
use hallow::sources::streaming::{
    decode_kafka_record_batches, parse_kafka_fetch_response, parse_kafka_list_offset_response,
    parse_kafka_metadata_response,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    let mut enc = OtlpLogBatchEncoder::new("fuzz.kafka");

    match sel % 4 {
        0 => {
            // Direct RecordBatch v2 decoder (uncompressed, gzip, zstd, zigzag varints).
            let res = decode_kafka_record_batches(payload, "fuzz-topic", 0, "kafka", &mut enc);
            std::hint::black_box(res);
        }
        1 => {
            // Kafka Metadata v1 wire response parser.
            let topics = parse_kafka_metadata_response(payload);
            std::hint::black_box(topics.len());
        }
        2 => {
            // Kafka ListOffsets v1 wire response parser.
            let off = parse_kafka_list_offset_response(payload);
            std::hint::black_box(off);
        }
        _ => {
            // Kafka Fetch v4 wire response parser chained into RecordBatch v2 decoding.
            if let Some(records_slice) = parse_kafka_fetch_response(payload) {
                let res =
                    decode_kafka_record_batches(records_slice, "fuzz-topic", 1, "kafka", &mut enc);
                std::hint::black_box(res);
            }
        }
    }

    let _ = std::hint::black_box(enc.finish());
});
