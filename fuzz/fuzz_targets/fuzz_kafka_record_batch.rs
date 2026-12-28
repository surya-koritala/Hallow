#![no_main]

use hallow::kafka::{parse_fetched, parse_metadata, parse_offsets};
use hallow::sources::OtlpLogBatchEncoder;
use hallow::sources::streaming::decode_kafka_record_batches;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    let mut enc = OtlpLogBatchEncoder::new("fuzz.kafka");

    match sel % 4 {
        0 => {
            // Direct RecordBatch v2 decoder (all codecs, zigzag varints).
            let res = decode_kafka_record_batches(payload, "fuzz-topic", 0, "kafka", &mut enc);
            std::hint::black_box(res);
        }
        1 => {
            // Kafka Metadata v1 wire response parser.
            std::hint::black_box(parse_metadata(payload));
        }
        2 => {
            // Kafka ListOffsets v1 wire response parser.
            std::hint::black_box(parse_offsets(payload));
        }
        _ => {
            // Kafka Fetch v4 and v10 wire response parser chained into RecordBatch v2 decoding.
            let zstd = payload.len() % 2 == 1;
            for (partition, (_, records)) in parse_fetched(payload, zstd).unwrap_or_default() {
                let (topic, id) = (&partition.0, partition.1);
                let res = decode_kafka_record_batches(records, topic, id, "kafka", &mut enc);
                std::hint::black_box(res);
            }
        }
    }

    let _ = std::hint::black_box(enc.finish());
});
