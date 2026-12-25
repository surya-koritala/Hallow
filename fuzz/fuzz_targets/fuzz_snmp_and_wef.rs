#![no_main]

use hallow::sources::OtlpMetricBatchEncoder;
use hallow::sources::extra_protocols::{
    GelfChunkAssembler, decode_gelf_payload, decode_graphite_plaintext,
    decode_influx_line_protocol, decode_snmp_trap_ber, decode_wef_xml_events,
};
use hallow::sources::wire_protocols::encode_statsd_line;
use libfuzzer_sys::fuzz_target;

const MAX_GELF_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 7 {
        0 => {
            // ASN.1 BER SNMPv1 / SNMPv2c Trap & Inform PDU decoder.
            let _ = std::hint::black_box(decode_snmp_trap_ber(payload));
        }
        1 => {
            // Windows Event Forwarding (WEF / EVTX XML) scanner.
            let _ = std::hint::black_box(decode_wef_xml_events(payload, "wef"));
        }
        2 => {
            // GELF JSON / gzip / zlib payload decoder + TCP NUL-delimited framing.
            let _ = std::hint::black_box(decode_gelf_payload(payload, MAX_GELF_BYTES, "gelf"));
            for frame in payload.split(|&b| b == 0).take(16) {
                if !frame.is_empty() {
                    let _ =
                        std::hint::black_box(decode_gelf_payload(frame, MAX_GELF_BYTES, "gelf"));
                }
            }
        }
        3 => {
            // GELF UDP chunk reassembler fed length-prefixed packets.
            let mut assembler = GelfChunkAssembler::new(MAX_GELF_BYTES);
            let mut rest = payload;
            let mut chunks = 0usize;
            while rest.len() >= 2 && chunks < 16 {
                let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                rest = &rest[2..];
                if len == 0 || len > rest.len() {
                    break;
                }
                let pkt = &rest[..len];
                rest = &rest[len..];
                if let Ok(Some(reassembled)) = assembler.ingest(pkt) {
                    let _ = std::hint::black_box(decode_gelf_payload(
                        &reassembled,
                        MAX_GELF_BYTES,
                        "gelf",
                    ));
                }
                chunks += 1;
            }
            // Also ingest raw payload directly as a single UDP chunk datagram.
            if let Ok(Some(reassembled)) = assembler.ingest(payload) {
                let _ = std::hint::black_box(decode_gelf_payload(
                    &reassembled,
                    MAX_GELF_BYTES,
                    "gelf",
                ));
            }
        }
        4 => {
            // InfluxDB Line Protocol parser.
            let _ = std::hint::black_box(decode_influx_line_protocol(payload, "influx"));
        }
        5 => {
            // Graphite plaintext metrics parser.
            let _ = std::hint::black_box(decode_graphite_plaintext(payload, "graphite"));
        }
        _ => {
            // StatsD / DogStatsD line parser.
            let mut enc = OtlpMetricBatchEncoder::new("fuzz.statsd", b"statsd");
            for line in payload.split(|&b| b == b'\n').take(64) {
                let _ = std::hint::black_box(encode_statsd_line(line, &mut enc));
            }
            let _ = std::hint::black_box(enc.finish());
        }
    }
});
