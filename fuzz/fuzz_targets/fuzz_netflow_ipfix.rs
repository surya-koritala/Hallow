#![no_main]

use hallow::sources::OtlpLogBatchEncoder;
use hallow::sources::wire_protocols::{NetflowTemplateCache, decode_netflow_packet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut enc = OtlpLogBatchEncoder::new("fuzz.netflow");
    let mut cache = NetflowTemplateCache::default();

    // 1. Single-datagram decode (NetFlow v5, v9, or IPFIX).
    let _ = std::hint::black_box(decode_netflow_packet(data, None, "netflow", &mut cache, &mut enc));

    // 2. Multi-datagram sequence sharing one NetflowTemplateCache so v9/IPFIX
    //    template packets can install definitions consumed by subsequent data packets.
    let mut rest = data;
    let mut packets = 0usize;
    while rest.len() >= 2 && packets < 8 {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
        if len == 0 || len > rest.len() {
            break;
        }
        let pkt = &rest[..len];
        rest = &rest[len..];
        let _ = std::hint::black_box(decode_netflow_packet(pkt, None, "netflow", &mut cache, &mut enc));
        packets += 1;
    }

    let _ = std::hint::black_box(enc.finish());
});
