//! Wire-level OTLP `ExportTraceServiceRequest` re-framer.
//!
//! Packs kept raw span slices directly under their original `Resource` and
//! `InstrumentationScope` wire envelopes without decoding or re-serializing `Span` structs.

use crate::arena::KeptSpan;
use crate::sources::MAX_BATCH_BYTES;
use crate::wire::append_len_field;
use bytes::Bytes;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EnvelopeKey {
    resource: Vec<u8>,
    scope: Vec<u8>,
}

/// Accumulates kept raw spans grouped by `(Resource, InstrumentationScope)` and encodes
/// spec-compliant `ExportTraceServiceRequest` wire batches.
#[derive(Debug)]
pub struct TraceBatchFramer {
    max_spans: usize,
    buffered_spans: usize,
    buffered_bytes: usize,
    groups: HashMap<EnvelopeKey, Vec<u8>>,
}

impl TraceBatchFramer {
    /// Construct a framer that signals flush at `max_spans`.
    pub fn new(max_spans: usize) -> Self {
        Self {
            max_spans: max_spans.max(1),
            buffered_spans: 0,
            buffered_bytes: 0,
            groups: HashMap::new(),
        }
    }

    /// Number of kept spans currently buffered awaiting flush.
    #[inline]
    pub const fn buffered_spans(&self) -> usize {
        self.buffered_spans
    }

    /// Returns `true` when the batch has reached `max_spans` or is large enough without that.
    #[inline]
    pub const fn should_flush(&self) -> bool {
        self.buffered_spans >= self.max_spans || self.buffered_bytes >= MAX_BATCH_BYTES
    }

    /// Append a kept raw span directly into its grouped `ScopeSpans` wire buffer.
    pub fn push(&mut self, span: &KeptSpan<'_>) {
        let key = EnvelopeKey {
            resource: span.raw_resource.to_vec(),
            scope: span.raw_scope.to_vec(),
        };
        let buf = self.groups.entry(key).or_default();
        // ScopeSpans.spans = field 2 (LEN)
        append_len_field(2, span.raw_span, buf);
        self.buffered_spans += 1;
        self.buffered_bytes += span.raw_span.len();
    }

    /// Encode all buffered groups into a single `ExportTraceServiceRequest` wire frame and reset.
    /// Returns `None` if no spans are buffered.
    pub fn take_batch(&mut self) -> Option<(Bytes, usize)> {
        if self.buffered_spans == 0 {
            return None;
        }
        let span_count = self.buffered_spans;
        self.buffered_spans = 0;
        self.buffered_bytes = 0;

        let mut req = Vec::with_capacity(span_count * 256);
        for (key, spans_field2_bytes) in self.groups.drain() {
            // ScopeSpans { scope (1), spans (2)... }
            let mut scope_spans =
                Vec::with_capacity(key.scope.len() + spans_field2_bytes.len() + 8);
            if !key.scope.is_empty() {
                append_len_field(1, &key.scope, &mut scope_spans);
            }
            scope_spans.extend_from_slice(&spans_field2_bytes);

            // ResourceSpans { resource (1), scope_spans (2) }
            let mut resource_spans = Vec::with_capacity(key.resource.len() + scope_spans.len() + 8);
            if !key.resource.is_empty() {
                append_len_field(1, &key.resource, &mut resource_spans);
            }
            append_len_field(2, &scope_spans, &mut resource_spans);

            // ExportTraceServiceRequest { resource_spans (1) }
            append_len_field(1, &resource_spans, &mut req);
        }

        Some((Bytes::from(req), span_count))
    }
}

/// Wrap raw protobuf bytes into a 5-byte uncompressed gRPC length-prefixed frame.
pub fn encode_grpc_frame(protobuf_payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(5 + protobuf_payload.len());
    out.push(0u8); // compressed flag = 0 (uncompressed)
    let len = u32::try_from(protobuf_payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(protobuf_payload);
    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_trace_request;

    #[test]
    fn empty_framer_returns_none_and_respects_flush_threshold() {
        let mut framer = TraceBatchFramer::new(2);
        assert_eq!(framer.buffered_spans(), 0);
        assert!(!framer.should_flush());
        assert!(framer.take_batch().is_none());

        let mut raw_span = Vec::new();
        append_len_field(1, &[0x11; 16], &mut raw_span);
        append_len_field(2, &[0x22; 8], &mut raw_span);
        append_len_field(5, b"op", &mut raw_span);

        let kept = KeptSpan {
            trace_id: [0x11; 16],
            raw_resource: b"",
            raw_scope: b"",
            raw_span: &raw_span,
            is_error: true,
            is_slow: false,
        };
        framer.push(&kept);
        assert_eq!(framer.buffered_spans(), 1);
        assert!(!framer.should_flush());
        framer.push(&kept);
        assert!(framer.should_flush());

        let (batch, count) = framer.take_batch().unwrap();
        assert_eq!(count, 2);
        assert_eq!(framer.buffered_spans(), 0);

        // Round-trip through our own zero-copy wire scanner!
        let stats = scan_export_trace_request(&batch, |v| {
            assert_eq!(v.trace_id, [0x11; 16]);
            assert_eq!(v.span_name, b"op");
        })
        .unwrap();
        assert_eq!(stats.spans_scanned, 2);
    }

    #[test]
    fn grpc_frame_header_encodes_uncompressed_big_endian_length() {
        let framed = encode_grpc_frame(b"hello");
        assert_eq!(&framed[..5], &[0, 0, 0, 0, 5]);
        assert_eq!(&framed[5..], b"hello");
    }
}
