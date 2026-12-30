//! Zero-copy OTLP Protobuf wire scanner and minimal wire framing primitives.
//!
//! Field numbers and wire types follow official `open-telemetry/opentelemetry-proto`
//! (`trace_service.proto`, `trace.proto`, `resource.proto`, `common.proto`) as specified
//! in `docs/rfcs/0001-arena-and-wire-scanner.md`.
//!
//! Hot-path guarantee: `scan_export_trace_request` performs **zero heap allocations**.

use crate::sources::severity_named;
use std::fmt;

/// Maximum nested Protobuf message depth accepted by the wire scanner.
pub const MAX_WIRE_DEPTH: usize = 16;

/// OTLP `Status.StatusCode`: unset.
pub const STATUS_UNSET: u8 = 0;
/// OTLP `Status.StatusCode`: ok.
pub const STATUS_OK: u8 = 1;
/// OTLP `Status.StatusCode`: error.
pub const STATUS_ERROR: u8 = 2;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
pub(crate) const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

/// Errors returned when scanning untrusted or malformed Protobuf wire frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before a varint, fixed integer, or length-delimited slice completed.
    UnexpectedEof,
    /// Varint exceeded 10 bytes or overflowed 64 bits.
    VarintOverflow,
    /// Protobuf tag decoded to illegal field number 0.
    InvalidFieldNumber,
    /// Protobuf tag used a deprecated group (3, 4) or invalid (6, 7) wire type.
    UnsupportedWireType(u8),
    /// Nested message recursion exceeded [`MAX_WIRE_DEPTH`].
    MaxDepthExceeded,
    /// Length-delimited field length overflowed `usize` or slice bounds.
    LengthOverflow,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected EOF in protobuf wire frame"),
            Self::VarintOverflow => f.write_str("protobuf varint overflowed 64 bits"),
            Self::InvalidFieldNumber => f.write_str("protobuf tag has invalid field number 0"),
            Self::UnsupportedWireType(wt) => {
                write!(f, "unsupported protobuf wire type {wt}")
            }
            Self::MaxDepthExceeded => {
                write!(f, "protobuf nesting exceeded max depth {MAX_WIRE_DEPTH}")
            }
            Self::LengthOverflow => f.write_str("protobuf length-delimited field overflowed"),
        }
    }
}

impl std::error::Error for WireError {}

/// Zero-copy borrowed view of a single OTLP `Span` extracted directly from wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanView<'a> {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: &'a [u8],
    pub service_name: &'a [u8],
    pub span_name: &'a [u8],
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub status_code: u8,
    pub kind: u8,
    pub http_status_code: Option<u16>,
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_span: &'a [u8],
}

/// Summary counters returned by [`scan_export_trace_request`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    /// Spans with valid 16-byte `trace_id` and 8-byte `span_id` passed to visitor.
    pub spans_scanned: u64,
    /// Spans skipped because `trace_id` != 16 bytes or `span_id` != 8 bytes.
    pub spans_invalid_ids: u64,
}

/// Zero-copy borrowed view of a single OTLP Metric data-point attribute extracted from wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricLabelView<'a> {
    pub service_name: &'a [u8],
    pub metric_name: &'a [u8],
    pub label_key: &'a [u8],
    /// Raw Protobuf wire bytes of the attribute's `AnyValue` (covers string, int, bool, double).
    pub label_value_raw: &'a [u8],
    /// Fast 64-bit fingerprint over `(metric_name, label_key)`.
    pub label_key_hash: u64,
    /// Fast 64-bit fingerprint over `label_value_raw`.
    pub label_value_hash: u64,
}

/// Summary counters returned by [`scan_export_metrics_request`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MetricScanStats {
    pub metrics_scanned: u64,
    pub datapoints_scanned: u64,
    pub attributes_scanned: u64,
}

/// Zero-copy borrowed view of a single OTLP `LogRecord` extracted directly from wire bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogRecordView<'a> {
    pub time_unix_nano: u64,
    pub observed_time_unix_nano: u64,
    pub severity_number: u8,
    pub severity_text: &'a [u8],
    pub service_name: &'a [u8],
    /// Extracted string body from `AnyValue.string_value` (or raw `AnyValue` bytes if non-string).
    pub body: &'a [u8],
    pub trace_id: &'a [u8],
    pub span_id: &'a [u8],
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_log_record: &'a [u8],
    /// The part of `raw_log_record` that has its attributes. Other fields may be in between.
    pub raw_attributes: &'a [u8],
}

/// Summary counters returned by [`scan_export_logs_request`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LogScanStats {
    pub logs_scanned: u64,
}

/// Read an unsigned base-128 Protobuf varint (up to 64 bits) starting at `*pos`.
///
/// # Errors
/// Returns [`WireError::UnexpectedEof`] or [`WireError::VarintOverflow`].
#[inline]
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    // Fast path: >90% of Protobuf tags and short lengths fit in a single byte (< 0x80).
    let Some(&first) = buf.get(*pos) else {
        return Err(WireError::UnexpectedEof);
    };
    if first < 0x80 {
        *pos += 1;
        return Ok(u64::from(first));
    }

    let mut value = u64::from(first & 0x7F);
    *pos += 1;
    let mut shift = 7u32;

    for i in 1..10 {
        let Some(&byte) = buf.get(*pos) else {
            return Err(WireError::UnexpectedEof);
        };
        *pos += 1;

        if i == 9 && byte > 0x01 {
            return Err(WireError::VarintOverflow);
        }

        value |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }

    Err(WireError::VarintOverflow)
}

/// Read a Protobuf field tag, returning `(field_number, wire_type)`.
///
/// # Errors
/// Returns [`WireError`] on EOF, varint overflow, field number 0, or invalid wire type.
#[inline]
pub fn read_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), WireError> {
    let raw = read_varint(buf, pos)?;
    let wire_type = (raw & 0x07) as u8;
    let field_num = raw >> 3;
    if field_num == 0 || field_num > u64::from(u32::MAX) {
        return Err(WireError::InvalidFieldNumber);
    }
    match wire_type {
        WIRE_VARINT | WIRE_I64 | WIRE_LEN | WIRE_I32 => {}
        other => return Err(WireError::UnsupportedWireType(other)),
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok((field_num as u32, wire_type))
}

/// Read a little-endian `fixed64` (`WIRE_I64`) at `*pos`.
///
/// # Errors
/// Returns [`WireError::UnexpectedEof`] if fewer than 8 bytes remain.
#[inline]
pub fn read_fixed64(buf: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    let end = pos.checked_add(8).ok_or(WireError::LengthOverflow)?;
    let slice = buf.get(*pos..end).ok_or(WireError::UnexpectedEof)?;
    *pos = end;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

/// Read a length-delimited (`WIRE_LEN`) slice at `*pos`.
///
/// # Errors
/// Returns [`WireError`] on truncated length varint, overflow, or truncated body.
#[inline]
pub fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], WireError> {
    let len_u64 = read_varint(buf, pos)?;
    let len = usize::try_from(len_u64).map_err(|_| WireError::LengthOverflow)?;
    let end = pos.checked_add(len).ok_or(WireError::LengthOverflow)?;
    let slice = buf.get(*pos..end).ok_or(WireError::UnexpectedEof)?;
    *pos = end;
    Ok(slice)
}

/// Skip any Protobuf field value matching `wire_type` without decoding it.
///
/// # Errors
/// Returns [`WireError`] if the field is truncated or has an unsupported wire type.
#[inline]
pub fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), WireError> {
    match wire_type {
        WIRE_VARINT => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        WIRE_I64 => {
            let end = pos.checked_add(8).ok_or(WireError::LengthOverflow)?;
            if end > buf.len() {
                return Err(WireError::UnexpectedEof);
            }
            *pos = end;
            Ok(())
        }
        WIRE_LEN => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        WIRE_I32 => {
            let end = pos.checked_add(4).ok_or(WireError::LengthOverflow)?;
            if end > buf.len() {
                return Err(WireError::UnexpectedEof);
            }
            *pos = end;
            Ok(())
        }
        other => Err(WireError::UnsupportedWireType(other)),
    }
}

/// Append a base-128 Protobuf varint to `out`.
#[inline]
pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.push(value as u8);
}

/// Append a length-delimited Protobuf field (`tag` + `len` + `payload`) to `out`.
#[inline]
pub fn append_len_field(field_number: u32, payload: &[u8], out: &mut Vec<u8>) {
    let tag = (u64::from(field_number) << 3) | u64::from(WIRE_LEN);
    encode_varint(tag, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// Scan an OTLP `ExportTraceServiceRequest` wire buffer without allocating on the heap.
///
/// Invokes `visitor` once for every valid `Span` found in the request.
///
/// # Errors
/// Returns [`WireError`] on malformed Protobuf framing, overflow, or exceeded nesting depth.
pub fn scan_export_trace_request<'a, F>(
    buf: &'a [u8],
    mut visitor: F,
) -> Result<ScanStats, WireError>
where
    F: FnMut(SpanView<'a>),
{
    let mut stats = ScanStats::default();
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let rs_bytes = read_len_delimited(buf, &mut pos)?;
            scan_resource_spans(rs_bytes, 1, &mut stats, &mut visitor)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(stats)
}

fn scan_resource_spans<'a, F>(
    buf: &'a [u8],
    depth: usize,
    stats: &mut ScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(SpanView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    // First pass over ResourceSpans fields to find Resource (may legally appear after ScopeSpans
    // in Protobuf wire order!). No allocations: just scan tags and remember slices.
    let mut raw_resource: &'a [u8] = &[];
    let mut service_name: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let res_bytes = read_len_delimited(buf, &mut pos)?;
            raw_resource = res_bytes;
            if let Some(svc) = scan_resource_service_name(res_bytes, depth + 1)? {
                service_name = svc;
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    // Second pass emits every ScopeSpans with the resolved Resource + service_name.
    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let ss_bytes = read_len_delimited(buf, &mut pos)?;
            scan_scope_spans(
                ss_bytes,
                depth + 1,
                raw_resource,
                service_name,
                stats,
                visitor,
            )?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(())
}

fn scan_resource_service_name(buf: &[u8], depth: usize) -> Result<Option<&[u8]>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut service_name = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let kv_bytes = read_len_delimited(buf, &mut pos)?;
            if let Some(val) = scan_kv_string_for_key(kv_bytes, b"service.name", depth + 1)? {
                service_name = Some(val);
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(service_name)
}

fn scan_scope_spans<'a, F>(
    buf: &'a [u8],
    depth: usize,
    raw_resource: &'a [u8],
    service_name: &'a [u8],
    stats: &mut ScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(SpanView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    // First pass finds InstrumentationScope (field 1), which may appear after spans on the wire.
    let mut raw_scope: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            raw_scope = read_len_delimited(buf, &mut pos)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    // Second pass scans each Span (field 2).
    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let raw_span = read_len_delimited(buf, &mut pos)?;
            if let Some(view) =
                scan_span(raw_span, depth + 1, raw_resource, raw_scope, service_name)?
            {
                stats.spans_scanned += 1;
                visitor(view);
            } else {
                stats.spans_invalid_ids += 1;
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(())
}

fn scan_span<'a>(
    raw_span: &'a [u8],
    depth: usize,
    raw_resource: &'a [u8],
    raw_scope: &'a [u8],
    service_name: &'a [u8],
) -> Result<Option<SpanView<'a>>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    let mut trace_id_slice: &'a [u8] = &[];
    let mut span_id_slice: &'a [u8] = &[];
    let mut parent_span_id: &'a [u8] = &[];
    let mut span_name: &'a [u8] = &[];
    let mut kind: u8 = 0;
    let mut start_time_unix_nano: u64 = 0;
    let mut end_time_unix_nano: u64 = 0;
    let mut status_code: u8 = STATUS_UNSET;
    let mut http_status_code: Option<u16> = None;

    let mut pos = 0;
    while pos < raw_span.len() {
        let (field_num, wire_type) = read_tag(raw_span, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => trace_id_slice = read_len_delimited(raw_span, &mut pos)?,
            (2, WIRE_LEN) => span_id_slice = read_len_delimited(raw_span, &mut pos)?,
            (4, WIRE_LEN) => parent_span_id = read_len_delimited(raw_span, &mut pos)?,
            (5, WIRE_LEN) => span_name = read_len_delimited(raw_span, &mut pos)?,
            (6, WIRE_VARINT) => {
                let raw_kind = read_varint(raw_span, &mut pos)?;
                #[allow(clippy::cast_possible_truncation)]
                {
                    kind = (raw_kind & 0xFF) as u8;
                }
            }
            (7, WIRE_I64) => start_time_unix_nano = read_fixed64(raw_span, &mut pos)?,
            (8, WIRE_I64) => end_time_unix_nano = read_fixed64(raw_span, &mut pos)?,
            (9, WIRE_LEN) => {
                let kv_bytes = read_len_delimited(raw_span, &mut pos)?;
                if let Some(code) = scan_kv_http_status(kv_bytes, depth + 1)? {
                    http_status_code = Some(code);
                }
            }
            (15, WIRE_LEN) => {
                let status_bytes = read_len_delimited(raw_span, &mut pos)?;
                if let Some(code) = scan_status_code(status_bytes, depth + 1)? {
                    status_code = code;
                }
            }
            _ => skip_field(raw_span, &mut pos, wire_type)?,
        }
    }

    if trace_id_slice.len() != 16 || span_id_slice.len() != 8 {
        return Ok(None);
    }

    let mut trace_id = [0u8; 16];
    trace_id.copy_from_slice(trace_id_slice);
    let mut span_id = [0u8; 8];
    span_id.copy_from_slice(span_id_slice);

    Ok(Some(SpanView {
        trace_id,
        span_id,
        parent_span_id,
        service_name,
        span_name,
        start_time_unix_nano,
        end_time_unix_nano,
        status_code,
        kind,
        http_status_code,
        raw_resource,
        raw_scope,
        raw_span,
    }))
}

fn scan_status_code(buf: &[u8], depth: usize) -> Result<Option<u8>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut code = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 3 && wire_type == WIRE_VARINT {
            let raw = read_varint(buf, &mut pos)?;
            #[allow(clippy::cast_possible_truncation)]
            {
                code = Some((raw & 0xFF) as u8);
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(code)
}

fn scan_kv_string_for_key<'a>(
    buf: &'a [u8],
    target_key: &[u8],
    depth: usize,
) -> Result<Option<&'a [u8]>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut key: &'a [u8] = &[];
    let mut value_msg: Option<&'a [u8]> = None;
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => key = read_len_delimited(buf, &mut pos)?,
            (2, WIRE_LEN) => value_msg = Some(read_len_delimited(buf, &mut pos)?),
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }

    if key != target_key {
        return Ok(None);
    }

    let Some(any_val) = value_msg else {
        return Ok(None);
    };
    scan_any_value_string(any_val, depth + 1)
}

fn scan_any_value_string(buf: &[u8], depth: usize) -> Result<Option<&[u8]>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut out = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            out = Some(read_len_delimited(buf, &mut pos)?);
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(out)
}

fn scan_kv_http_status(buf: &[u8], depth: usize) -> Result<Option<u16>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut key: &[u8] = &[];
    let mut value_msg: Option<&[u8]> = None;
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => key = read_len_delimited(buf, &mut pos)?,
            (2, WIRE_LEN) => value_msg = Some(read_len_delimited(buf, &mut pos)?),
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }

    if key != b"http.response.status_code" && key != b"http.status_code" {
        return Ok(None);
    }
    let Some(any_val) = value_msg else {
        return Ok(None);
    };
    scan_any_value_http_code(any_val, depth + 1)
}

fn scan_any_value_http_code(buf: &[u8], depth: usize) -> Result<Option<u16>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut code = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (3, WIRE_VARINT) => {
                // Protobuf `int64` uses plain two's-complement varint encoding (not zigzag).
                #[allow(clippy::cast_possible_wrap)]
                let signed = read_varint(buf, &mut pos)? as i64;
                if (100..=599).contains(&signed) {
                    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
                    {
                        code = Some(signed as u16);
                    }
                }
            }
            (1, WIRE_LEN) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                if let Some(parsed) = parse_ascii_http_code(raw) {
                    code = Some(parsed);
                }
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(code)
}

fn parse_ascii_http_code(raw: &[u8]) -> Option<u16> {
    if raw.len() != 3 || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let val =
        u16::from(raw[0] - b'0') * 100 + u16::from(raw[1] - b'0') * 10 + u16::from(raw[2] - b'0');
    (100..=599).contains(&val).then_some(val)
}

/// Fast non-crypto 64-bit SplitMix-finalized FNV-1a hash over `(metric_name, label_key)`.
#[inline]
pub fn hash_metric_label_key(metric_name: &[u8], label_key: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in metric_name {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= 0x1F;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    for &b in label_key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix64(h)
}

/// Fast non-crypto 64-bit SplitMix-finalized FNV-1a hash over raw attribute value wire bytes.
#[inline]
pub fn hash_label_value(raw_value: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in raw_value {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix64(h)
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 { 1 } else { x }
}

/// Scan an OTLP `ExportMetricsServiceRequest` wire buffer without allocating on the heap.
///
/// Supports all 5 OTLP Metric data types (`Gauge`, `Sum`, `Histogram`, `ExponentialHistogram`,
/// `Summary`) and invokes `visitor` for every data-point `KeyValue` attribute.
///
/// # Errors
/// Returns [`WireError`] on malformed Protobuf framing, overflow, or exceeded nesting depth.
pub fn scan_export_metrics_request<'a, F>(
    buf: &'a [u8],
    mut visitor: F,
) -> Result<MetricScanStats, WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    let mut stats = MetricScanStats::default();
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let rm_bytes = read_len_delimited(buf, &mut pos)?;
            scan_resource_metrics(rm_bytes, 1, &mut stats, &mut visitor)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(stats)
}

fn scan_resource_metrics<'a, F>(
    buf: &'a [u8],
    depth: usize,
    stats: &mut MetricScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    let mut service_name: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let res_bytes = read_len_delimited(buf, &mut pos)?;
            if let Some(svc) = scan_resource_service_name(res_bytes, depth + 1)? {
                service_name = svc;
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let sm_bytes = read_len_delimited(buf, &mut pos)?;
            scan_scope_metrics(sm_bytes, depth + 1, service_name, stats, visitor)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(())
}

fn scan_scope_metrics<'a, F>(
    buf: &'a [u8],
    depth: usize,
    service_name: &'a [u8],
    stats: &mut MetricScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let metric_bytes = read_len_delimited(buf, &mut pos)?;
            scan_metric(metric_bytes, depth + 1, service_name, stats, visitor)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

fn scan_metric<'a, F>(
    buf: &'a [u8],
    depth: usize,
    service_name: &'a [u8],
    stats: &mut MetricScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    stats.metrics_scanned += 1;

    // Pass 1 resolves metric name (field 1), which may legally appear after data oneof.
    let mut metric_name: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            metric_name = read_len_delimited(buf, &mut pos)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    // Pass 2 scans the active Metric data oneof:
    // Gauge (5) -> NumberDataPoint (attrs field 7)
    // Sum (7) -> NumberDataPoint (attrs field 7)
    // Histogram (9) -> HistogramDataPoint (attrs field 9)
    // ExponentialHistogram (10) -> ExponentialHistogramDataPoint (attrs field 1)
    // Summary (11) -> SummaryDataPoint (attrs field 7)
    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (5 | 7 | 11, WIRE_LEN) => {
                let container = read_len_delimited(buf, &mut pos)?;
                scan_datapoint_container(
                    container,
                    7,
                    depth + 1,
                    service_name,
                    metric_name,
                    stats,
                    visitor,
                )?;
            }
            (9, WIRE_LEN) => {
                let container = read_len_delimited(buf, &mut pos)?;
                scan_datapoint_container(
                    container,
                    9,
                    depth + 1,
                    service_name,
                    metric_name,
                    stats,
                    visitor,
                )?;
            }
            (10, WIRE_LEN) => {
                let container = read_len_delimited(buf, &mut pos)?;
                scan_datapoint_container(
                    container,
                    1,
                    depth + 1,
                    service_name,
                    metric_name,
                    stats,
                    visitor,
                )?;
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(())
}

fn scan_datapoint_container<'a, F>(
    buf: &'a [u8],
    attr_field_num: u32,
    depth: usize,
    service_name: &'a [u8],
    metric_name: &'a [u8],
    stats: &mut MetricScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp_bytes = read_len_delimited(buf, &mut pos)?;
            scan_datapoint_attrs(
                dp_bytes,
                attr_field_num,
                depth + 1,
                service_name,
                metric_name,
                stats,
                visitor,
            )?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

fn scan_datapoint_attrs<'a, F>(
    buf: &'a [u8],
    attr_field_num: u32,
    depth: usize,
    service_name: &'a [u8],
    metric_name: &'a [u8],
    stats: &mut MetricScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(MetricLabelView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    stats.datapoints_scanned += 1;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == attr_field_num && wire_type == WIRE_LEN {
            let kv_bytes = read_len_delimited(buf, &mut pos)?;
            let (key, val_raw) = scan_kv_raw(kv_bytes, depth + 1)?;
            stats.attributes_scanned += 1;
            visitor(MetricLabelView {
                service_name,
                metric_name,
                label_key: key,
                label_value_raw: val_raw,
                label_key_hash: hash_metric_label_key(metric_name, key),
                label_value_hash: hash_label_value(val_raw),
            });
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

/// Extract `(key, raw_any_value_bytes)` from a Protobuf `KeyValue` message without allocating.
///
/// # Errors
/// Returns [`WireError`] on malformed framing or exceeded depth.
pub fn scan_kv_raw(buf: &[u8], depth: usize) -> Result<(&[u8], &[u8]), WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut key: &[u8] = &[];
    let mut val_raw: &[u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => key = read_len_delimited(buf, &mut pos)?,
            (2, WIRE_LEN) => val_raw = read_len_delimited(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok((key, val_raw))
}

/// Extract `service.name` from an OTLP `Resource` wire message without allocating.
///
/// # Errors
/// Returns [`WireError`] on malformed framing or exceeded depth.
pub fn extract_resource_service_name(buf: &[u8]) -> Result<&[u8], WireError> {
    Ok(scan_resource_service_name(buf, 1)?.unwrap_or(&[]))
}

/// Fast, zero-allocation peek extracting `service.name` from the first `ResourceSpans`,
/// `ResourceLogs`, or `ResourceMetrics` entry in an OTLP `Export*ServiceRequest` wire buffer.
///
/// Touches only the first resource envelope (~15 ns) without scanning spans, metrics, or logs.
#[inline]
pub fn peek_first_resource_service_name(buf: &[u8]) -> &[u8] {
    let mut pos = 0;
    while pos < buf.len() {
        let Ok((field_num, wire_type)) = read_tag(buf, &mut pos) else {
            return &[];
        };
        if field_num == 1 && wire_type == WIRE_LEN {
            let Ok(res_container) = read_len_delimited(buf, &mut pos) else {
                return &[];
            };
            return entry_service_name(res_container);
        }
        if skip_field(buf, &mut pos, wire_type).is_err() {
            return &[];
        }
    }
    &[]
}

/// The `service.name` of one `ResourceSpans`, `ResourceLogs` or `ResourceMetrics`.
pub(crate) fn entry_service_name(entry: &[u8]) -> &[u8] {
    let mut pos = 0;
    while pos < entry.len() {
        let Ok((field_num, wire_type)) = read_tag(entry, &mut pos) else {
            return &[];
        };
        if field_num == 1 && wire_type == WIRE_LEN {
            let resource = read_len_delimited(entry, &mut pos).unwrap_or_default();
            let name = scan_resource_service_name(resource, 2);
            return name.ok().flatten().unwrap_or_default();
        }
        if skip_field(entry, &mut pos, wire_type).is_err() {
            return &[];
        }
    }
    &[]
}

/// Scan an OTLP `ExportLogsServiceRequest` wire buffer without allocating on the heap.
///
/// Invokes `visitor` once for every `LogRecord` found in the request.
///
/// # Errors
/// Returns [`WireError`] on malformed Protobuf framing, overflow, or exceeded nesting depth.
pub fn scan_export_logs_request<'a, F>(
    buf: &'a [u8],
    mut visitor: F,
) -> Result<LogScanStats, WireError>
where
    F: FnMut(LogRecordView<'a>),
{
    let mut stats = LogScanStats::default();
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let rl_bytes = read_len_delimited(buf, &mut pos)?;
            scan_resource_logs(rl_bytes, 1, &mut stats, &mut visitor)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(stats)
}

fn scan_resource_logs<'a, F>(
    buf: &'a [u8],
    depth: usize,
    stats: &mut LogScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(LogRecordView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    // Pass 1 resolves Resource (field 1), which may legally appear after ScopeLogs.
    let mut raw_resource: &'a [u8] = &[];
    let mut service_name: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let res_bytes = read_len_delimited(buf, &mut pos)?;
            raw_resource = res_bytes;
            if let Some(svc) = scan_resource_service_name(res_bytes, depth + 1)? {
                service_name = svc;
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    // Pass 2 scans ScopeLogs (field 2).
    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let sl_bytes = read_len_delimited(buf, &mut pos)?;
            scan_scope_logs(
                sl_bytes,
                depth + 1,
                raw_resource,
                service_name,
                stats,
                visitor,
            )?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(())
}

fn scan_scope_logs<'a, F>(
    buf: &'a [u8],
    depth: usize,
    raw_resource: &'a [u8],
    service_name: &'a [u8],
    stats: &mut LogScanStats,
    visitor: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(LogRecordView<'a>),
{
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    // Pass 1 resolves InstrumentationScope (field 1).
    let mut raw_scope: &'a [u8] = &[];
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            raw_scope = read_len_delimited(buf, &mut pos)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    // Pass 2 scans LogRecord (field 2).
    pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 2 && wire_type == WIRE_LEN {
            let lr_bytes = read_len_delimited(buf, &mut pos)?;
            let view = scan_log_record(lr_bytes, depth + 1, raw_resource, raw_scope, service_name)?;
            stats.logs_scanned += 1;
            visitor(view);
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(())
}

fn scan_log_record<'a>(
    raw_log_record: &'a [u8],
    depth: usize,
    raw_resource: &'a [u8],
    raw_scope: &'a [u8],
    service_name: &'a [u8],
) -> Result<LogRecordView<'a>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }

    let mut time_unix_nano: u64 = 0;
    let mut observed_time_unix_nano: u64 = 0;
    let mut severity_number: u8 = 0;
    let mut severity_text: &'a [u8] = &[];
    let mut body: &'a [u8] = &[];
    let mut trace_id: &'a [u8] = &[];
    let mut span_id: &'a [u8] = &[];
    let mut attributes = 0..0;

    let mut pos = 0;
    while pos < raw_log_record.len() {
        let start = pos;
        let (field_num, wire_type) = read_tag(raw_log_record, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_I64) => time_unix_nano = read_fixed64(raw_log_record, &mut pos)?,
            (2, WIRE_VARINT) => {
                let raw = read_varint(raw_log_record, &mut pos)?;
                #[allow(clippy::cast_possible_truncation)]
                {
                    severity_number = (raw & 0xFF) as u8;
                }
            }
            (3, WIRE_LEN) => severity_text = read_len_delimited(raw_log_record, &mut pos)?,
            (5, WIRE_LEN) => {
                let any_bytes = read_len_delimited(raw_log_record, &mut pos)?;
                body = scan_any_value_string(any_bytes, depth + 1)?.unwrap_or(any_bytes);
            }
            (6, WIRE_LEN) => {
                skip_field(raw_log_record, &mut pos, wire_type)?;
                if attributes.is_empty() {
                    attributes.start = start;
                }
                attributes.end = pos;
            }
            (9, WIRE_LEN) => trace_id = read_len_delimited(raw_log_record, &mut pos)?,
            (10, WIRE_LEN) => span_id = read_len_delimited(raw_log_record, &mut pos)?,
            (11, WIRE_I64) => observed_time_unix_nano = read_fixed64(raw_log_record, &mut pos)?,
            _ => skip_field(raw_log_record, &mut pos, wire_type)?,
        }
    }
    if severity_number == 0 && !severity_text.is_empty() {
        let text = std::str::from_utf8(severity_text).unwrap_or_default();
        severity_number = severity_named(text).unwrap_or(0);
    }

    Ok(LogRecordView {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number,
        severity_text,
        service_name,
        body,
        trace_id,
        span_id,
        raw_resource,
        raw_scope,
        raw_log_record,
        raw_attributes: &raw_log_record[attributes],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_boundary_errors() {
        let cases = [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX,
        ];
        for v in cases {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let mut pos = 0;
            assert_eq!(read_varint(&buf, &mut pos).unwrap(), v);
            assert_eq!(pos, buf.len());
        }

        // Empty buffer -> UnexpectedEof
        let mut pos = 0;
        assert_eq!(read_varint(&[], &mut pos), Err(WireError::UnexpectedEof));

        // 10th byte = 0x02 overflows 64 bits
        let overflow = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        let mut pos = 0;
        assert_eq!(
            read_varint(&overflow, &mut pos),
            Err(WireError::VarintOverflow)
        );

        // 11 continuation bytes -> VarintOverflow
        let eleven = [0x80u8; 11];
        let mut pos = 0;
        assert_eq!(
            read_varint(&eleven, &mut pos),
            Err(WireError::VarintOverflow)
        );
    }

    #[test]
    fn tag_and_skip_field_handle_all_wire_types_and_errors() {
        // Invalid field number 0 (tag byte 0x00)
        let mut pos = 0;
        assert_eq!(
            read_tag(&[0x00], &mut pos),
            Err(WireError::InvalidFieldNumber)
        );

        // Unsupported wire types 3, 4, 6, 7
        for wt in [3u8, 4, 6, 7] {
            let tag = (1u64 << 3) | u64::from(wt);
            let mut b = Vec::new();
            encode_varint(tag, &mut b);
            let mut pos = 0;
            assert_eq!(
                read_tag(&b, &mut pos),
                Err(WireError::UnsupportedWireType(wt))
            );
            assert_eq!(
                skip_field(&[], &mut pos, wt),
                Err(WireError::UnsupportedWireType(wt))
            );
        }

        // Skip valid varint, i64, len, i32
        let mut buf = Vec::new();
        encode_varint(42, &mut buf);
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        encode_varint(3, &mut buf);
        buf.extend_from_slice(b"abc");
        buf.extend_from_slice(&[9, 10, 11, 12]);

        let mut pos = 0;
        skip_field(&buf, &mut pos, WIRE_VARINT).unwrap();
        skip_field(&buf, &mut pos, WIRE_I64).unwrap();
        skip_field(&buf, &mut pos, WIRE_LEN).unwrap();
        skip_field(&buf, &mut pos, WIRE_I32).unwrap();
        assert_eq!(pos, buf.len());

        // Truncated i64 / i32 / fixed64 / len
        let mut pos = 0;
        assert_eq!(
            skip_field(&[1, 2, 3], &mut pos, WIRE_I64),
            Err(WireError::UnexpectedEof)
        );
        assert_eq!(
            skip_field(&[1, 2, 3], &mut pos, WIRE_I32),
            Err(WireError::UnexpectedEof)
        );
        assert_eq!(
            read_fixed64(&[1, 2, 3], &mut pos),
            Err(WireError::UnexpectedEof)
        );

        let mut bad_len = Vec::new();
        encode_varint(100, &mut bad_len);
        bad_len.extend_from_slice(b"short");
        let mut pos = 0;
        assert_eq!(
            read_len_delimited(&bad_len, &mut pos),
            Err(WireError::UnexpectedEof)
        );
    }

    #[test]
    fn wire_error_display_messages_are_non_empty() {
        let errs = [
            WireError::UnexpectedEof,
            WireError::VarintOverflow,
            WireError::InvalidFieldNumber,
            WireError::UnsupportedWireType(3),
            WireError::MaxDepthExceeded,
            WireError::LengthOverflow,
        ];
        for e in errs {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn scanner_extracts_fields_even_when_resource_and_scope_appear_after_spans() {
        // Build AnyValue(string_value = "payments")
        let mut any_svc = Vec::new();
        append_len_field(1, b"payments", &mut any_svc);
        // KeyValue("service.name", any_svc)
        let mut kv_svc = Vec::new();
        append_len_field(1, b"service.name", &mut kv_svc);
        append_len_field(2, &any_svc, &mut kv_svc);
        // KeyValue("other", ignored)
        let mut kv_other = Vec::new();
        append_len_field(1, b"env", &mut kv_other);
        // Resource
        let mut resource = Vec::new();
        append_len_field(1, &kv_other, &mut resource);
        append_len_field(1, &kv_svc, &mut resource);
        encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut resource);
        encode_varint(0, &mut resource);

        // Span with string-encoded http.status_code = "503" and Status ERROR (2)
        let mut any_http = Vec::new();
        append_len_field(1, b"503", &mut any_http);
        let mut kv_http = Vec::new();
        append_len_field(1, b"http.status_code", &mut kv_http);
        append_len_field(2, &any_http, &mut kv_http);

        // Status message: message="boom", code=2
        let mut status = Vec::new();
        append_len_field(2, b"boom", &mut status);
        encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut status);
        encode_varint(2, &mut status);

        let tid = [0xAAu8; 16];
        let sid = [0xBBu8; 8];
        let pid = [0xCCu8; 8];
        let mut span = Vec::new();
        append_len_field(1, &tid, &mut span);
        append_len_field(2, &sid, &mut span);
        append_len_field(4, &pid, &mut span);
        append_len_field(5, b"POST /charge", &mut span);
        encode_varint((6u64 << 3) | u64::from(WIRE_VARINT), &mut span);
        encode_varint(2, &mut span); // SERVER
        encode_varint((7u64 << 3) | u64::from(WIRE_I64), &mut span);
        span.extend_from_slice(&1_000_000_000u64.to_le_bytes());
        encode_varint((8u64 << 3) | u64::from(WIRE_I64), &mut span);
        span.extend_from_slice(&3_500_000_000u64.to_le_bytes());
        append_len_field(9, &kv_http, &mut span);
        append_len_field(15, &status, &mut span);

        // Invalid span (short trace_id)
        let mut bad_span = Vec::new();
        append_len_field(1, &[1, 2, 3], &mut bad_span);
        append_len_field(2, &sid, &mut bad_span);

        // ScopeSpans: place spans BEFORE InstrumentationScope (field 1) to test out-of-order fields!
        let mut scope = Vec::new();
        append_len_field(1, b"my-tracer", &mut scope);
        let mut scope_spans = Vec::new();
        append_len_field(2, &span, &mut scope_spans);
        append_len_field(2, &bad_span, &mut scope_spans);
        append_len_field(1, &scope, &mut scope_spans);

        // ResourceSpans: place scope_spans BEFORE resource!
        let mut rs = Vec::new();
        append_len_field(2, &scope_spans, &mut rs);
        append_len_field(1, &resource, &mut rs);

        let mut req = Vec::new();
        append_len_field(1, &rs, &mut req);

        let mut seen = Vec::new();
        let summary = scan_export_trace_request(&req, |view| seen.push(view)).unwrap();
        assert_eq!(summary.spans_scanned, 1);
        assert_eq!(summary.spans_invalid_ids, 1);
        assert_eq!(seen.len(), 1);
        let v = seen[0];
        assert_eq!(v.trace_id, tid);
        assert_eq!(v.span_id, sid);
        assert_eq!(v.parent_span_id, &pid);
        assert_eq!(v.service_name, b"payments");
        assert_eq!(v.span_name, b"POST /charge");
        assert_eq!(v.kind, 2);
        assert_eq!(v.start_time_unix_nano, 1_000_000_000);
        assert_eq!(v.end_time_unix_nano, 3_500_000_000);
        assert_eq!(v.status_code, STATUS_ERROR);
        assert_eq!(v.http_status_code, Some(503));
        assert_eq!(v.raw_resource, resource.as_slice());
        assert_eq!(v.raw_scope, scope.as_slice());
        assert_eq!(v.raw_span, span.as_slice());
    }

    #[test]
    fn http_status_parser_checks_valid_and_out_of_range_values() {
        assert_eq!(parse_ascii_http_code(b"200"), Some(200));
        assert_eq!(parse_ascii_http_code(b"503"), Some(503));
        assert_eq!(parse_ascii_http_code(b"99"), None);
        assert_eq!(parse_ascii_http_code(b"600"), None);
        assert_eq!(parse_ascii_http_code(b"50a"), None);
        assert_eq!(parse_ascii_http_code(b"099"), None);
    }

    #[test]
    fn max_depth_guard_rejects_deep_recursion() {
        assert_eq!(
            scan_resource_spans(&[], MAX_WIRE_DEPTH, &mut ScanStats::default(), &mut |_| {}),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_resource_service_name(&[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_scope_spans(
                &[],
                MAX_WIRE_DEPTH,
                &[],
                &[],
                &mut ScanStats::default(),
                &mut |_| {}
            ),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_span(&[], MAX_WIRE_DEPTH, &[], &[], &[]),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_status_code(&[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_kv_string_for_key(&[], b"k", MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_any_value_string(&[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_kv_http_status(&[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            scan_any_value_http_code(&[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
    }
}
