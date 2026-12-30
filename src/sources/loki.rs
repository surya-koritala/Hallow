//! Logs in the form of Loki, as Promtail, Grafana Alloy and others send them.

use super::wire_protocols::snappy_decompress;
use super::{OtlpLogBatchEncoder, mini_json, severity_text_to_otlp};
use crate::wire::{WireError, read_len_delimited, read_tag, read_varint, skip_field};
use bytes::Bytes;

type Pairs = Vec<(String, String)>;

/// The logs with the same labels.
struct Stream {
    labels: Pairs,
    service: String,
    level: String,
}

impl Stream {
    fn new(labels: Pairs, default_service: &str) -> Self {
        let first_of = |names: &[&str]| {
            let mut values = names.iter().filter_map(|name| value_of(&labels, name));
            values.next().map(str::to_owned)
        };
        let service = first_of(&["service_name", "service", "app", "container", "job"]);
        Self {
            service: service.unwrap_or_else(|| default_service.to_owned()),
            level: first_of(&["level", "detected_level", "severity"]).unwrap_or_default(),
            labels,
        }
    }

    fn push(&self, enc: &mut OtlpLogBatchEncoder, time_ns: u64, line: &str, more: &Pairs) {
        let level = ["level", "detected_level", "severity", "severity_text"]
            .iter()
            .find_map(|name| value_of(more, name))
            .unwrap_or(&self.level);
        let (number, level) = match level {
            "" => (9, "INFO"),
            level => (severity_text_to_otlp(level), level),
        };
        let fields: Vec<(&[u8], &[u8])> = self
            .labels
            .iter()
            .chain(more)
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect();
        let service = self.service.as_bytes();
        enc.push_record(
            service,
            time_ns,
            number,
            level.as_bytes(),
            line.as_bytes(),
            &fields,
        );
    }
}

fn value_of<'p>(pairs: &'p Pairs, name: &str) -> Option<&'p str> {
    let mut pairs = pairs.iter();
    pairs
        .find(|(n, value)| n == name && !value.is_empty())
        .map(|(_, value)| value.as_str())
}

/// Decode the JSON that goes to `/loki/api/v1/push`.
pub fn decode_loki_push(body: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.loki");
    let mut is_good = true;
    let is_object = mini_json::for_each_object_field(body, |name, streams| {
        if name != "streams" {
            return;
        }
        is_good &= mini_json::for_each_array_item(streams, |stream| {
            let mut labels = Pairs::new();
            let mut values = &b"[]"[..];
            is_good &= mini_json::for_each_object_field(stream, |name, value| match name {
                "stream" => labels = json_pairs(value),
                "values" => values = value,
                _ => {}
            });
            let stream = Stream::new(labels, default_service);
            let _ = mini_json::for_each_array_item(values, |entry| {
                let mut cells = [&b""[..]; 3];
                let mut at = 0;
                let _ = mini_json::for_each_array_item(entry, |cell| {
                    if let Some(place) = cells.get_mut(at) {
                        *place = cell;
                    }
                    at += 1;
                });
                if at >= 2 {
                    let time = mini_json::value_text(cells[0]).parse().unwrap_or(0);
                    let line = mini_json::value_text(cells[1]);
                    stream.push(&mut enc, time, &line, &json_pairs(cells[2]));
                }
            });
        });
    });
    if !is_object || !is_good {
        return None;
    }
    enc.finish()
}

fn json_pairs(object: &[u8]) -> Pairs {
    let mut pairs = Pairs::new();
    let _ = mini_json::for_each_object_field(object, |name, value| {
        pairs.push((name.to_owned(), mini_json::value_as_string(value)));
    });
    pairs
}

/// Decode the Protobuf that goes to `/loki/api/v1/push`, in Snappy, which most agents send.
pub fn decode_loki_protobuf(
    body: &[u8],
    max_bytes: usize,
    default_service: &str,
) -> Option<(Bytes, usize)> {
    let request = snappy_decompress(body, max_bytes).ok()?;
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.loki");
    for_each_part(&request, |field, stream| {
        if field != 1 {
            return Ok(());
        }
        let mut labels = Pairs::new();
        for_each_part(stream, |field, part| {
            if field == 1 {
                labels = label_pairs(part);
            }
            Ok(())
        })?;
        let stream_of = Stream::new(labels, default_service);
        for_each_part(stream, |field, entry| {
            if field == 2 {
                push_entry(&mut enc, &stream_of, entry)?;
            }
            Ok(())
        })
    })
    .ok()?;
    enc.finish()
}

fn push_entry(
    enc: &mut OtlpLogBatchEncoder,
    stream: &Stream,
    entry: &[u8],
) -> Result<(), WireError> {
    let mut time_ns = 0;
    let mut line = &b""[..];
    let mut more = Pairs::new();
    for_each_part(entry, |field, part| {
        match field {
            1 => time_ns = read_time(part)?,
            2 => line = part,
            3 => {
                let mut pair = [String::new(), String::new()];
                for_each_part(part, |field, text| {
                    if let Some(place) = pair.get_mut(field as usize - 1) {
                        *place = String::from_utf8_lossy(text).into_owned();
                    }
                    Ok(())
                })?;
                more.push(pair.into());
            }
            _ => {}
        }
        Ok(())
    })?;
    stream.push(enc, time_ns, &String::from_utf8_lossy(line), &more);
    Ok(())
}

/// Call `f` with the number and the bytes of each field that has a length.
fn for_each_part<'m>(
    message: &'m [u8],
    mut f: impl FnMut(u32, &'m [u8]) -> Result<(), WireError>,
) -> Result<(), WireError> {
    let mut at = 0;
    while at < message.len() {
        match read_tag(message, &mut at)? {
            (field, 2) => f(field, read_len_delimited(message, &mut at)?)?,
            (_, wire_type) => skip_field(message, &mut at, wire_type)?,
        }
    }
    Ok(())
}

/// The nanoseconds of a `google.protobuf.Timestamp`.
fn read_time(message: &[u8]) -> Result<u64, WireError> {
    let (mut at, mut time) = (0, 0u64);
    while at < message.len() {
        match read_tag(message, &mut at)? {
            (1, 0) => {
                let seconds = read_varint(message, &mut at)?;
                time = time.saturating_add(seconds.saturating_mul(1_000_000_000));
            }
            (2, 0) => time = time.saturating_add(read_varint(message, &mut at)?),
            (_, wire_type) => skip_field(message, &mut at, wire_type)?,
        }
    }
    Ok(time)
}

/// The labels in `{app="shop", level="info"}`.
fn label_pairs(text: &[u8]) -> Pairs {
    let mut pairs = Pairs::new();
    let mut at = 0;
    while let Some(len) = memchr::memchr(b'=', &text[at..]) {
        let is_around = |c: char| c == '{' || c == ',' || c.is_ascii_whitespace();
        let name = String::from_utf8_lossy(&text[at..at + len]);
        let name = name.trim_matches(is_around).to_owned();
        at += len + 1;
        let Some(value) = mini_json::parse_string(text, &mut at) else {
            break;
        };
        pairs.push((name, value));
    }
    pairs
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::destinations::snappy_compress;
    use crate::sources::records::seen;
    use crate::wire::{append_len_field, encode_varint};

    #[test]
    fn labels_and_metadata_are_fields() {
        let sent = decode_loki_push(
            br#"{"streams":[{"stream":{"job":"x","app":"shop","level":"warn"},"values":[["1700000000000000000","one"],["1700000000000000001","two",{"level":"error","trace":"t1"}],["3"]]}]}"#,
            "d",
        );
        let want = [
            r#"shop warn one @1700000000000000000 | job="x" app="shop" level="warn""#,
            r#"shop error two @1700000000000000001 | job="x" app="shop" level="warn" level="error" trace="t1""#,
        ];
        assert_eq!(seen(&sent.unwrap().0), want);

        let mut time = vec![1 << 3];
        encode_varint(1_700_000_000, &mut time);
        time.extend_from_slice(&[2 << 3, 5]);
        let mut pair = Vec::new();
        append_len_field(1, b"trace", &mut pair);
        append_len_field(2, b"t2", &mut pair);
        let mut entry = Vec::new();
        append_len_field(1, &time, &mut entry);
        append_len_field(2, b"three", &mut entry);
        append_len_field(3, &pair, &mut entry);
        let mut stream = Vec::new();
        append_len_field(
            1,
            br#"{container="web", path="a\"b=c,d", empty=""}"#,
            &mut stream,
        );
        append_len_field(2, &entry, &mut stream);
        stream.extend_from_slice(&[3 << 3, 9]);
        let mut request = Vec::new();
        append_len_field(1, &stream, &mut request);
        let sent = decode_loki_protobuf(&snappy_compress(&request), 1024, "d");
        let want = [
            r#"web INFO three @1700000000000000005 | container="web" path="a\"b=c,d" empty="" trace="t2""#,
        ];
        assert_eq!(seen(&sent.unwrap().0), want);
    }

    #[test]
    fn broken_requests_are_refused() {
        for bad in [
            &b"bad"[..],
            b"{}",
            br#"{"streams":7}"#,
            br#"{"streams":[7]}"#,
        ] {
            assert!(decode_loki_push(bad, "d").is_none());
        }
        assert!(decode_loki_protobuf(b"bad", 1024, "d").is_none());
        assert!(decode_loki_protobuf(&snappy_compress(b"\x0a\x7f"), 1024, "d").is_none());
        let request = snappy_compress(&[0; 64]);
        assert!(decode_loki_protobuf(&request, 32, "d").is_none());
    }
}
