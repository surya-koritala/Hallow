//! What Filebeat, Logstash and other clients of Elasticsearch need to send their logs here: answers
//! to their questions about the server, and one answer for each document of a `_bulk` request.

use super::records::{Around, Records};
use super::{OtlpLogBatchEncoder, mini_json};
use crate::direct_path::push_json_bytes_lossy;
use bytes::Bytes;

/// The version to be when the client does not say its own.
const VERSION: &str = "8.19.0";

/// What the server of a client like `user_agent` answers at `path`, if it is about the server
/// itself. All that the client wants to set up is there already.
pub(super) fn answer(path: &str, user_agent: &str, is_question: bool) -> Option<String> {
    if path == "/" && is_question {
        // (Filebeat refuses a server that is older than itself)
        let version = version_of(user_agent).unwrap_or(VERSION);
        return Some(format!(
            r#"{{"name":"hallow","cluster_name":"hallow","cluster_uuid":"hallow","version":{{"number":"{version}","build_flavor":"default","build_type":"docker","lucene_version":"9.12.0","minimum_wire_compatibility_version":"7.17.0","minimum_index_compatibility_version":"7.0.0"}},"tagline":"You Know, for Search"}}"#
        ));
    }
    let text = match path.split('/').nth(1)? {
        "_license" => {
            r#"{"license":{"uid":"hallow","type":"basic","status":"active","expiry_date_in_millis":4000000000000}}"#
        }
        "_xpack" => {
            r#"{"license":{"uid":"hallow","type":"basic","mode":"basic","status":"active"},"features":{"ilm":{"available":true,"enabled":true}}}"#
        }
        "_cluster" => r#"{"cluster_name":"hallow","status":"green","timed_out":false}"#,
        "_ilm"
        | "_index_template"
        | "_component_template"
        | "_template"
        | "_ingest"
        | "_nodes"
        | "_data_stream"
        | "_alias"
        | "_logstash" => {
            if is_question {
                "{}"
            } else {
                r#"{"acknowledged":true}"#
            }
        }
        _ => return None,
    };
    Some(text.to_owned())
}

/// The version of an Elastic program that calls itself `Elastic-filebeat/9.2.1 (linux; …)`.
fn version_of(user_agent: &str) -> Option<&str> {
    let (_, rest) = user_agent
        .starts_with("Elastic")
        .then(|| user_agent.split_once('/'))??;
    let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.');
    let version = &rest[..end.unwrap_or(rest.len())];
    (version.split('.').count() == 3 && version.len() < 16).then_some(version)
}

/// The logs of a `_bulk` request.
#[derive(Debug, Default)]
pub struct ElasticBulk {
    /// In OTLP, with their number. There are none if all that was asked for was to delete some.
    pub logs: Option<(Bytes, usize)>,
    /// What to answer.
    pub answer: String,
}

/// Decode the lines of an Elasticsearch or `OpenSearch` `_bulk` request, which are pairs of an
/// action and a document.
pub fn decode_elastic_bulk(
    body: &[u8],
    default_index: &str,
    default_service: &str,
) -> Option<ElasticBulk> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.elastic_bulk");
    let mut records = Records::default();
    let mut lines = body
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty());
    let mut answer = br#"{"took":1,"errors":false,"items":["#.to_vec();
    let mut index = String::new();
    let mut count = 0;
    while let Some(line) = lines.next() {
        let mut action = "";
        default_index.clone_into(&mut index);
        let is_object = mini_json::for_each_object_field(line, |name, meta| {
            action = match name {
                "index" => "index",
                "create" => "create",
                "update" => "update",
                "delete" => "delete",
                _ => "",
            };
            let _ = mini_json::for_each_object_field(meta, |name, value| {
                if name == "_index" {
                    index = mini_json::value_as_string(value);
                }
            });
        });
        if !is_object || action.is_empty() {
            return None;
        }
        if action != "delete" {
            let mut document = lines.next()?;
            if action == "update" {
                let _ = mini_json::for_each_object_field(document, |name, value| {
                    if name == "doc" {
                        document = value;
                    }
                });
            }
            let attributes = [(&b"es.index"[..], index.as_bytes())];
            let around = Around {
                service: match service_of_index(&index) {
                    "" => default_service,
                    service => service,
                },
                attributes: &attributes[usize::from(index.is_empty())..],
                ..Around::default()
            };
            records.push_json(&mut enc, document, &around);
        }
        if count > 0 {
            answer.push(b',');
        }
        count += 1;
        answer.extend_from_slice(b"{\"");
        answer.extend_from_slice(action.as_bytes());
        answer.extend_from_slice(b"\":{\"_index\":");
        push_json_bytes_lossy(&mut answer, index.as_bytes());
        answer.extend_from_slice(match action {
            "index" | "create" => b",\"status\":201}}",
            _ => b",\"status\":200}}",
        });
    }
    if count == 0 {
        return None;
    }
    answer.extend_from_slice(b"]}");
    Some(ElasticBulk {
        logs: enc.finish(),
        answer: String::from_utf8(answer).ok()?,
    })
}

/// The service that an index is for: its name without the day or the version at its end, as in
/// `shop-2026.12.29` and `filebeat-9.2.1`.
pub(crate) fn service_of_index(index: &str) -> &str {
    let is_number = |b: u8| b.is_ascii_digit() || b == b'.' || b == b'-';
    let Some(end) = index
        .bytes()
        .rposition(|b| !is_number(b))
        .map(|last| last + 1)
    else {
        return index;
    };
    let number = &index[end..];
    let is_day_or_version = number.starts_with(['-', '.'])
        && (number.len() > 6 || number[1..].matches(['.', '-']).count() > 1);
    if is_day_or_version {
        &index[..end]
    } else {
        index
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_server_is_as_new_as_its_client() {
        let version = |user_agent: &str| {
            let text = answer("/", user_agent, true).unwrap();
            let at = text.split_once(r#""number":""#).unwrap().1;
            at.split_once('"').unwrap().0.to_owned()
        };
        assert_eq!(version("Elastic-filebeat/9.2.1 (linux; amd64; x)"), "9.2.1");
        assert_eq!(version("Elastic-filebeat/9.2 (linux)"), VERSION);
        assert_eq!(version("Vector/0.50.0"), VERSION);
        assert_eq!(version(""), VERSION);
        for path in [
            "/_license",
            "/_ilm/policy/x",
            "/_index_template/filebeat-9.2.1",
        ] {
            assert!(answer(path, "", true).is_some(), "{path}");
        }
        assert!(answer("/_template/x", "", false).unwrap().contains("true"));
        assert!(answer("/webhook", "", true).is_none());
    }

    #[test]
    fn an_index_names_its_service() {
        for (index, service) in [
            ("shop-2026.12.29", "shop"),
            ("shop-2026-12-29", "shop"),
            ("shop-20261229", "shop"),
            ("shop-2026.12", "shop"),
            ("filebeat-9.2.1", "filebeat"),
            (".ds-shop-9.2.1-2026.12.29", ".ds-shop"),
            ("team-7", "team-7"),
            ("s3", "s3"),
            ("logs-app", "logs-app"),
            ("2026.12.29", "2026.12.29"),
            ("", ""),
        ] {
            assert_eq!(service_of_index(index), service, "{index}");
        }
    }

    #[test]
    fn each_document_has_its_answer() {
        let sent = decode_elastic_bulk(
            b"{\"create\":{\"_index\":\"a\"}}\n{\"message\":\"one\"}\r\n\n{\"delete\":{\"_index\":\"b\",\"_id\":\"9\"}}\n{\"update\":{}}\n{\"doc\":{\"message\":\"two\"}}\n",
            "usual",
            "d",
        )
        .unwrap();
        assert_eq!(sent.logs.unwrap().1, 2);
        assert_eq!(
            sent.answer,
            r#"{"took":1,"errors":false,"items":[{"create":{"_index":"a","status":201}},{"delete":{"_index":"b","status":200}},{"update":{"_index":"usual","status":200}}]}"#
        );
        let only_delete = decode_elastic_bulk(b"{\"delete\":{\"_id\":\"9\"}}", "x", "d").unwrap();
        assert!(only_delete.logs.is_none());
        for bad in [&b"bad"[..], b"", b"{\"index\":{}}", b"{\"other\":{}}\n{}"] {
            assert!(decode_elastic_bulk(bad, "", "d").is_none());
        }
    }
}
