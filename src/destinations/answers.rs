//! What a destination says about the rows of a request that it answered with success.
//!
//! Elasticsearch, `OpenSearch`, Kinesis, `CloudWatch`, `BigQuery` and OTLP answer 200 even if they
//! did not take some of the rows, and say so only in the body of the answer.

use crate::destinations::DestinationKind;
use crate::destinations::http_sinks::{
    HttpFailureClass, aws_json_service, classify_http_failure_status,
};
use crate::sources::mini_json;
use crate::wire::{read_len_delimited, read_tag, read_varint, skip_field};
use http::StatusCode;

const MAX_REASON_CHARS: usize = 200;

/// The rows of an answered request that were not taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotTaken {
    /// Rows to send again, by their place in the request.
    pub again: Vec<usize>,
    /// Rows the destination will never take.
    pub refused: Vec<usize>,
    /// How many it refused without saying which.
    pub unnamed: usize,
    /// What it said about the first of them.
    pub reason: String,
    /// It has a data stream there, so these rows have to be sent as new documents.
    pub is_data_stream: bool,
}

impl NotTaken {
    pub fn count(&self) -> usize {
        self.again.len() + self.refused.len() + self.unnamed
    }

    /// All rows have to be sent again.
    pub(crate) fn all(rows: usize, reason: &str) -> Self {
        Self {
            again: (0..rows).collect(),
            reason: reason.to_owned(),
            ..Self::default()
        }
    }

    fn add(&mut self, row: usize, again: bool, reason: impl FnOnce() -> String) {
        if self.reason.is_empty() {
            self.reason = reason();
        }
        if again {
            self.again.push(row);
        } else {
            self.refused.push(row);
        }
    }

    /// The answer is about `seen` rows. If the request had another number, the places say nothing.
    fn for_rows(mut self, seen: usize, rows: usize) -> Self {
        if seen != rows {
            self.unnamed = self.count().min(rows);
            self.again.clear();
            self.refused.clear();
        }
        self
    }
}

/// Read the body of an answer with success to a request of `rows` rows.
pub(crate) fn not_taken(kind: DestinationKind, body: &[u8], rows: usize) -> NotTaken {
    match kind {
        DestinationKind::ElasticBulk | DestinationKind::Opensearch => bulk(body, rows),
        DestinationKind::Kinesis => put_records(body, "Records", rows),
        DestinationKind::Firehose => put_records(body, "RequestResponses", rows),
        DestinationKind::Sqs => sqs(body, rows),
        DestinationKind::CloudwatchLogs => cloudwatch(body, rows),
        DestinationKind::Bigquery => bigquery(body, rows),
        DestinationKind::OtlpHttp | DestinationKind::OtlpGrpc | DestinationKind::Databricks => {
            otlp(body, rows)
        }
        // (an error after the first bytes of the answer cannot change its status any more)
        DestinationKind::Clickhouse if body.starts_with(b"Code: ") => {
            NotTaken::all(rows, &short(&String::from_utf8_lossy(body)))
        }
        _ => NotTaken::default(),
    }
}

/// Whether the answers of `kind` say which rows were taken.
pub(crate) const fn names_rows(kind: DestinationKind) -> bool {
    matches!(
        kind,
        DestinationKind::ElasticBulk
            | DestinationKind::Opensearch
            | DestinationKind::Kinesis
            | DestinationKind::Firehose
            | DestinationKind::Sqs
            | DestinationKind::CloudwatchLogs
            | DestinationKind::Bigquery
    )
}

/// `{"errors":true,"items":[{"index":{"status":400,"error":{"type":"…","reason":"…"}}}]}`
fn bulk(body: &[u8], rows: usize) -> NotTaken {
    let (mut errors, mut items) = (true, &b"[]"[..]);
    let _ = mini_json::for_each_object_field(body, |key, value| match key {
        "errors" => errors = value != b"false",
        "items" => items = value,
        _ => {}
    });
    let (mut out, mut row) = (NotTaken::default(), 0);
    if !errors {
        return out;
    }
    let _ = mini_json::for_each_array_item(items, |item| {
        let _ = mini_json::for_each_object_field(item, |_action, result| {
            let (mut status, mut error) = (200, &b""[..]);
            let _ = mini_json::for_each_object_field(result, |key, value| match key {
                "status" => status = number(value).unwrap_or(200),
                "error" => error = value,
                _ => {}
            });
            // (409: it is already there)
            if status < 300 || status == 409 {
                return;
            }
            let class = u16::try_from(status)
                .ok()
                .and_then(|status| StatusCode::from_u16(status).ok())
                .map_or(HttpFailureClass::Retryable, classify_http_failure_status);
            // "only write ops with an op_type of create are allowed in data streams"
            let is_stream =
                status == 400 && memchr::memmem::find(error, b"op_type of create").is_some();
            out.is_data_stream |= is_stream;
            out.add(
                row,
                is_stream || class != HttpFailureClass::Permanent,
                || format!("status {status} {}", error_text(error, "type", "reason")),
            );
        });
        row += 1;
    });
    out.for_rows(row, rows)
}

/// `{"FailedRecordCount":1,"Records":[{"ErrorCode":"…","ErrorMessage":"…"}]}` of Kinesis, and the
/// same of Firehose, where the list has another `name`.
fn put_records(body: &[u8], name: &str, rows: usize) -> NotTaken {
    let (mut out, mut row) = (NotTaken::default(), 0);
    let _ = mini_json::for_each_object_field(body, |key, records| {
        if key != name {
            return;
        }
        let _ = mini_json::for_each_array_item(records, |record| {
            let mut failed = false;
            let _ = mini_json::for_each_object_field(record, |key, code| {
                failed |= key == "ErrorCode" && code != b"null";
            });
            if failed {
                out.add(row, true, || {
                    error_text(record, "ErrorCode", "ErrorMessage")
                });
            }
            row += 1;
        });
    });
    if row == 0 {
        return NotTaken::default();
    }
    out.for_rows(row, rows)
}

/// `{"Successful":[…],"Failed":[{"Id":"3","SenderFault":true,"Code":"…","Message":"…"}]}`
fn sqs(body: &[u8], rows: usize) -> NotTaken {
    let mut out = NotTaken::default();
    let _ = mini_json::for_each_object_field(body, |key, failed| {
        if key != "Failed" {
            return;
        }
        let _ = mini_json::for_each_array_item(failed, |entry| {
            let (mut row, mut our_fault, mut code) = (None, false, String::new());
            let _ = mini_json::for_each_object_field(entry, |key, value| match key {
                "Id" => row = mini_json::value_as_string(value).parse().ok(),
                "SenderFault" => our_fault = value == b"true",
                "Code" => code = mini_json::value_as_string(value),
                _ => {}
            });
            match row.filter(|row| *row < rows) {
                Some(row) => out.add(row, !our_fault || is_throttled(&code), || {
                    error_text(entry, "Code", "Message")
                }),
                None => out.unnamed += 1,
            }
        });
    });
    out
}

fn is_throttled(code: &str) -> bool {
    [
        "Throttl",
        "ThroughputExceeded",
        "LimitExceeded",
        "Unavailable",
    ]
    .iter()
    .any(|part| code.contains(part))
}

/// What to do after `status`. The JSON APIs of AWS answer 400 to nearly everything, also when they
/// only want the caller to slow down, and say what it was in the body:
/// `{"__type":"com.amazonaws.sqs#QueueDoesNotExist","message":"…"}`
pub(crate) fn class_of(
    kind: DestinationKind,
    status: StatusCode,
    body: Option<&[u8]>,
) -> HttpFailureClass {
    let class = classify_http_failure_status(status);
    if status != StatusCode::BAD_REQUEST || aws_json_service(kind).is_none() {
        return class;
    }
    let mut code = String::new();
    let _ = mini_json::for_each_object_field(body.unwrap_or_default(), |key, value| {
        if key == "__type" {
            code = mini_json::value_as_string(value);
        }
    });
    let has = |parts: &[&str]| parts.iter().any(|part| code.contains(part));
    if is_throttled(&code) {
        HttpFailureClass::Retryable
    } else if has(&["NotFound", "DoesNotExist", "NonExistent"]) {
        HttpFailureClass::NotFound
    } else if has(&[
        "AccessDenied",
        "UnrecognizedClient",
        "Expired",
        "Signature",
        "AuthenticationToken",
        "ClientToken",
        "OptInRequired",
        "NotAuthorized",
    ]) {
        HttpFailureClass::Auth
    } else {
        class
    }
}

/// `{"rejectedLogEventsInfo":{"tooOldLogEventEndIndex":2,"tooNewLogEventStartIndex":9}}`. The rows
/// of the request are in the order of their time.
fn cloudwatch(body: &[u8], rows: usize) -> NotTaken {
    let (mut old, mut expired, mut new) = (0, 0, rows);
    let _ = mini_json::for_each_object_field(body, |key, info| {
        if key != "rejectedLogEventsInfo" {
            return;
        }
        let _ = mini_json::for_each_object_field(info, |key, value| {
            let Some(at) = number(value) else {
                return;
            };
            match key {
                "tooOldLogEventEndIndex" => old = at.min(rows),
                "expiredLogEventEndIndex" => expired = at.min(rows),
                "tooNewLogEventStartIndex" => new = at.min(rows),
                _ => {}
            }
        });
    });
    let mut out = NotTaken::default();
    for row in 0..rows {
        if row < old.max(expired) {
            out.add(row, false, || "older than the log group keeps".to_owned());
        } else if row >= new {
            out.add(row, false, || {
                "more than two hours in the future".to_owned()
            });
        }
    }
    out
}

/// `{"insertErrors":[{"index":0,"errors":[{"reason":"invalid","message":"…"}]}]}`
fn bigquery(body: &[u8], rows: usize) -> NotTaken {
    let mut out = NotTaken::default();
    let _ = mini_json::for_each_object_field(body, |key, errors| {
        if key != "insertErrors" {
            return;
        }
        let _ = mini_json::for_each_array_item(errors, |row_errors| {
            let (mut row, mut list) = (None, &b"[]"[..]);
            let _ = mini_json::for_each_object_field(row_errors, |key, value| match key {
                "index" => row = number(value),
                "errors" => list = value,
                _ => {}
            });
            let Some(row) = row.filter(|row| *row < rows) else {
                return;
            };
            let (mut again, mut reason) = (true, String::new());
            let _ = mini_json::for_each_array_item(list, |error| {
                let mut code = String::new();
                let _ = mini_json::for_each_object_field(error, |key, value| {
                    if key == "reason" {
                        code = mini_json::value_as_string(value);
                    }
                });
                // (`stopped`: nothing is wrong with this row, only with another one)
                again &= matches!(
                    &code[..],
                    "stopped"
                        | "timeout"
                        | "backendError"
                        | "internalError"
                        | "rateLimitExceeded"
                        | "quotaExceeded"
                );
                if code != "stopped" && reason.is_empty() {
                    reason = error_text(error, "reason", "message");
                }
            });
            if out.reason.is_empty() {
                out.reason.clone_from(&reason);
            }
            if again {
                out.again.push(row);
            } else {
                out.refused.push(row);
            }
        });
    });
    out
}

/// `partial_success` is field 1 of the answer. It has the number of refused rows and a message, and
/// says that they must not be sent again.
fn otlp(body: &[u8], rows: usize) -> NotTaken {
    let (mut refused, mut message) = (0, String::new());
    if body.trim_ascii_start().starts_with(b"{") {
        let _ = mini_json::for_each_object_field(body, |key, partial| {
            if !matches!(key, "partialSuccess" | "partial_success") {
                return;
            }
            let _ = mini_json::for_each_object_field(partial, |key, value| {
                if key.starts_with("rejected") {
                    refused = number(value).unwrap_or(0);
                } else if matches!(key, "errorMessage" | "error_message") {
                    message = mini_json::value_as_string(value);
                }
            });
        });
    } else {
        for_each_field(body, |field, partial| {
            if let (1, Field::Bytes(partial)) = (field, partial) {
                for_each_field(partial, |field, value| match (field, value) {
                    (1, Field::Number(n)) => {
                        let signed = n.cast_signed();
                        refused = if signed > 0 {
                            usize::try_from(signed).unwrap_or(usize::MAX)
                        } else {
                            0
                        };
                    }
                    (2, Field::Bytes(text)) => {
                        message = String::from_utf8_lossy(text).into_owned();
                    }
                    _ => {}
                });
            }
        });
    }
    NotTaken {
        unnamed: refused.min(rows),
        reason: short(&message),
        ..NotTaken::default()
    }
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn for_each_field<'a>(message: &'a [u8], mut f: impl FnMut(u32, Field<'a>)) {
    let mut at = 0;
    while at < message.len() {
        let Ok((field, wire_type)) = read_tag(message, &mut at) else {
            return;
        };
        let read = match wire_type {
            0 => read_varint(message, &mut at).map(|n| f(field, Field::Number(n))),
            2 => read_len_delimited(message, &mut at).map(|b| f(field, Field::Bytes(b))),
            _ => skip_field(message, &mut at, wire_type),
        };
        if read.is_err() {
            return;
        }
    }
}

/// A number, also one that is written as text.
fn number(raw: &[u8]) -> Option<usize> {
    mini_json::value_text(raw).trim().parse().ok()
}

/// The two parts of an error, without the value of the log that Elasticsearch adds to it.
fn error_text(error: &[u8], code: &str, message: &str) -> String {
    let (mut what, mut why) = (String::new(), String::new());
    let _ = mini_json::for_each_object_field(error, |key, value| {
        if key == code {
            what = mini_json::value_as_string(value);
        } else if key == message {
            why = mini_json::value_as_string(value);
        }
    });
    let why = why.split("Preview of field").next().unwrap_or_default();
    short(&format!("{what} {why}"))
}

fn short(text: &str) -> String {
    text.trim().chars().take(MAX_REASON_CHARS).collect()
}

/// Why a server refused a request: the status and the start of its message, cleaned before it is
/// cut to length.
pub(crate) fn refusal(
    status: StatusCode,
    body: &[u8],
    clean: impl FnOnce(String) -> String,
) -> String {
    let body = body.trim_ascii_start();
    // Room for MAX_REASON_CHARS (up to four bytes each) plus a secret starting before the cut.
    let mut limit = body.len().min(4 * MAX_REASON_CHARS + 2048);
    if limit < body.len() {
        let floor = limit.saturating_sub(3);
        while limit > floor && (body[limit] & 0xC0) == 0x80 {
            limit -= 1;
        }
    }
    let text = String::from_utf8_lossy(&body[..limit]);
    let message = short(&clean(
        text.split_whitespace().collect::<Vec<_>>().join(" "),
    ));
    if message.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {message}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(kind: DestinationKind, body: &str, rows: usize) -> (Vec<usize>, Vec<usize>, usize) {
        let NotTaken {
            again,
            refused,
            unnamed,
            ..
        } = not_taken(kind, body.as_bytes(), rows);
        (again, refused, unnamed)
    }

    #[test]
    fn a_refusal_carries_the_message_of_the_server() {
        let of = |body: &str| refusal(StatusCode::BAD_REQUEST, body.as_bytes(), |s| s);
        assert_eq!(of(""), "HTTP 400 Bad Request");
        assert_eq!(
            of("{\n  \"error\": \"no such index\"\n}\n"),
            r#"HTTP 400 Bad Request: { "error": "no such index" }"#
        );
        assert_eq!(of(&"é".repeat(5000)).chars().count(), 222);
        // Cleaning runs before cutting so a secret straddling MAX_REASON_CHARS is removed whole.
        let secret = "S".repeat(100);
        let long = format!("{} {secret} tail", "a".repeat(160));
        let cleaned = refusal(StatusCode::BAD_REQUEST, long.as_bytes(), |s| {
            s.replace(&secret, "***")
        });
        assert!(!cleaned.contains("SSSS"), "{cleaned}");
        assert!(cleaned.contains("***"), "{cleaned}");
    }

    #[test]
    fn a_400_of_aws_is_read_by_its_type() {
        use HttpFailureClass::{Auth, NotFound, Permanent, Retryable};
        let of = |kind, code: &str| {
            let body = format!(r#"{{"__type":"{code}","message":"m"}}"#);
            class_of(kind, StatusCode::BAD_REQUEST, Some(body.as_bytes()))
        };
        for (code, class) in [
            ("ThrottlingException", Retryable),
            ("com.amazonaws.sqs#RequestThrottled", Retryable),
            ("ProvisionedThroughputExceededException", Retryable),
            ("LimitExceededException", Retryable),
            ("com.amazonaws.sqs#QueueDoesNotExist", NotFound),
            ("ResourceNotFoundException", NotFound),
            ("ExpiredTokenException", Auth),
            ("UnrecognizedClientException", Auth),
            ("InvalidSignatureException", Auth),
            ("AccessDeniedException", Auth),
            ("InvalidArgumentException", Permanent),
            ("", Permanent),
        ] {
            assert_eq!(of(DestinationKind::Sqs, code), class, "{code}");
            assert_eq!(of(DestinationKind::Webhook, code), Permanent, "{code}");
        }
        let cut_off = class_of(DestinationKind::Kinesis, StatusCode::BAD_REQUEST, None);
        assert_eq!(cut_off, Permanent);
        let busy = class_of(
            DestinationKind::Firehose,
            StatusCode::SERVICE_UNAVAILABLE,
            Some(b"{}"),
        );
        assert_eq!(busy, Retryable);
    }

    #[test]
    fn sqs_names_the_messages_it_did_not_take() {
        let body = r#"{"Successful":[{"Id":"1","MessageId":"m"}],"Failed":[
            {"Id":"0","SenderFault":true,"Code":"InvalidMessageContents","Message":"bad"},
            {"Id":"2","SenderFault":false,"Code":"InternalError"},
            {"Id":"3","SenderFault":true,"Code":"RequestThrottled"}]}"#;
        let kind = DestinationKind::Sqs;
        assert_eq!(read(kind, body, 4), (vec![2, 3], vec![0], 0));
        let answer = not_taken(kind, body.as_bytes(), 4);
        assert_eq!(answer.reason, "InvalidMessageContents bad");
        assert_eq!(read(kind, body, 2), (vec![], vec![0], 2));
        let all_taken = r#"{"Successful":[{"Id":"0"}]}"#;
        assert_eq!(read(kind, all_taken, 1), (vec![], vec![], 0));
    }

    #[test]
    fn bulk_answers_name_the_rows_that_were_not_taken() {
        let body = r#"{"took":3,"errors":true,"items":[
            {"index":{"_index":"a","status":201}},
            {"index":{"status":400,"error":{"type":"document_parsing_exception",
                "reason":"failed to parse field [n]. Preview of field's value: 'secret'"}}},
            {"index":{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"x"}}},
            {"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}},
            {"index":{"status":503}}]}"#;
        for kind in [DestinationKind::ElasticBulk, DestinationKind::Opensearch] {
            assert_eq!(read(kind, body, 5), (vec![2, 4], vec![1], 0));
            assert_eq!(read(kind, body, 9), (vec![], vec![], 3));
        }
        let answer = not_taken(DestinationKind::ElasticBulk, body.as_bytes(), 5);
        assert_eq!(
            answer.reason,
            "status 400 document_parsing_exception failed to parse field [n]."
        );
        assert_eq!(answer.count(), 3);

        for taken in [
            r#"{"took":3,"errors":false,"items":[{"index":{"status":201}}]}"#,
            r#"{"errors":true}"#,
            "",
            "ok",
        ] {
            assert_eq!(
                not_taken(DestinationKind::ElasticBulk, taken.as_bytes(), 1).count(),
                0
            );
        }
    }

    #[test]
    fn a_data_stream_wants_the_rows_again_as_new_documents() {
        let refusal = r#"{"index":{"_index":"logs-shop-prod","status":400,"error":{"type":"illegal_argument_exception","reason":"only write ops with an op_type of create are allowed in data streams"}}}"#;
        let wrong = r#"{"index":{"status":400,"error":{"type":"document_parsing_exception","reason":"no date"}}}"#;
        let body = format!(r#"{{"errors":true,"items":[{refusal},{wrong}]}}"#);
        let answer = not_taken(DestinationKind::ElasticBulk, body.as_bytes(), 2);
        assert!(answer.is_data_stream);
        assert_eq!((answer.again, answer.refused), (vec![0], vec![1]));
        let body = format!(r#"{{"errors":true,"items":[{wrong}]}}"#);
        assert!(!not_taken(DestinationKind::Opensearch, body.as_bytes(), 1).is_data_stream);
    }

    #[test]
    fn kinesis_answers_name_the_records_to_send_again() {
        let body = r#"{"FailedRecordCount":1,"Records":[
            {"SequenceNumber":"1","ShardId":"s","ErrorCode":null},
            {"ErrorCode":"ProvisionedThroughputExceededException","ErrorMessage":"Rate exceeded"}]}"#;
        assert_eq!(
            read(DestinationKind::Kinesis, body, 2),
            (vec![1], vec![], 0)
        );
        assert_eq!(
            not_taken(DestinationKind::Kinesis, body.as_bytes(), 2).reason,
            "ProvisionedThroughputExceededException Rate exceeded"
        );
        assert_eq!(read(DestinationKind::Kinesis, "{}", 2), (vec![], vec![], 0));
        let body = body.replace("\"Records\"", "\"RequestResponses\"");
        assert_eq!(
            read(DestinationKind::Firehose, &body, 2),
            read(
                DestinationKind::Kinesis,
                &body.replace("RequestResponses", "Records"),
                2
            )
        );
    }

    #[test]
    fn cloudwatch_answers_name_the_events_outside_the_allowed_time() {
        let body = r#"{"nextSequenceToken":"1","rejectedLogEventsInfo":
            {"tooOldLogEventEndIndex":1,"expiredLogEventEndIndex":2,"tooNewLogEventStartIndex":4}}"#;
        let kind = DestinationKind::CloudwatchLogs;
        assert_eq!(read(kind, body, 5), (vec![], vec![0, 1, 4], 0));
        assert_eq!(
            read(kind, r#"{"nextSequenceToken":"1"}"#, 5),
            (vec![], vec![], 0)
        );
    }

    #[test]
    fn bigquery_answers_name_the_rows_with_an_error() {
        let body = r#"{"kind":"x","insertErrors":[
            {"index":0,"errors":[{"reason":"stopped","message":""}]},
            {"index":2,"errors":[{"reason":"invalid","message":"no such field: a."}]}]}"#;
        let answer = not_taken(DestinationKind::Bigquery, body.as_bytes(), 3);
        assert_eq!((answer.again, answer.refused), (vec![0], vec![2]));
        assert_eq!(answer.reason, "invalid no such field: a.");
    }

    #[test]
    fn otlp_answers_have_the_number_of_refused_logs() {
        let partial = b"\x0a\x07\x08\x03\x12\x03bad";
        let answer = not_taken(DestinationKind::OtlpHttp, partial, 10);
        assert_eq!((answer.unnamed, &answer.reason[..]), (3, "bad"));
        assert_eq!(
            not_taken(DestinationKind::Databricks, partial, 10).unnamed,
            3
        );
        // Negative int64 varint (-1) is ignored instead of underflowing or rejecting rows.
        let neg = b"\x0a\x0b\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01";
        assert_eq!(not_taken(DestinationKind::OtlpHttp, neg, 10).count(), 0);
        let json = r#"  {"partialSuccess":{"rejectedLogRecords":"12","errorMessage":"bad"}}"#;
        assert_eq!(
            read(DestinationKind::OtlpGrpc, json, 10),
            (vec![], vec![], 10)
        );
        let spans_json = r#"{"partialSuccess":{"rejectedSpans":2,"errorMessage":"bad span"}}"#;
        assert_eq!(
            read(DestinationKind::Databricks, spans_json, 5),
            (vec![], vec![], 2)
        );
        let pts_json = r#"{"partial_success":{"rejected_data_points":4,"error_message":"bad pt"}}"#;
        assert_eq!(
            read(DestinationKind::OtlpHttp, pts_json, 5),
            (vec![], vec![], 4)
        );
        for taken in [&b""[..], b"\x0a\x00", b"{}", b"\xff\xff"] {
            assert_eq!(not_taken(DestinationKind::OtlpHttp, taken, 10).count(), 0);
        }
    }

    #[test]
    fn clickhouse_can_fail_after_it_answered_200() {
        let kind = DestinationKind::Clickhouse;
        let body = "Code: 241. DB::Exception: Memory limit exceeded";
        assert_eq!(read(kind, body, 2), (vec![0, 1], vec![], 0));
        assert_eq!(read(kind, "", 2), (vec![], vec![], 0));
    }
}
