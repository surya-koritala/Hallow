//! Which type a log may be of, going by text that only some types have.

use super::gate::{Gate, MIN_TEXT};
use super::kind::LogType;
use crate::logs::mix64;
use aho_corasick::AhoCorasick;
use std::collections::{BTreeMap, HashSet};

/// How many types one log is tried with at most.
const MAX_FOUND: usize = 24;

/// How many of the strongest texts hit in a log are kept per type.
pub(super) const MAX_HITS: usize = 6;

/// A piece of text that logs of some types have.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct Text {
    itself: String,
    /// How much it says about the type. 0 when many types have it.
    weight: u32,
    /// Only one type has it.
    unique: bool,
    /// Enough on its own, like `haproxy[`.
    strong: bool,
    /// The name of a JSON field that no other type would have.
    json_key: bool,
    quoted: bool,
    /// The name of a program, like `haproxy[` or `postfix/`, which a log starts with. Anywhere else
    /// it may be a folder.
    program: bool,
    types: Vec<usize>,
}

/// What the text of a log says for one type.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Found {
    pub(super) type_idx: usize,
    /// How many texts of the type the log has.
    pub(super) texts: u32,
    /// All of it, with text that many types have.
    any: u32,
    /// Text that few types have.
    pub(super) specific: u32,
    pub(super) specific_hits: u32,
    /// Text that only this type has.
    pub(super) unique: u32,
    pub(super) unique_hits: u32,
    pub(super) strong: bool,
    pub(super) json_key: bool,
    /// The weight and number of the text that says most.
    pub(super) marker: Option<(u32, usize)>,
    /// Strongest texts hit as `(weight, text number)`, highest weight first.
    hits: [(u32, u32); MAX_HITS],
    hits_len: u8,
}

/// Buffers that one worker uses again for each log.
#[derive(Debug, Default)]
pub(super) struct Scratch {
    round: u32,
    /// The round in which a text was last seen.
    texts: Vec<u32>,
    /// The round in which a type was last seen, and its place in `found`.
    types: Vec<(u32, usize)>,
    pub(super) found: Vec<Found>,
    /// The same for logs that have the same texts.
    pub(super) all_texts: u64,
    /// For [`Detector::may_find`]: the round, that in which a text was last seen, and for each type
    /// that in which it was last seen with how many texts.
    first: u32,
    first_texts: Vec<u32>,
    first_types: Vec<(u32, u32)>,
}

#[derive(Debug, Default)]
pub(super) struct Detector {
    finder: Option<AhoCorasick>,
    /// For the texts with a weight that a log without JSON may have, and for all of them. `None`
    /// when it has to stay open.
    gates: [Option<Gate>; 2],
    /// The numbers of the texts of the second gate.
    in_gate: Vec<usize>,
    texts: Vec<Text>,
}

impl Detector {
    /// `texts` has the number of a type with each text, and `is_json` tells which types only have
    /// logs that are JSON.
    pub(super) fn new<'a>(
        texts: impl Iterator<Item = (usize, &'a str)>,
        is_json: impl Fn(usize) -> bool,
    ) -> Result<Self, String> {
        let mut types_of: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (type_idx, text) in texts {
            let text = text.trim();
            if text.len() < 3 {
                continue;
            }
            let types = types_of.entry(text).or_default();
            if !types.contains(&type_idx) {
                types.push(type_idx);
            }
        }
        if types_of.is_empty() {
            return Ok(Self::default());
        }
        let finder = AhoCorasick::new(types_of.keys())
            .map_err(|e| format!("cannot search for the texts of all log types: {e}"))?;
        let names: HashSet<&str> = types_of.keys().copied().collect();
        let is_program = |text: &str| {
            let name = text.strip_suffix(['[', '/']);
            name.is_some_and(|name| {
                names.contains(&*format!("{name}[")) && names.contains(&*format!("{name}/"))
            })
        };
        let texts: Vec<_> = types_of
            .into_iter()
            .map(|(text, types)| {
                let length = u32::try_from(text.len().min(24)).unwrap_or(24);
                let weight = match types.len() {
                    _ if text.len() < MIN_TEXT || is_generic_detect_literal(text) => 0,
                    1 => length * 40,
                    2 => length * 8,
                    3 => length * 3,
                    4 | 5 => length,
                    _ => 0,
                };
                let unique = weight > 0 && types.len() == 1;
                Text {
                    itself: text.to_owned(),
                    weight,
                    unique,
                    strong: unique && is_strong_compound_literal(text),
                    json_key: unique && is_compound_json_key_literal(text),
                    quoted: text.starts_with('"'),
                    program: is_program(text),
                    types,
                }
            })
            .collect();
        let gate = |with_json: bool| {
            let is_wanted = |text: &&Text| {
                text.weight > 0 && (with_json || !text.types.iter().all(|kind| is_json(*kind)))
            };
            let texts = texts.iter().filter(is_wanted);
            Gate::new(texts.map(|text| text.itself.as_str()))
        };
        let weighty = texts.iter().enumerate().filter(|(_, text)| text.weight > 0);
        Ok(Self {
            finder: Some(finder),
            gates: [gate(false), gate(true)],
            in_gate: weighty.map(|(number, _)| number).collect(),
            texts,
        })
    }

    pub(super) fn text(&self, number: usize) -> Option<&str> {
        self.texts.get(number).map(|text| text.itself.as_str())
    }

    pub(super) fn is_unique(&self, number: usize) -> bool {
        self.texts.get(number).is_some_and(|text| text.unique)
    }

    /// Whether a log may have as much text that few types have as it takes. A type is never found
    /// without.
    pub(super) fn may_find(&self, log: &[u8], scratch: &mut Scratch) -> bool {
        // (some characters that are not ASCII are spaces too)
        let start = log.iter().find(|b| !matches!(b, b'\t'..=b'\r' | b' '));
        let may_be_json = start.is_some_and(|b| *b == b'{' || !b.is_ascii());
        let Some(gate) = &self.gates[usize::from(may_be_json)] else {
            return true;
        };
        if start != Some(&b'{') {
            return gate.is_open(log);
        }
        // Many programs have a field like those of others, so one is seldom enough, see
        // `Found::has_enough`.
        if scratch.first_texts.len() != self.texts.len() || scratch.first == u32::MAX {
            scratch.first = 0;
            scratch.first_texts = vec![0; self.texts.len()];
            scratch.first_types.clear();
        }
        scratch.first += 1;
        let round = scratch.first;
        gate.finds(log, |number| {
            let number = self.in_gate[number];
            let text = &self.texts[number];
            if std::mem::replace(&mut scratch.first_texts[number], round) == round {
                return false;
            }
            text.strong
                || text.json_key
                || text.types.iter().any(|&type_idx| {
                    if scratch.first_types.len() <= type_idx {
                        scratch.first_types.resize(type_idx + 1, (0, 0));
                    }
                    let (seen, hits) = &mut scratch.first_types[type_idx];
                    *hits = if *seen == round { *hits + 1 } else { 1 };
                    *seen = round;
                    *hits >= 2
                })
        })
    }

    /// Puts the types that `log` may be of into `scratch.found`, the most likely first.
    pub(super) fn find(&self, log: &str, is_json: bool, types: &[LogType], scratch: &mut Scratch) {
        scratch.found.clear();
        scratch.all_texts = u64::from(is_json);
        let Some(finder) = &self.finder else {
            return;
        };
        if scratch.texts.len() != self.texts.len() || scratch.round == u32::MAX {
            scratch.round = 0;
            scratch.texts = vec![0; self.texts.len()];
            scratch.types = vec![(0, 0); types.len()];
        }
        scratch.round += 1;
        let round = scratch.round;
        for hit in finder.find_overlapping_iter(log) {
            let number = hit.pattern().as_usize();
            let text = &self.texts[number];
            // The name of a field inside of a text in the JSON, not one of the log.
            let before = log.as_bytes()[..hit.start()].last();
            if text.quoted && before == Some(&b'\\') {
                continue;
            }
            if text.program && before.is_some_and(|b| !matches!(b, b' ' | b'\t' | b'>')) {
                continue;
            }
            if std::mem::replace(&mut scratch.texts[number], round) == round {
                continue;
            }
            scratch.all_texts = scratch.all_texts.wrapping_add(mix64(number as u64 + 1));
            for &type_idx in &text.types {
                if !is_json && types[type_idx].json_hint {
                    continue;
                }
                let (seen, place) = &mut scratch.types[type_idx];
                if *seen != round {
                    (*seen, *place) = (round, scratch.found.len());
                    scratch.found.push(Found {
                        type_idx,
                        ..Found::default()
                    });
                }
                scratch.found[*place].add(text, number);
            }
        }
        scratch.found.sort_by(|a, b| {
            let of = |f: &Found| (f.unique, f.specific, f.any, types[f.type_idx].specificity);
            of(b).cmp(&of(a)).then(a.type_idx.cmp(&b.type_idx))
        });
        scratch.found.truncate(MAX_FOUND);
    }
}

impl Found {
    /// One of a type that no text in the log tells.
    pub(super) fn of(type_idx: usize) -> Self {
        Self {
            type_idx,
            ..Self::default()
        }
    }

    /// Whether a log with this text may be taken for one of the type, if its steps fit.
    pub(super) const fn has_enough(&self, is_json: bool, least: u32) -> bool {
        self.texts >= least
            && self.specific > 0
            && (!is_json || self.specific_hits >= 2 || self.strong || self.json_key)
    }

    fn add(&mut self, text: &Text, number: usize) {
        self.texts += 1;
        self.any = self.any.saturating_add(text.weight.max(1));
        if text.weight > 0 {
            self.specific = self.specific.saturating_add(text.weight);
            self.specific_hits += 1;
            if let Ok(id) = u32::try_from(number) {
                self.record_hit(text.weight, id);
            }
        }
        if text.unique {
            self.unique = self.unique.saturating_add(text.weight);
            self.unique_hits += 1;
            self.strong |= text.strong;
            self.json_key |= text.json_key;
            if self.marker.is_none_or(|(weight, _)| text.weight > weight) {
                self.marker = Some((text.weight, number));
            }
        }
    }

    fn record_hit(&mut self, weight: u32, number: u32) {
        let len = usize::from(self.hits_len);
        if len == MAX_HITS && weight <= self.hits[MAX_HITS - 1].0 {
            return;
        }
        let mut pos = if len < MAX_HITS {
            self.hits_len += 1;
            len
        } else {
            MAX_HITS - 1
        };
        while pos > 0 && weight > self.hits[pos - 1].0 {
            self.hits[pos] = self.hits[pos - 1];
            pos -= 1;
        }
        self.hits[pos] = (weight, number);
    }

    /// Numbers for `Detector::text` of the strongest texts hit, highest weight first.
    pub(super) fn top_texts(&self) -> ([u32; MAX_HITS], u8) {
        let mut out = [0; MAX_HITS];
        let len = usize::from(self.hits_len);
        for (dst, &(_, number)) in out[..len].iter_mut().zip(&self.hits[..len]) {
            *dst = number;
        }
        (out, self.hits_len)
    }
}

fn is_strong_compound_literal(pat: &str) -> bool {
    // A single unique literal may stand on its own for catch-all/JSON types ONLY if it is a
    // distinctive program/source prefix (like `haproxy[`, `postfix/`) or a long structural
    // phrase/key (`>= 20` bytes with delimiters like `:`, `=`, `"`, `[`, `%`, ` `).
    if (pat.ends_with('[') || pat.ends_with('/')) && pat.len() >= 6 {
        return true;
    }
    let has_strong_delim = pat
        .bytes()
        .any(|b| matches!(b, b':' | b'=' | b'"' | b'[' | b'%' | b' ' | b'_'));
    pat.len() >= 20 && has_strong_delim
}

fn is_compound_json_key_literal(pat: &str) -> bool {
    if !(pat.starts_with('"') && pat.ends_with('"') && pat.len() >= 15) {
        return false;
    }
    let inner = &pat[1..pat.len() - 1];
    let has_sep = inner
        .bytes()
        .any(|b| matches!(b, b'_' | b'-' | b'.' | b'/'));
    let has_camel = inner.bytes().skip(1).any(|b| b.is_ascii_uppercase())
        && inner.bytes().any(|b| b.is_ascii_lowercase());
    has_sep || has_camel
}

#[allow(clippy::too_many_lines)]
fn is_generic_detect_literal(pat: &str) -> bool {
    // A bare single alphabetic English word without punctuation or internal camelCase
    // (e.g., `client`, `denied`, `because`, `connection`, `interface`, `login`, `start`)
    // must never serve as type-specific evidence on its own.
    if pat.bytes().all(|b| b.is_ascii_alphabetic()) {
        let has_internal_upper = pat.bytes().skip(1).any(|b| b.is_ascii_uppercase())
            && pat.bytes().any(|b| b.is_ascii_lowercase());
        if !has_internal_upper {
            return true;
        }
    }

    let trimmed = pat.trim_matches(|c| matches!(c, '"' | '\'' | '=' | ':' | '[' | ']'));
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "id" | "name"
            | "type"
            | "time"
            | "date"
            | "timestamp"
            | "@timestamp"
            | "message"
            | "msg"
            | "level"
            | "status"
            | "severity"
            | "service"
            | "service_name"
            | "source"
            | "host"
            | "hostname"
            | "env"
            | "tags"
            | "error"
            | "data"
            | "event"
            | "event_type"
            | "event_id"
            | "eventrecordid"
            | "eventid"
            | "eventdata"
            | "system"
            | "timecreated"
            | "systemtime"
            | "computer"
            | "keywords"
            | "execution"
            | "correlation"
            | "opcode"
            | "task"
            | "activityid"
            | "user"
            | "username"
            | "user_id"
            | "email"
            | "ip"
            | "ip_address"
            | "client_ip"
            | "remote_addr"
            | "port"
            | "url"
            | "path"
            | "method"
            | "http_method"
            | "code"
            | "status_code"
            | "action"
            | "result"
            | "reason"
            | "version"
            | "description"
            | "details"
            | "metadata"
            | "context"
            | "attributes"
            | "log"
            | "logger"
            | "log_level"
            | "info"
            | "warn"
            | "warning"
            | "debug"
            | "trace"
            | "fatal"
            | "notice"
            | "critical"
            | "alert"
            | "http/"
            | "https://"
            | "http://"
            | "from"
            | "to"
            | "rule"
            | "text"
            | "value"
            | "category"
            | "namespace"
            | "instance"
            | "createdat"
            | "updatedat"
            | "provider"
            | "thread"
            | "trace_id"
            | "span_id"
            | "client"
            | "request"
            | "response"
            | "request_id"
            | "tenant_id"
            | "org_id"
            | "app_id"
            | "account"
            | "domain"
            | "region"
            | "location"
            | "country"
            | "address"
            | "subject"
            | "target"
            | "object"
            | "format"
            | "origin"
            | "module"
            | "component"
            | "channel"
            | "session"
            | "project"
            | "cluster"
            | "browser"
            | "device"
            | "command"
            | "process"
            | "user_agent"
            | "start"
            | "done"
            | "elapsed"
            | "duration"
            | "class"
            | "pid"
            | "tid"
            | "uid"
            | "gid"
            | "src"
            | "dst"
            | "bytes"
            | "proto"
            | "count"
            | "state"
            | "flags"
            | "scope"
            | "token"
            | "label"
            | "topic"
            | "queue"
            | "query"
            | "table"
            | "index"
            | "field"
            | "body"
            | "size"
            | "mode"
            | "rate"
            | "line"
            | "file"
            | "node"
            | "role"
            | "group"
            | "app"
            | "tag"
            | "key"
            | "failed"
    )
}
