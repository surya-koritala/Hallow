//! AI agent telemetry: what a service has sent before goes to the destinations once.
//!
//! Every call of an agent to a model has the whole conversation so far in its span, so a log tool
//! gets the first message again with each call. The same goes for logs of messages.
//! [`AgentReducer`] puts a short note with the span or log that has it in the place of everything
//! that was sent before. The archive gets all of it.

mod usage;

pub use usage::{AgentMetrics, AgentUse, AgentsReport, Called, Counts, ModelPrice, Who};

use self::usage::{Call, SameCalls};
use crate::config::HumanDuration;
use crate::direct_path::varint_len;
use crate::wire::{
    append_len_field, encode_varint, extract_resource_service_name, read_fixed64,
    read_len_delimited, read_tag, read_varint, skip_field,
};
use bytes::Bytes;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::hash::{BuildHasher as _, Hasher as _};
use std::ops::Range;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// What every note starts with, and the name of its JSON form.
const NOTE: &str = "hallow.repeat";
/// The attribute names that only spans of agents and models have.
const AGENT_PREFIXES: [&[u8]; 7] = [
    b"gen_ai.",
    b"llm.",
    b"ai.",
    b"openinference.",
    b"traceloop.",
    b"langfuse.",
    b"mcp.",
];
const MAX_DEPTH: usize = 16;
/// Longer lists are not lists of messages.
const MAX_ITEMS: usize = 4096;
/// How much of one request is remembered at most.
const MAX_NEW: usize = 16 * 1024;

/// Declarative `[agents]` configuration block (live-reloadable).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentsConfig {
    /// Count what agents do, send what they repeat once, and keep every span of an agent.
    pub enabled: bool,
    /// When this is off, repeated text is counted, and everything is sent as it came.
    pub send_once: bool,
    /// Anything shorter is always sent.
    pub min_bytes: usize,
    /// How long after it was sent in full something is sent in full again.
    pub resend_after: HumanDuration,
    /// How many texts and lists are remembered.
    pub max_entries: usize,
    /// An agent that calls a tool this often with the same input in one run is stuck. 0 is never.
    pub loop_calls: u32,
    pub prices: Vec<ModelPrice>,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            send_once: true,
            min_bytes: 256,
            resend_after: HumanDuration::from_duration(Duration::from_hours(1)),
            max_entries: 65_536,
            loop_calls: 10,
            prices: Vec::new(),
        }
    }
}

impl AgentsConfig {
    /// # Errors
    /// Returns what is wrong with a value that cannot be used.
    pub fn check(&self) -> Result<(), String> {
        if !(128..=1024 * 1024).contains(&self.min_bytes) {
            return Err(format!(
                "min_bytes ({}) must be within 128..=1048576",
                self.min_bytes
            ));
        }
        if self.resend_after.as_duration() < Duration::from_secs(1) {
            return Err("resend_after must be at least 1s".to_owned());
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.max_entries) {
            return Err(format!(
                "max_entries ({}) must be within 1024..=16777216",
                self.max_entries
            ));
        }
        if self.loop_calls == 1 {
            return Err("loop_calls is 0 or at least 2".to_owned());
        }
        self.prices.iter().try_for_each(ModelPrice::check)
    }
}

/// A span, or a log by its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Origin {
    /// Zeros in a log that is not of a span.
    trace_id: [u8; 16],
    span_id: [u8; 8],
    log: Option<u64>,
}

impl Origin {
    /// What a note in `here` has to say to find this.
    fn names(&self, here: &Self) -> impl Iterator<Item = (&'static str, String)> {
        let log = self.log.map(|time| ("log", time.to_string()));
        let span = (self.span_id != [0; 8]).then(|| ("span", hex(&self.span_id)));
        let is_other = self.trace_id != here.trace_id && self.trace_id != [0; 16];
        let trace = is_other.then(|| ("trace", hex(&self.trace_id)));
        [log, span, trace].into_iter().flatten()
    }

    /// The text of a note for the first `count` messages.
    fn of_messages(&self, count: usize) -> String {
        let place = self.log.map_or_else(
            || format!("span {}", hex(&self.span_id)),
            |time| format!("the log at {time}"),
        );
        format!("The first {count} messages are in {place}.")
    }
}

/// Where something was sent in full.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    origin: Origin,
    /// The attribute, and where in it.
    path: Box<str>,
    /// When it was sent. For a list that starts with a note, when what the note is for was sent.
    since: u64,
}

#[derive(Debug, Default)]
struct Shard {
    sent: HashMap<u128, Place>,
    /// What is forgotten first, and when it was sent.
    order: VecDeque<(u128, u64)>,
}

/// Finds what a service has sent before. See the module.
#[derive(Debug)]
pub struct AgentReducer {
    send_once: bool,
    loop_calls: u32,
    prices: Vec<ModelPrice>,
    same_calls: Mutex<SameCalls>,
    min_bytes: usize,
    resend_secs: u64,
    entries_per_shard: usize,
    hashers: [ahash::RandomState; 2],
    shards: [Mutex<Shard>; Self::SHARDS],
    started: Instant,
}

/// A request without what was sent before.
#[derive(Debug)]
pub(crate) struct Reduced {
    pub(crate) payload: Bytes,
    pub(crate) rest: ReducedRest,
}

/// What to remember once the request is accepted.
#[derive(Debug, Default)]
pub(crate) struct ReducedRest {
    new: HashMap<u128, Place>,
    calls: Vec<Call>,
    spans: u64,
    logs: u64,
    bytes: u64,
    repeated: u64,
}

/// What an OTLP request has.
#[derive(Debug, Clone, Copy, Hash)]
pub(crate) enum Signal {
    Traces,
    Logs,
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Text,
    Item,
    List,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AgentReducer {
    const SHARDS: usize = 16;

    pub fn new(cfg: &AgentsConfig) -> Self {
        // (random, so nobody can make two texts that look the same here)
        let seeds = std::hash::RandomState::new();
        let hasher = |n: u64| {
            let seed = |i: u64| seeds.hash_one(n * 4 + i);
            ahash::RandomState::with_seeds(seed(0), seed(1), seed(2), seed(3))
        };
        Self {
            send_once: cfg.send_once,
            loop_calls: cfg.loop_calls,
            prices: cfg.prices.clone(),
            same_calls: Mutex::default(),
            min_bytes: cfg.min_bytes,
            resend_secs: cfg.resend_after.as_duration().as_secs(),
            entries_per_shard: (cfg.max_entries / Self::SHARDS).max(1),
            hashers: [hasher(0), hasher(1)],
            shards: std::array::from_fn(|_| Mutex::default()),
            started: Instant::now(),
        }
    }

    /// `payload`, an OTLP request of this kind, with notes in the place of what was sent before.
    /// Rules sent it to `outputs`.
    pub(crate) fn reduce(&self, kind: Signal, outputs: &[Arc<str>], payload: Bytes) -> Reduced {
        self.reduce_at(kind, outputs, payload, self.started.elapsed().as_secs())
    }

    fn reduce_at(&self, kind: Signal, outputs: &[Arc<str>], payload: Bytes, now: u64) -> Reduced {
        let mut rest = ReducedRest::default();
        let reduced = rewrite(&payload, |number, resource_spans| {
            if number != 1 {
                return None;
            }
            let service = service_of(resource_spans);
            // (each of these can have another destination, so it only gets notes of its own)
            let scope = self.hashers[0].hash_one((service, kind, outputs));
            rewrite(resource_spans, |number, scope_spans| {
                if number != 2 {
                    return None;
                }
                rewrite(scope_spans, |number, item| match (number, kind) {
                    (2, Signal::Traces) => self.span(item, service, scope, now, &mut rest),
                    (2, Signal::Logs) => self.log(item, scope, now, &mut rest),
                    _ => None,
                })
            })
        });
        let payload = match reduced {
            Some(reduced) if self.send_once => reduced.into(),
            _ => payload,
        };
        Reduced { payload, rest }
    }

    fn span(
        &self,
        span: &[u8],
        service: &[u8],
        scope: u64,
        now: u64,
        rest: &mut ReducedRest,
    ) -> Option<Vec<u8>> {
        if !is_agent_span(span) {
            return None;
        }
        rest.spans += 1;
        rest.bytes += span.len() as u64;
        let same = |tool: &[u8], given: &[u8]| {
            let run = self.hashers[0].hash_one((scope, field_of(span, 1), tool));
            self.key(Kind::Text, run, given)
        };
        rest.calls
            .extend(Call::of(span, service, &self.prices, same));
        let origin = Origin {
            trace_id: field_of(span, 1).try_into().ok()?,
            span_id: field_of(span, 2).try_into().ok()?,
            log: None,
        };
        let mut walk = Walk::new(self, &mut rest.new, scope, origin, now);
        let mut event = 0;
        let reduced = rewrite(span, |number, field| match number {
            9 => walk.attribute(field),
            11 => {
                event += 1;
                walk.at(&format!("events[{}]", event - 1), |walk| {
                    rewrite(field, |number, attribute| {
                        (number == 3).then(|| walk.attribute(attribute))?
                    })
                })?
            }
            _ => None,
        })?;
        rest.repeated += span.len().saturating_sub(reduced.len()) as u64;
        Some(reduced)
    }

    fn log(&self, log: &[u8], scope: u64, now: u64, rest: &mut ReducedRest) -> Option<Vec<u8>> {
        if !is_agent_log(log) {
            return None;
        }
        rest.logs += 1;
        rest.bytes += log.len() as u64;
        // Without a time nobody could find it again.
        let origin = Origin {
            trace_id: field_of(log, 9).try_into().unwrap_or_default(),
            span_id: field_of(log, 10).try_into().unwrap_or_default(),
            log: Some(time_of(log)?),
        };
        let mut walk = Walk::new(self, &mut rest.new, scope, origin, now);
        let reduced = rewrite(log, |number, field| match number {
            5 => walk.at("body", |walk| walk.any_value(field))?,
            6 => walk.attribute(field),
            _ => None,
        })?;
        rest.repeated += log.len().saturating_sub(reduced.len()) as u64;
        Some(reduced)
    }

    pub(crate) const fn sends_once(&self) -> bool {
        self.send_once
    }

    /// Remember what an accepted request had, and count it.
    pub(crate) fn commit(&self, mut rest: ReducedRest, metrics: &AgentMetrics) {
        let now = self.started.elapsed().as_secs();
        self.remember(rest.new, now);
        for call in &mut rest.calls {
            if let Some(same) = call.same
                && lock(&self.same_calls).add(same, now) == self.loop_calls
            {
                call.counts.loops = 1;
            }
        }
        metrics.spans.fetch_add(rest.spans, Ordering::Relaxed);
        metrics.logs.fetch_add(rest.logs, Ordering::Relaxed);
        metrics.bytes.fetch_add(rest.bytes, Ordering::Relaxed);
        metrics.repeated.fetch_add(rest.repeated, Ordering::Relaxed);
        metrics.count(rest.calls);
    }

    fn remember(&self, new: HashMap<u128, Place>, now: u64) {
        for (key, place) in new {
            let mut shard = lock(self.shard(key));
            let shard = &mut *shard;
            if (shard.sent.get(&key)).is_some_and(|sent| !self.is_old(sent.since, now)) {
                continue;
            }
            shard.order.push_back((key, place.since));
            shard.sent.insert(key, place);
            while let Some(&(oldest, at)) = shard.order.front() {
                if shard.sent.len() <= self.entries_per_shard && !self.is_old(at, now) {
                    break;
                }
                shard.order.pop_front();
                // (it may have been sent in full again since)
                if shard.sent.get(&oldest).is_some_and(|sent| sent.since == at) {
                    shard.sent.remove(&oldest);
                }
            }
        }
    }

    const fn is_old(&self, at: u64, now: u64) -> bool {
        now.saturating_sub(at) >= self.resend_secs
    }

    fn find(&self, key: u128, now: u64) -> Option<Place> {
        let shard = lock(self.shard(key));
        let place = shard.sent.get(&key)?;
        (!self.is_old(place.since, now)).then(|| place.clone())
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn shard(&self, key: u128) -> &Mutex<Shard> {
        &self.shards[key as usize % Self::SHARDS]
    }

    fn key(&self, kind: Kind, scope: u64, text: &[u8]) -> u128 {
        let [high, low] = self.hashers.each_ref().map(|hasher| {
            let mut hasher = hasher.build_hasher();
            hasher.write_u8(kind as u8);
            hasher.write_u64(scope);
            hasher.write_usize(text.len());
            hasher.write(text);
            hasher.finish()
        });
        u128::from(high) << 64 | u128::from(low)
    }
}

/// One span or log on the way through [`AgentReducer`].
struct Walk<'a> {
    reducer: &'a AgentReducer,
    /// What this request has that was not sent before.
    new: &'a mut HashMap<u128, Place>,
    scope: u64,
    origin: Origin,
    /// Where in the span or log this is.
    path: String,
    depth: usize,
    now: u64,
}

impl<'a> Walk<'a> {
    const fn new(
        reducer: &'a AgentReducer,
        new: &'a mut HashMap<u128, Place>,
        scope: u64,
        origin: Origin,
        now: u64,
    ) -> Self {
        Self {
            reducer,
            new,
            scope,
            origin,
            path: String::new(),
            depth: 0,
            now,
        }
    }

    /// Do something one step further down, unless that is too deep.
    fn at<T>(&mut self, step: &str, inside: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.depth == MAX_DEPTH {
            return None;
        }
        let len = self.path.len();
        self.path.push_str(step);
        self.depth += 1;
        let result = inside(self);
        self.depth -= 1;
        self.path.truncate(len);
        Some(result)
    }

    /// An OTLP `KeyValue`, if something in it was sent before.
    fn attribute(&mut self, attribute: &[u8]) -> Option<Vec<u8>> {
        if attribute.len() < self.reducer.min_bytes {
            return None;
        }
        let name = String::from_utf8_lossy(field_of(attribute, 1));
        let dot = if self.path.is_empty() { "" } else { "." };
        self.at(&format!("{dot}{name}"), |walk| {
            rewrite(attribute, |number, value| {
                (number == 2).then(|| walk.any_value(value))?
            })
        })?
    }

    fn any_value(&mut self, value: &[u8]) -> Option<Vec<u8>> {
        rewrite(value, |number, field| match number {
            1 => self.text(field),
            5 => self.any_list(field),
            6 => rewrite(field, |number, attribute| {
                (number == 1).then(|| self.attribute(attribute))?
            }),
            _ => None,
        })
    }

    /// An OTLP `ArrayValue`, if something in it was sent before. See [`Self::list`].
    fn any_list(&mut self, list: &[u8]) -> Option<Vec<u8>> {
        let (mut items, mut ends, mut end) = (Vec::new(), Vec::new(), 0);
        for_each_field(list, |number, item| {
            if number == 1 {
                end += 1 + varint_len(item.len()) + item.len();
                items.push(item);
                ends.push(end);
            }
        });
        // (and nothing else is in it)
        let is_messages = end == list.len()
            && (items.first()).is_some_and(|item| matches!(read_tag(item, &mut 0), Ok((1 | 6, 2))));
        let known = if is_messages {
            self.repeated_start(&items, &ends, |walk, place, count| {
                let mut item = Vec::new();
                append_len_field(1, &walk.any_note(place, count, items[0]), &mut item);
                item
            })
        } else {
            None
        };
        let Some((count, note)) = known else {
            let mut item = 0;
            return rewrite(list, |number, value| {
                item += 1;
                self.at(&format!("[{}]", item - 1), |walk| {
                    (number == 1).then(|| walk.any_value(value))?
                })?
            });
        };
        let mut out = Vec::with_capacity(list.len() / 2);
        out.extend_from_slice(&note);
        for (index, item) in items.iter().enumerate().skip(count) {
            let changed = self.at(&format!("[{index}]"), |walk| walk.any_value(item));
            append_len_field(1, changed.flatten().as_deref().unwrap_or(item), &mut out);
        }
        Some(out)
    }

    /// The text of an attribute, which is often JSON.
    fn text(&mut self, text: &[u8]) -> Option<Vec<u8>> {
        if text.len() < self.reducer.min_bytes {
            return None;
        }
        if let Some(json) = whole_json(text) {
            let mut out = Vec::with_capacity(text.len() / 4);
            return self.json(json, &mut out).then_some(out);
        }
        self.repeat_of(text).map(String::into_bytes)
    }

    /// The note for a text that was sent before. Otherwise it is remembered.
    fn repeat_of(&mut self, text: &[u8]) -> Option<String> {
        let key = self.reducer.key(Kind::Text, self.scope, text);
        let Some(place) = self.find(key) else {
            self.note(key, self.now);
            return None;
        };
        let mut note = NOTE.to_owned();
        for (name, value) in place.origin.names(&self.origin) {
            let _ = write!(note, " {name}={value}");
        }
        let _ = write!(note, " at={}", place.path);
        (note.len() < text.len()).then_some(note)
    }

    fn find(&self, key: u128) -> Option<Place> {
        let place = self.new.get(&key).cloned();
        place.or_else(|| self.reducer.find(key, self.now))
    }

    fn note(&mut self, key: u128, since: u64) {
        if self.new.len() < MAX_NEW {
            let place = Place {
                origin: self.origin,
                path: self.path.as_str().into(),
                since,
            };
            self.new.entry(key).or_insert(place);
        }
    }

    /// Append a JSON value. Returns whether something in it was sent before.
    fn json(&mut self, value: &[u8], out: &mut Vec<u8>) -> bool {
        if value.len() >= self.reducer.min_bytes {
            match value[0] {
                b'"' => {
                    let text = unescape(&value[1..value.len() - 1]);
                    if let Some(note) = self.repeat_of(&text) {
                        push_json_str(&note, out);
                        return true;
                    }
                }
                b'[' | b'{' => {
                    if let Some(parts) = json_parts(value) {
                        return if value[0] == b'[' {
                            self.list(value, &parts, out)
                        } else {
                            self.parts(value, &parts, 0, 0, out)
                        };
                    }
                }
                _ => {}
            }
        }
        out.extend_from_slice(value);
        false
    }

    /// Append the rest of a JSON list or object, from the byte `from` and the part `first` on.
    fn parts(
        &mut self,
        value: &[u8],
        parts: &[Part],
        mut from: usize,
        first: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        let mut is_changed = false;
        for (index, part) in parts.iter().enumerate().skip(first) {
            if part.value.len() < self.reducer.min_bytes {
                continue;
            }
            let step = part.name.clone().map_or_else(
                || format!("[{index}]"),
                |name| format!(".{}", String::from_utf8_lossy(&value[name])),
            );
            out.extend_from_slice(&value[from..part.value.start]);
            from = part.value.start;
            let inside = &value[part.value.clone()];
            if let Some(has_repeats) = self.at(&step, |walk| walk.json(inside, out)) {
                is_changed |= has_repeats;
                from = part.value.end;
            }
        }
        out.extend_from_slice(&value[from..]);
        is_changed
    }

    /// Append a JSON list. One note takes the place of all items at its start that were sent before
    /// as the start of a list, however short each of them is.
    fn list(&mut self, value: &[u8], items: &[Part], out: &mut Vec<u8>) -> bool {
        let is_messages =
            (items.first()).is_some_and(|item| matches!(value[item.value.start], b'{' | b'"'));
        if !is_messages {
            return self.parts(value, items, 0, 0, out);
        }
        let begin = items[0].value.start;
        let texts: Vec<&[u8]> = (items.iter())
            .map(|item| &value[item.value.clone()])
            .collect();
        let ends: Vec<usize> = items.iter().map(|item| item.value.end - begin).collect();
        let known = self.repeated_start(&texts, &ends, |walk, place, count| {
            walk.json_note(place, count, texts[0]).into_bytes()
        });
        let Some((count, note)) = known else {
            return self.parts(value, items, 0, 0, out);
        };
        out.extend_from_slice(&value[..begin]);
        out.extend_from_slice(&note);
        self.parts(value, items, begin + ends[count - 1], count, out);
        true
    }

    /// How many items at the start of a list were sent before as the start of a list, and the note
    /// that takes their place. `ends` has the length of the list up to the end of each item.
    fn repeated_start(
        &mut self,
        items: &[&[u8]],
        ends: &[usize],
        note: impl Fn(&Self, &Place, usize) -> Vec<u8>,
    ) -> Option<(usize, Vec<u8>)> {
        if items.len() > MAX_ITEMS {
            return None;
        }
        let mut chain = 0;
        let chains: Vec<u128> = items
            .iter()
            .map(|item| {
                let item = self.reducer.key(Kind::Item, self.scope, item);
                let link = [u128::to_le_bytes(chain), item.to_le_bytes()].concat();
                chain = self.reducer.key(Kind::List, self.scope, &link);
                chain
            })
            .collect();
        let shortest = ends.partition_point(|&end| end < self.reducer.min_bytes);
        let known = (shortest..items.len())
            .rev()
            .find_map(|last| Some((last, self.find(chains[last])?)));
        let known = known.and_then(|(last, place)| {
            let note = note(self, &place, last + 1);
            (note.len() < ends[last]).then_some((last + 1, note, place.since))
        });
        let first = known.as_ref().map_or(0, |(count, ..)| *count);
        // (what a note is for must not get older than `resend_after`, also through other notes)
        let since = known.as_ref().map_or(self.now, |(.., since)| *since);
        for &chain in &chains[first.max(shortest)..] {
            self.note(chain, since);
        }
        known.map(|(count, note, _)| (count, note))
    }

    /// The note for the first `count` items of an OTLP list, in the form that its first item has.
    fn any_note(&self, place: &Place, count: usize, first: &[u8]) -> Vec<u8> {
        let mut names = Vec::new();
        for_each_field(field_of(first, 6), |_, field| {
            names.push(field_of(field, 1));
        });
        let mut note = Vec::new();
        if names.contains(&&b"role"[..]) {
            let text = any_text(&place.origin.of_messages(count));
            note.push(("role", any_text("hallow")));
            if names.contains(&&b"parts"[..]) {
                let part = any_map(&[("type", any_text("text")), ("content", text)]);
                let mut parts = Vec::new();
                append_len_field(1, &part, &mut parts);
                let mut list = Vec::new();
                append_len_field(5, &parts, &mut list);
                note.push(("parts", list));
            } else {
                note.push(("content", text));
            }
        }
        let names = place.origin.names(&self.origin);
        let mut repeat: Vec<_> = names
            .map(|(name, value)| (name, any_text(&value)))
            .collect();
        repeat.push(("at", any_text(&place.path)));
        let mut number = vec![3 << 3];
        encode_varint(count as u64, &mut number);
        repeat.push(("first", number));
        note.push((NOTE, any_map(&repeat)));
        any_map(&note)
    }

    /// The note for the first `count` items of a JSON list, in the form that its first item has.
    fn json_note(&self, place: &Place, count: usize, first: &[u8]) -> String {
        let mut note = String::with_capacity(256);
        note.push('{');
        let names: Vec<&[u8]> = (first[0] == b'{')
            .then(|| json_parts(first))
            .flatten()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|part| part.name.map(|name| &first[name]))
            .collect();
        if names.contains(&&b"role"[..]) {
            let text = place.origin.of_messages(count);
            let _ = if names.contains(&&b"parts"[..]) {
                write!(
                    note,
                    r#""role":"hallow","parts":[{{"type":"text","content":"{text}"}}],"#
                )
            } else {
                write!(note, r#""role":"hallow","content":"{text}","#)
            };
        }
        let _ = write!(note, r#""{NOTE}":{{"#);
        for (name, value) in place.origin.names(&self.origin) {
            let _ = write!(note, r#""{name}":"{value}","#);
        }
        note.push_str(r#""at":"#);
        let mut path = Vec::with_capacity(place.path.len() + 2);
        push_json_str(&place.path, &mut path);
        note.push_str(&String::from_utf8_lossy(&path));
        let _ = write!(note, r#","first":{count}}}}}"#);
        note
    }
}

fn is_agent_name(name: &[u8]) -> bool {
    AGENT_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Whether a span is of an agent or a model, by the names of its attributes.
pub(crate) fn is_agent_span(span: &[u8]) -> bool {
    let is_agent = |attribute: &[u8]| is_agent_name(field_of(attribute, 1));
    let mut found = false;
    for_each_field(span, |number, field| match number {
        9 => found = found || is_agent(field),
        11 if !found => for_each_field(field, |number, attribute| {
            found = found || (number == 3 && is_agent(attribute));
        }),
        _ => {}
    });
    found
}

/// Whether a log is of an agent or a model, by its event name and the names of its attributes.
pub(crate) fn is_agent_log(log: &[u8]) -> bool {
    let mut found = false;
    for_each_field(log, |number, field| match number {
        6 if !found => {
            let name = field_of(field, 1);
            let is_event = name == b"event.name";
            found =
                is_agent_name(name) || (is_event && is_agent_name(field_of(field_of(field, 2), 1)));
        }
        12 => found = found || is_agent_name(field),
        _ => {}
    });
    found
}

/// Whether an OTLP logs request has a log of an agent or a model.
pub(crate) fn has_agent_logs(request: &[u8]) -> bool {
    let mut found = false;
    for_each_field(request, |_, resource_logs| {
        for_each_field(resource_logs, |number, scope_logs| {
            if number == 2 {
                for_each_field(scope_logs, |number, log| {
                    found = found || (number == 2 && is_agent_log(log));
                });
            }
        });
    });
    found
}

// --- OTLP ---

/// Give each length-delimited field of a message to `each`, up to where it cannot be read.
fn for_each_field<'a>(message: &'a [u8], mut each: impl FnMut(u32, &'a [u8])) {
    let mut pos = 0;
    while pos < message.len() {
        match read_tag(message, &mut pos) {
            Ok((number, 2)) => match read_len_delimited(message, &mut pos) {
                Ok(field) => each(number, field),
                Err(_) => return,
            },
            Ok((_, wire)) if skip_field(message, &mut pos, wire).is_ok() => {}
            _ => return,
        }
    }
}

/// The first length-delimited field with this number, or nothing.
fn field_of(message: &[u8], number: u32) -> &[u8] {
    let mut pos = 0;
    while pos < message.len() {
        match read_tag(message, &mut pos) {
            Ok((found, 2)) => match read_len_delimited(message, &mut pos) {
                Ok(field) if found == number => return field,
                Ok(_) => {}
                Err(_) => break,
            },
            Ok((_, wire)) if skip_field(message, &mut pos, wire).is_ok() => {}
            _ => break,
        }
    }
    &[]
}

/// The time of a log, or when it was seen.
fn time_of(log: &[u8]) -> Option<u64> {
    let (mut time, mut observed) = (0, 0);
    let mut pos = 0;
    while pos < log.len() {
        match read_tag(log, &mut pos).ok()? {
            (1, 1) => time = read_fixed64(log, &mut pos).ok()?,
            (11, 1) => observed = read_fixed64(log, &mut pos).ok()?,
            (_, wire) => skip_field(log, &mut pos, wire).ok()?,
        }
    }
    [time, observed].into_iter().find(|&time| time > 0)
}

/// The number in an `AnyValue`. Some libraries send numbers as text.
fn int_of(value: &[u8]) -> Option<u64> {
    let mut pos = 0;
    match read_tag(value, &mut pos).ok()? {
        (3, 0) => read_varint(value, &mut pos).ok(),
        (1, 2) => std::str::from_utf8(field_of(value, 1)).ok()?.parse().ok(),
        _ => None,
    }
    .filter(|&number| i64::try_from(number).is_ok())
}

fn service_of(resource_spans: &[u8]) -> &[u8] {
    extract_resource_service_name(field_of(resource_spans, 1)).unwrap_or_default()
}

/// A message with the length-delimited fields that `change` has something else for. `None` if there
/// are none, or if the message cannot be read to its end.
fn rewrite<'a>(
    message: &'a [u8],
    mut change: impl FnMut(u32, &'a [u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let (mut pos, mut kept) = (0, 0);
    while pos < message.len() {
        let start = pos;
        let (number, wire) = read_tag(message, &mut pos).ok()?;
        if wire != 2 {
            skip_field(message, &mut pos, wire).ok()?;
            continue;
        }
        let field = read_len_delimited(message, &mut pos).ok()?;
        if let Some(changed) = change(number, field) {
            let out = out.get_or_insert_with(|| Vec::with_capacity(message.len() / 2));
            out.extend_from_slice(&message[kept..start]);
            append_len_field(number, &changed, out);
            kept = pos;
        }
    }
    let mut out = out?;
    out.extend_from_slice(&message[kept..]);
    Some(out)
}

fn any_text(text: &str) -> Vec<u8> {
    let mut value = Vec::with_capacity(text.len() + 4);
    append_len_field(1, text.as_bytes(), &mut value);
    value
}

fn any_map(fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut map = Vec::new();
    for (name, value) in fields {
        let mut field = Vec::new();
        append_len_field(1, name.as_bytes(), &mut field);
        append_len_field(2, value, &mut field);
        append_len_field(1, &field, &mut map);
    }
    let mut value = Vec::new();
    append_len_field(6, &map, &mut value);
    value
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

// --- JSON ---

/// One item of a JSON list or object.
#[derive(Debug, Clone)]
struct Part {
    /// The name, without its quotes, in an object.
    name: Option<Range<usize>>,
    value: Range<usize>,
}

/// The JSON list or object that a text is, or `None` if it is something else or is cut off.
fn whole_json(text: &[u8]) -> Option<&[u8]> {
    let text = text.trim_ascii();
    let is_json =
        matches!(text.first(), Some(b'[' | b'{')) && json_end(text, 0) == Some(text.len());
    is_json.then_some(text)
}

/// Where the JSON value at `pos` ends.
fn json_end(text: &[u8], mut pos: usize) -> Option<usize> {
    let mut open = 0usize;
    loop {
        match text.get(pos)? {
            b'"' => pos = string_end(text, pos)?,
            b'[' | b'{' => {
                open += 1;
                pos += 1;
            }
            b']' | b'}' => {
                open = open.checked_sub(1)?;
                pos += 1;
            }
            // A number or a word, or what is between values.
            _ if open == 0 => {
                let len = text[pos..].iter().position(|byte| {
                    matches!(byte, b',' | b']' | b'}') || byte.is_ascii_whitespace()
                });
                return len.filter(|&len| len > 0).map(|len| pos + len);
            }
            _ => {
                pos += 1;
                continue;
            }
        }
        if open == 0 {
            return Some(pos);
        }
    }
}

fn string_end(text: &[u8], pos: usize) -> Option<usize> {
    let mut pos = pos + 1;
    loop {
        pos += memchr::memchr2(b'"', b'\\', text.get(pos..)?)?;
        if text[pos] == b'"' {
            return Some(pos + 1);
        }
        pos += 2;
    }
}

/// The items of a JSON list or object, or `None` if it is not well formed.
fn json_parts(value: &[u8]) -> Option<Vec<Part>> {
    let is_object = value[0] == b'{';
    let close = if is_object { b'}' } else { b']' };
    let skip_space = |mut pos: usize| {
        while value.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        pos
    };
    let mut parts = Vec::new();
    let mut pos = skip_space(1);
    if value.get(pos) == Some(&close) {
        return Some(parts);
    }
    loop {
        let mut name = None;
        if is_object {
            if value.get(pos) != Some(&b'"') {
                return None;
            }
            let end = string_end(value, pos)?;
            name = Some(pos + 1..end - 1);
            pos = skip_space(end);
            if value.get(pos) != Some(&b':') {
                return None;
            }
            pos = skip_space(pos + 1);
        }
        let end = json_end(value, pos)?;
        parts.push(Part {
            name,
            value: pos..end,
        });
        pos = skip_space(end);
        match value.get(pos)? {
            b',' => pos = skip_space(pos + 1),
            byte if *byte == close => return Some(parts),
            _ => return None,
        }
    }
}

/// The text of a JSON string, so that it is the same however it was escaped.
fn unescape(raw: &[u8]) -> Cow<'_, [u8]> {
    let Some(mut at) = memchr::memchr(b'\\', raw) else {
        return Cow::Borrowed(raw);
    };
    let code = |at: usize| {
        let digits = raw.get(at..at + 6)?.strip_prefix(b"\\u")?;
        let digits = std::str::from_utf8(digits).ok()?;
        u32::from_str_radix(digits, 16).ok()
    };
    let mut text = Vec::with_capacity(raw.len());
    let mut kept = 0;
    loop {
        text.extend_from_slice(&raw[kept..at]);
        let plain = match raw.get(at + 1) {
            Some(b'n') => Some(b'\n'),
            Some(b't') => Some(b'\t'),
            Some(b'r') => Some(b'\r'),
            Some(b'b') => Some(8),
            Some(b'f') => Some(12),
            Some(&byte @ (b'"' | b'\\' | b'/')) => Some(byte),
            _ => None,
        };
        let (character, len) = match (plain, code(at)) {
            (Some(byte), _) => (Some(char::from(byte)), 2),
            (None, Some(high @ 0xD800..=0xDBFF)) => match code(at + 6) {
                Some(low @ 0xDC00..=0xDFFF) => {
                    let pair = 0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                    (char::from_u32(pair), 12)
                }
                _ => (None, 6),
            },
            (None, Some(code)) => (char::from_u32(code), 6),
            (None, None) => (None, 2.min(raw.len() - at)),
        };
        match character {
            Some(character) => {
                text.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
            }
            // (it stays as it is)
            None => text.extend_from_slice(&raw[at..at + len]),
        }
        kept = at + len;
        match memchr::memchr(b'\\', &raw[kept..]) {
            Some(next) => at = kept + next,
            None => break,
        }
    }
    text.extend_from_slice(&raw[kept..]);
    Cow::Owned(text)
}

fn push_json_str(text: &str, out: &mut Vec<u8>) {
    let mut quoted = String::with_capacity(text.len() + 2);
    crate::destinations::push_json_str(&mut quoted, text);
    out.extend_from_slice(quoted.as_bytes());
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(super) fn message(fields: &[(u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (number, field) in fields {
            append_len_field(*number, field, &mut out);
        }
        out
    }

    pub(super) fn text_kv(name: &str, text: &str) -> Vec<u8> {
        let value = message(&[(1, text.as_bytes())]);
        message(&[(1, name.as_bytes()), (2, &value)])
    }

    pub(super) fn int_kv(name: &str, number: u8) -> Vec<u8> {
        message(&[(1, name.as_bytes()), (2, &[3 << 3, number])])
    }

    pub(super) fn span(trace: u8, id: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut out = message(&[(1, &[trace; 16]), (2, &[id; 8]), (5, b"chat")]);
        // (a start time, which is not length-delimited)
        out.extend_from_slice(&[7 << 3 | 1, 1, 2, 3, 4, 5, 6, 7, 8]);
        for attribute in attributes {
            append_len_field(9, attribute, &mut out);
        }
        out
    }

    pub(super) fn request(service: &str, spans: &[Vec<u8>]) -> Bytes {
        let resource = message(&[(1, &text_kv("service.name", service))]);
        let spans: Vec<(u32, &[u8])> = spans.iter().map(|span| (2, &span[..])).collect();
        let scope_spans = message(&spans);
        message(&[(1, &message(&[(1, &resource), (2, &scope_spans)]))]).into()
    }

    /// A log of no span.
    fn log(time: u64, event: &str, body: &[u8], attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![1 << 3 | 1];
        out.extend_from_slice(&time.to_le_bytes());
        append_len_field(5, body, &mut out);
        for attribute in attributes {
            append_len_field(6, attribute, &mut out);
        }
        append_len_field(12, event.as_bytes(), &mut out);
        out
    }

    /// The `AnyValue` of a JSON value with no numbers in it.
    fn any_of(json: &str) -> Vec<u8> {
        let Some(parts) = json_parts(json.as_bytes()).filter(|_| !json.starts_with('"')) else {
            let text = unescape(&json.as_bytes()[1..json.len() - 1]).into_owned();
            return any_text(std::str::from_utf8(&text).unwrap());
        };
        let value = |part: &Part| any_of(&json[part.value.clone()]);
        if json.starts_with('{') {
            let name = |part: &Part| &json[part.name.clone().unwrap()];
            return any_map(
                &parts
                    .iter()
                    .map(|part| (name(part), value(part)))
                    .collect::<Vec<_>>(),
            );
        }
        let items: Vec<Vec<u8>> = parts.iter().map(value).collect();
        let items: Vec<(u32, &[u8])> = items.iter().map(|item| (1, &item[..])).collect();
        message(&[(5, &message(&items))])
    }

    /// The span or the time of the log, and the name and text of each attribute and of the body.
    fn texts(request: &[u8]) -> Vec<(String, String, String)> {
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let any = |value: &[u8]| text(&crate::destinations::fields::value_text(value));
        let mut out = Vec::new();
        for_each_field(field_of(field_of(request, 1), 2), |_, item| {
            // (the time is the first field of a log)
            let is_log = field_of(item, 1).is_empty();
            let id = if is_log {
                time_of(item).unwrap_or_default().to_string()
            } else {
                hex(field_of(item, 2))
            };
            for_each_field(item, |number, field| {
                if number == if is_log { 6 } else { 9 } {
                    let name = text(field_of(field, 1));
                    out.push((id.clone(), name, any(field_of(field, 2))));
                } else if is_log && number == 5 {
                    out.push((id.clone(), "body".to_owned(), any(field)));
                }
            });
        });
        out
    }

    fn reducer() -> AgentReducer {
        AgentReducer::new(&AgentsConfig::default())
    }

    /// What a destination gets of a request that is accepted.
    fn send(reducer: &AgentReducer, request: Bytes, now: u64) -> Bytes {
        send_as(Signal::Traces, reducer, request, now)
    }

    fn send_as(kind: Signal, reducer: &AgentReducer, request: Bytes, now: u64) -> Bytes {
        let reduced = reducer.reduce_at(kind, &[], request, now);
        reducer.remember(reduced.rest.new, now);
        reduced.payload
    }

    /// The span or log that a note names.
    fn base_of(note: &str) -> String {
        let names = [" log=", "\"log\":\"", " span=", "\"span\":\""];
        let after = names.iter().find_map(|name| note.split_once(name));
        after
            .unwrap()
            .1
            .split([' ', '"'])
            .next()
            .unwrap()
            .to_owned()
    }

    /// Puts together what was sent from the notes, to prove that nothing is missing.
    #[derive(Default)]
    struct Restorer {
        texts: HashMap<(String, String), String>,
        lists: HashMap<(String, String), Vec<String>>,
    }

    impl Restorer {
        fn text(&mut self, span: &str, path: &str, text: &str) -> String {
            let text = if let Some(json) = whole_json(text.as_bytes()) {
                return self.json(span, path, std::str::from_utf8(json).unwrap());
            } else if let Some(note) = text.strip_prefix(NOTE) {
                let at = note.split_once(" at=").unwrap().1.to_owned();
                self.texts[&(base_of(note), at)].clone()
            } else {
                text.to_owned()
            };
            let place = (span.to_owned(), path.to_owned());
            self.texts.insert(place, text.clone());
            text
        }

        fn json(&mut self, span: &str, path: &str, json: &str) -> String {
            let place = (span.to_owned(), path.to_owned());
            let parts = matches!(json.as_bytes()[0], b'[' | b'{')
                .then(|| json_parts(json.as_bytes()))
                .flatten();
            let Some(parts) = parts else {
                let Some(quoted) = json.strip_prefix('"') else {
                    return json.to_owned();
                };
                let text = unescape(&quoted.as_bytes()[..quoted.len() - 1]).into_owned();
                let text = self.text_only(&place, &String::from_utf8(text).unwrap());
                let mut out = Vec::new();
                push_json_str(&text, &mut out);
                return String::from_utf8(out).unwrap();
            };
            if json.starts_with('{') {
                let items: Vec<String> = parts
                    .iter()
                    .map(|part| {
                        let name = &json[part.name.clone().unwrap()];
                        let value = &json[part.value.clone()];
                        let value = self.json(span, &format!("{path}.{name}"), value);
                        format!("\"{name}\":{value}")
                    })
                    .collect();
                return format!("{{{}}}", items.join(","));
            }
            let mut items = Vec::new();
            for part in parts {
                let item = &json[part.value];
                let is_note = item.starts_with('{')
                    && json_parts(item.as_bytes()).is_some_and(|parts| {
                        let name = parts.last().and_then(|part| part.name.clone());
                        name.is_some_and(|name| &item[name] == NOTE)
                    });
                if is_note {
                    assert!(items.is_empty());
                    let note = item;
                    let after = |name: &str| note.split_once(name).unwrap().1;
                    let at = after("\"at\":\"").split_once("\",").unwrap().0.to_owned();
                    let count: String = after("\"first\":")
                        .chars()
                        .take_while(char::is_ascii_digit)
                        .collect();
                    items.extend_from_slice(
                        &self.lists[&(base_of(note), at)][..count.parse().unwrap()],
                    );
                } else {
                    let item = self.json(span, &format!("{path}[{}]", items.len()), item);
                    items.push(item);
                }
            }
            self.lists.insert(place, items.clone());
            format!("[{}]", items.join(","))
        }

        fn text_only(&mut self, place: &(String, String), text: &str) -> String {
            let text = if let Some(note) = text.strip_prefix(NOTE) {
                let at = note.split_once(" at=").unwrap().1.to_owned();
                self.texts[&(base_of(note), at)].clone()
            } else {
                text.to_owned()
            };
            self.texts.insert(place.clone(), text.clone());
            text
        }

        fn request(&mut self, request: &[u8]) -> Vec<(String, String, String)> {
            texts(request)
                .into_iter()
                .map(|(span, name, text)| {
                    let text = self.text(&span, &name, &text);
                    (span, name, text)
                })
                .collect()
        }
    }

    fn say(role: &str, text: &str) -> String {
        let mut quoted = Vec::new();
        push_json_str(text, &mut quoted);
        let quoted = String::from_utf8(quoted).unwrap();
        format!(r#"{{"role":"{role}","parts":[{{"type":"text","content":{quoted}}}]}}"#)
    }

    /// An agent that calls a model 30 times.
    fn conversation() -> Vec<Bytes> {
        let tools = format!(
            r#"[{{"type":"function","name":"search","description":"{}"}}]"#,
            "Finds files by name or by what is in them. ".repeat(40)
        );
        let mut messages = vec![say("system", &"You help with code. ".repeat(100))];
        (1..=30)
            .map(|call| {
                messages.push(say("user", &format!("Step {call}: \"go on\"\n")));
                messages.push(say("tool", &format!("Result {call} ").repeat(50)));
                let attributes = [
                    text_kv("gen_ai.operation.name", "chat"),
                    text_kv(
                        "gen_ai.input.messages",
                        &format!("[{}]", messages.join(", ")),
                    ),
                    text_kv("gen_ai.tool.definitions", &tools),
                ];
                request("coder", &[span(1, call, &attributes)])
            })
            .collect()
    }

    #[test]
    fn a_conversation_is_sent_once_and_nothing_is_missing() {
        let reducer = reducer();
        let (mut sent, mut plain) = (Restorer::default(), Restorer::default());
        let (mut before, mut after) = (0, 0);
        for request in conversation() {
            let reduced = send(&reducer, request.clone(), 0);
            before += request.len();
            after += reduced.len();
            assert_eq!(sent.request(&reduced), plain.request(&request));
        }
        assert!(after * 10 < before, "{after} of {before}");
    }

    #[test]
    fn a_note_says_where_the_messages_are_in_the_form_of_a_message() {
        let reducer = reducer();
        let mut requests = conversation().into_iter();
        let first = requests.next().unwrap();
        assert_eq!(send(&reducer, first.clone(), 0), first);
        let second = texts(&send(&reducer, requests.next().unwrap(), 0));
        assert!(second[1].2.starts_with(
            r#"[{"role":"hallow","parts":[{"type":"text","content":"The first 3 messages are in span 0101010101010101."}],"hallow.repeat":{"span":"0101010101010101","at":"gen_ai.input.messages","first":3}}, {"role":"user""#
        ), "{second:?}");
        assert_eq!(
            second[2].2,
            r#"[{"hallow.repeat":{"span":"0101010101010101","at":"gen_ai.tool.definitions","first":1}}]"#
        );
    }

    /// The same conversation in the logs of its calls: as lists, and as JSON in the body.
    #[test]
    fn a_conversation_in_logs_is_sent_once_and_nothing_is_missing() {
        for is_in_body in [false, true] {
            let reducer = reducer();
            let (mut sent, mut plain) = (Restorer::default(), Restorer::default());
            let (mut before, mut after) = (0, 0);
            for (time, call) in (1u64..).zip(conversation()) {
                let messages = &texts(&call)[1].2;
                let call = if is_in_body {
                    let body = any_text(&format!(r#"{{"messages":{messages}}}"#));
                    log(time, "gen_ai.call", &body, &[])
                } else {
                    let name: &[u8] = b"gen_ai.input.messages";
                    let attribute = message(&[(1, name), (2, &any_of(messages))]);
                    log(time, "", &any_text("call"), &[attribute])
                };
                let request = request("coder", &[call]);
                assert!(has_agent_logs(&request));
                let reduced = send_as(Signal::Logs, &reducer, request.clone(), 0);
                before += request.len();
                after += reduced.len();
                assert_eq!(sent.request(&reduced), plain.request(&request));
            }
            assert!(after * 10 < before, "{after} of {before}");
        }
    }

    #[test]
    fn a_note_in_a_log_has_the_time_of_the_log_that_has_the_messages() {
        let reducer = reducer();
        let messages = texts(&conversation()[0])[1].2.clone();
        let body = any_map(&[("messages", any_of(&messages))]);
        let with = |time| request("coder", &[log(time, "gen_ai.call", &body, &[])]);
        assert_eq!(send_as(Signal::Logs, &reducer, with(5), 0), with(5));
        let second = texts(&send_as(Signal::Logs, &reducer, with(6), 0));
        assert_eq!(
            second[0].2,
            r#"{"messages":[{"role":"hallow","parts":[{"type":"text","content":"The first 3 messages are in the log at 5."}],"hallow.repeat":{"log":"5","at":"body.messages","first":3}}]}"#
        );
        // Traces may go to another destination, so they get the text themselves.
        let prompt = "You are kind. ".repeat(30);
        let body = request("a", &[log(7, "gen_ai.system", &any_text(&prompt), &[])]);
        assert_eq!(send_as(Signal::Logs, &reducer, body.clone(), 0), body);
        let in_span = request("a", &[span(1, 1, &[text_kv("gen_ai.prompt", &prompt)])]);
        assert_eq!(send(&reducer, in_span.clone(), 0), in_span);
    }

    #[test]
    fn other_logs_and_logs_without_a_time_stay_as_they_are() {
        let reducer = reducer();
        let text = any_text(&"<p>Hello</p>".repeat(50));
        let named = |name: &str| text_kv("event.name", name);
        let web = [
            log(1, "page", &text, &[named("page.view")]),
            log(2, "", &text, &[]),
        ];
        let web = request("shop", &web);
        assert!(!has_agent_logs(&web));
        assert_eq!(send_as(Signal::Logs, &reducer, web.clone(), 0), web);
        let agent = [0, 0].map(|time| log(time, "", &text, &[named("gen_ai.user.message")]));
        let agent = request("shop", &agent);
        assert!(has_agent_logs(&agent));
        assert_eq!(send_as(Signal::Logs, &reducer, agent.clone(), 0), agent);
    }

    #[test]
    fn everything_is_sent_in_full_again_after_a_while_also_through_other_notes() {
        let reducer = reducer();
        // (a call each 10 minutes)
        for (call, request) in (0u64..).zip(conversation()) {
            let reduced = send(&reducer, request, call * 600);
            let has_prompt = memchr::memmem::find(&reduced, b"You help with code.").is_some();
            assert_eq!(has_prompt, call % 6 == 0, "call {call}");
        }
    }

    #[test]
    fn only_what_the_same_service_has_sent_is_a_repeat() {
        let reducer = reducer();
        let prompt = text_kv("gen_ai.system_instructions", &"You are kind. ".repeat(30));
        let with =
            |service, trace| request(service, &[span(trace, 1, std::slice::from_ref(&prompt))]);
        // It was not accepted, so it was not sent.
        let _ = reducer.reduce_at(Signal::Traces, &[], with("a", 1), 0);
        assert_eq!(send(&reducer, with("a", 1), 0), with("a", 1));
        assert_eq!(send(&reducer, with("b", 1), 0), with("b", 1));
        let note = &texts(&send(&reducer, with("a", 2), 0))[0].2;
        assert_eq!(
            *note,
            format!(
                "hallow.repeat span=0101010101010101 trace={} at=gen_ai.system_instructions",
                "01".repeat(16)
            )
        );
    }

    #[test]
    fn everything_is_sent_as_it_came_when_it_is_only_counted() {
        let cfg = AgentsConfig {
            send_once: false,
            ..AgentsConfig::default()
        };
        let (watching, metrics) = (AgentReducer::new(&cfg), AgentMetrics::default());
        let (sending, sent) = (reducer(), AgentMetrics::default());
        for request in conversation() {
            let reduced = watching.reduce(Signal::Traces, &[], request.clone());
            assert_eq!(reduced.payload, request);
            watching.commit(reduced.rest, &metrics);
            let reduced = sending.reduce(Signal::Traces, &[], request);
            sending.commit(reduced.rest, &sent);
        }
        let repeated = metrics.repeated.load(Ordering::Relaxed);
        assert!(repeated > 0);
        assert_eq!(repeated, sent.repeated.load(Ordering::Relaxed));
    }

    #[test]
    fn a_destination_for_some_logs_gets_everything_once_too() {
        let reducer = reducer();
        let prompt = text_kv("gen_ai.system_instructions", &"You are kind. ".repeat(30));
        let request = request("a", &[span(1, 1, std::slice::from_ref(&prompt))]);
        let send = |outputs: &[Arc<str>]| {
            let reduced = reducer.reduce_at(Signal::Traces, outputs, request.clone(), 0);
            reducer.commit(reduced.rest, &AgentMetrics::default());
            reduced.payload
        };
        assert_eq!(send(&[]), request);
        assert_eq!(send(&["errors".into()]), request);
        assert_ne!(send(&["errors".into()]), request);
        assert_ne!(send(&[]), request);
    }

    #[test]
    fn spans_without_agent_attributes_and_text_that_is_cut_off_stay_as_they_are() {
        let reducer = reducer();
        let page = text_kv("http.response.body", &"<p>Hello</p>".repeat(50));
        let page = [page];
        let web = request("shop", &[span(1, 1, &page), span(1, 2, &page)]);
        assert_eq!(send(&reducer, web.clone(), 0), web);

        let cut_off = format!(r#"[{{"role":"user","content":"{}"#, "Hi. ".repeat(100));
        for text in [
            cut_off,
            "[".repeat(400),
            "[1}".repeat(200),
            "{\"a\"".repeat(100),
        ] {
            let attribute = [text_kv("gen_ai.input.messages", &text)];
            let twice = request("bot", &[span(1, 1, &attribute), span(1, 2, &attribute)]);
            let sent = Restorer::default().request(&send(&reducer, twice.clone(), 0));
            assert_eq!(sent, texts(&twice));
        }
        let mut broken = conversation()[0].to_vec();
        broken.truncate(broken.len() - 10);
        assert_eq!(send(&reducer, broken.clone().into(), 0), broken);
    }

    #[test]
    fn calls_and_tokens_are_counted_once_for_each_model() {
        let usage = [
            int_kv("gen_ai.usage.input_tokens", 100),
            int_kv("gen_ai.usage.output_tokens", 7),
        ];
        let with = |more: &[Vec<u8>]| span(1, 1, &[&usage[..], more].concat());
        let chat = with(&[
            text_kv("gen_ai.operation.name", "chat"),
            text_kv("gen_ai.request.model", "small"),
            text_kv("gen_ai.response.model", "small-2026"),
        ]);
        let agent = with(&[text_kv("gen_ai.operation.name", "invoke_agent")]);
        let older = span(
            1,
            2,
            &[
                text_kv("openinference.span.kind", "LLM"),
                text_kv("llm.model_name", "a\"b"),
                text_kv("llm.token_count.prompt", "5"),
            ],
        );
        let (reducer, metrics) = (reducer(), AgentMetrics::default());
        let request = request("bot", &[chat.clone(), agent, chat, older]);
        let reduced = reducer.reduce(Signal::Traces, &[], request);
        reducer.commit(reduced.rest, &metrics);
        let mut text = String::new();
        metrics.render_prometheus(&mut text);
        for line in [
            "hallow_agent_spans_total 4",
            r#"hallow_agent_calls_total{service="bot",model="small"} 2"#,
            r#"hallow_agent_tokens_total{service="bot",model="small",kind="input"} 200"#,
            r#"hallow_agent_tokens_total{service="bot",model="small",kind="output"} 14"#,
            r#"hallow_agent_tokens_total{service="bot",model="a\"b",kind="input"} 5"#,
            r#"hallow_agent_runs_total{service="bot",agent="bot"} 1"#,
        ] {
            assert!(text.lines().any(|found| found == line), "{line} in {text}");
        }
        assert_eq!(text.matches("hallow_agent_calls_total").count(), 2);
    }

    #[test]
    fn no_more_is_remembered_than_allowed() {
        let reducer = AgentReducer::new(&AgentsConfig {
            max_entries: 1024,
            ..AgentsConfig::default()
        });
        for id in 0..5000u32 {
            let prompt = text_kv("gen_ai.prompt", &format!("{id} ").repeat(200));
            send(&reducer, request("bot", &[span(1, 1, &[prompt])]), 0);
        }
        for shard in &reducer.shards {
            let shard = lock(shard);
            assert_eq!((shard.sent.len(), shard.order.len()), (64, 64));
        }
    }

    proptest! {
        /// Messages are added, dropped from the start, and shared between spans, traces,
        /// attributes and forms.
        #[test]
        fn nothing_is_missing_whatever_was_sent(
            steps in prop::collection::vec(
                (
                    prop::collection::vec("[a-c\"\\\\\n é😀{}\\[\\],:]{0,40}", 0..4),
                    0usize..3,
                    0u8..3,
                    any::<bool>(),
                ),
                1..12,
            ),
        ) {
            let reducer = AgentReducer::new(&AgentsConfig { min_bytes: 128, ..AgentsConfig::default() });
            let (mut sent, mut plain) = (Restorer::default(), Restorer::default());
            let mut messages: Vec<String> = Vec::new();
            for (id, (new, dropped, trace, in_object)) in (1u8..).zip(steps) {
                messages.drain(..dropped.min(messages.len()));
                let last = new.concat().repeat(4);
                for text in new {
                    messages.push(say("user", &text.repeat(id.into())));
                }
                let list = format!("[ {} ]", messages.join(" , "));
                let input = if in_object {
                    format!(r#"{{"model":"m","messages":{list}}}"#)
                } else {
                    list
                };
                let request_of = |item| request("bot", &[item]);
                let name: &[u8] = b"gen_ai.input.messages";
                let spans = request_of(span(trace, id, &[
                    text_kv("gen_ai.input.messages", &input),
                    text_kv("input.value", &last),
                ]));
                let logs = request_of(log(id.into(), "", &any_of(&input), &[
                    message(&[(1, name), (2, &any_of(&input))]),
                    text_kv("input.value", &last),
                ]));
                for (kind, request) in [(Signal::Traces, spans), (Signal::Logs, logs)] {
                    let reduced = send_as(kind, &reducer, request.clone(), 0);
                    prop_assert!(reduced.len() <= request.len());
                    prop_assert_eq!(sent.request(&reduced), plain.request(&request));
                }
            }
        }

        #[test]
        fn text_is_the_same_however_it_was_escaped(text in any::<String>()) {
            let mut quoted = Vec::new();
            push_json_str(&text, &mut quoted);
            prop_assert_eq!(&*unescape(&quoted[1..quoted.len() - 1]), text.as_bytes());
            let units = text.encode_utf16().fold(String::new(), |out, unit| {
                out + &format!("\\u{unit:04x}")
            });
            prop_assert_eq!(&*unescape(units.as_bytes()), text.as_bytes());
        }
    }
}
