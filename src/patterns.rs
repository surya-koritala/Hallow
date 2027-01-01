//! Which logs are new. A route can ask for those only (`only_new`). Its destination then gets the
//! first log of a pattern, the 10th, the 100th and so on, while the archive has all of them.
//!
//! - A log is looked at once, when it arrives, and what is sent is that log. Nothing waits for others.
//! - Two logs have the same pattern if their words are the same. Numbers, ids, addresses and times do
//!   not count. The service, the level, a status, an outcome and the names of the fields do.
//! - Another word makes another pattern, until there are [`MAX_VARIANTS`] of them that are alike.
//!   After that the word is one that changes, like the name of a user. It is still news where a word
//!   is seldom new: a log with it is sent.
//! - Each process decides by itself, and only while the archive takes what it gets.

use crate::cold::ArchiveProof;
use crate::config::LogsConfig;
use crate::destinations::fields::{
    LogFields, RECORD_ATTRIBUTES, for_each_attribute, is_number, value_text,
};
use crate::logs::{
    MAX_LOG_TOKENS, TokenKind, WILDCARD_HASH, classify_token, each_word, hash_bytes,
    hash_without_values, mix64,
};
use crate::pipeline::{AlwaysSendFilters, utf8_floor_boundary};
use crate::tape::EventTape;
use crate::wire::LogRecordView;
use regex_automata::meta::Cache as MetaCache;
use std::borrow::Cow;
use std::collections::{HashMap, hash_map};
use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Instant;

/// So many patterns may be alike before a word in which they differ no longer counts.
const MAX_VARIANTS: usize = 16;
/// A pattern remembers the words of so many places that change, and so many words for each.
const MAX_PLACES: usize = 16;
const MAX_WORDS: u32 = 96;
/// A word is news where fewer than one of so many logs had a new one.
const SELDOM: u64 = 32;
/// Longer logs are always new.
const MAX_TEXT_BYTES: usize = 64 * 1024;
/// The console shows this much of a log.
const MAX_SHOWN_BYTES: usize = 300;
const NONE: u32 = u32::MAX;
const SECOND: u64 = 1_000_000_000;

/// What decides to which pattern a log belongs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LogOf<'a> {
    pub service: &'a [u8],
    pub severity: u8,
    pub timestamp_ns: u64,
    pub text: &'a [u8],
    pub fields: &'a LogFields<'a>,
    /// The outputs of rules that it has, one bit for each.
    pub outputs: u64,
}

/// What all logs of a pattern have in common, whatever becomes of its words.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Head {
    /// The service, level, status and names of the fields, and the words that found no place.
    fixed: u64,
    /// The outputs of rules, one bit for each.
    outputs: u64,
    severity: u8,
    words: u8,
    first: [u64; 3],
}

/// The words of a log, as hashes.
#[derive(Debug, Clone)]
struct LogKey {
    head: Head,
    words: [u64; MAX_LOG_TOKENS],
    /// The level that the text names, or 0.
    level: u8,
    /// It is new without a look at the others: it is very long, or another Hallow sent it already.
    is_new: bool,
}

impl Default for LogKey {
    fn default() -> Self {
        Self {
            head: Head::default(),
            words: [0; MAX_LOG_TOKENS],
            level: 0,
            is_new: false,
        }
    }
}

/// What the name of a field says about its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Message,
    Level,
    /// A status, code or outcome.
    Status,
    Error,
    /// Another Hallow gave it to a log that it sent.
    Mark,
    Other,
}

const COUNT: &[u8] = b"hallow.count";
const PATTERN: &[u8] = b"hallow.pattern";
const JUMP: &[u8] = b"hallow.jump";

fn role_of(name: &[u8]) -> Role {
    if name == COUNT {
        return Role::Mark;
    }
    let last = memchr::memrchr(b'.', name).map_or(name, |dot| &name[dot + 1..]);
    let mut short = [0; 16];
    let Some(start) = short.get_mut(..last.len()) else {
        return Role::Other;
    };
    start.copy_from_slice(last);
    start.make_ascii_lowercase();
    match &short[..last.len()] {
        b"msg" | b"message" | b"log" | b"text" | b"@m" | b"@mt" | b"body" => Role::Message,
        b"level" | b"lvl" | b"severity" | b"loglevel" | b"log_level" | b"levelname" | b"@l" => {
            Role::Level
        }
        b"status" | b"status_code" | b"statuscode" | b"code" | b"outcome" | b"result"
        | b"action" | b"event" | b"event_name" | b"state" | b"exit_code" | b"reason"
        | b"msg_id" => Role::Status,
        b"error" | b"err" | b"exception" | b"error_message" | b"error_type" => Role::Error,
        b"type" | b"name" if name != last => {
            // (`error.type`, `event.name`)
            let of = &name[..name.len() - last.len() - 1];
            match role_of(of) {
                Role::Error => Role::Error,
                Role::Status => Role::Status,
                _ => Role::Other,
            }
        }
        _ => Role::Other,
    }
}

/// The OTLP severity for a level, by its name or its number.
fn severity_of(level: &[u8]) -> Option<u8> {
    let mut short = [0; 11];
    let name = short.get_mut(..level.len())?;
    name.copy_from_slice(level);
    name.make_ascii_lowercase();
    // (the numbers are those of syslog, or those of pino and bunyan)
    Some(match &*name {
        b"trace" | b"10" => 1,
        b"debug" | b"7" | b"20" => 5,
        b"info" | b"information" | b"notice" | b"5" | b"6" | b"30" => 9,
        b"warn" | b"warning" | b"4" | b"40" => 13,
        b"error" | b"err" | b"severe" | b"3" | b"50" => 17,
        b"critical" | b"crit" | b"fatal" | b"alert" | b"emerg" | b"emergency" | b"panic" | b"0"
        | b"1" | b"2" | b"60" => 21,
        _ => return None,
    })
}

/// Whether a value is short enough to be one of a few.
fn is_one_of_few(value: &[u8]) -> bool {
    let has_digit = value.iter().any(u8::is_ascii_digit);
    value.len() <= 3
        || value.len() <= 48
            && classify_token(value, has_digit).kind == TokenKind::Static
            && value.iter().filter(|b| b.is_ascii_digit()).count() <= 3
}

/// Call `take` with the name and the value of each member of a JSON text, also of those inside others.
/// Numbers in lists are left out.
fn each_member<'a>(json: &'a [u8], mut take: impl FnMut(&'a [u8], &'a [u8])) {
    let blank = |at: usize| {
        let rest = json.get(at..).unwrap_or_default();
        at + rest.iter().take_while(|b| b.is_ascii_whitespace()).count()
    };
    let (mut at, mut name) = (0, &[][..]);
    while let Some(quote) = json.get(at..).and_then(|rest| memchr::memchr(b'"', rest)) {
        let start = at + quote + 1;
        let mut end = start;
        loop {
            match memchr::memchr2(b'"', b'\\', json.get(end..).unwrap_or_default()) {
                Some(found) if json[end + found] == b'\\' => end += found + 2,
                Some(found) => break end += found,
                None => break end = json.len(),
            }
        }
        let text = json.get(start..end).unwrap_or_default();
        at = blank(end + 1);
        if json.get(at) != Some(&b':') {
            take(name, text);
            continue;
        }
        name = text;
        at = blank(at + 1);
        if !matches!(json.get(at), None | Some(b'"' | b'{' | b'[')) {
            let ends = |b: &u8| matches!(b, b',' | b'}' | b']') || b.is_ascii_whitespace();
            let len = json[at..].iter().position(ends);
            let value = &json[at..len.map_or(json.len(), |len| at + len)];
            take(name, value);
            at += value.len();
        }
    }
}

/// The name and the text of the message in a log in JSON.
pub(crate) fn message_of(json: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut found = None;
    each_member(json, |name, value| {
        if found.is_none() && !value.is_empty() && role_of(name) == Role::Message {
            found = Some((name, value));
        }
    });
    found
}

/// Whether a log without a level sounds like a problem.
pub(crate) fn sounds_bad(text: &[u8]) -> bool {
    const BAD: [&str; 16] = [
        "error",
        "fail",
        "fatal",
        "panic",
        "exception",
        "critical",
        "warn",
        "traceback",
        "denied",
        "refused",
        "timeout",
        "timed out",
        "killed",
        "abort",
        "corrupt",
        "out of memory",
    ];
    let is_bad = |text: &[u8]| {
        let text = String::from_utf8_lossy(text).to_ascii_lowercase();
        BAD.iter().any(|word| text.contains(word))
    };
    if text.first() != Some(&b'{') {
        return is_bad(text);
    }
    let mut found = false;
    each_member(text, |name, value| {
        let is_none = matches!(value, b"" | b"null" | b"false" | b"0" | b"none");
        found |= is_bad(value) || (role_of(name) == Role::Error && !is_none);
    });
    found
}

impl LogKey {
    fn read(&mut self, log: &LogOf<'_>) {
        self.head = Head {
            fixed: hash_bytes(log.service),
            outputs: log.outputs,
            severity: log.severity,
            ..Head::default()
        };
        self.level = 0;
        self.is_new = log.text.len() > MAX_TEXT_BYTES;
        if self.is_new {
            return;
        }
        if log.text.first() == Some(&b'{') {
            self.read_json(log.text);
        } else {
            self.read_text(log.text);
        }
        for (name, value) in log.fields.list {
            self.read_field(name, value);
        }
        if let Some(header) = log.fields.syslog {
            header.for_each(|name, value| self.read_field(name, &value.text()));
        }
        for_each_attribute(log.fields.record, RECORD_ATTRIBUTES, |name, value| {
            self.read_attribute(name, value);
        });
        for (name, value) in log.fields.of_tape() {
            self.read_field(name, &value.text());
        }
        let words = usize::from(self.head.words);
        for (to, word) in self.head.first.iter_mut().zip(&self.words[..words]) {
            *to = *word;
        }
    }

    fn read_text(&mut self, text: &[u8]) {
        let (mut before, mut at): (&[u8], _) = (&[], 0);
        each_word(text, MAX_TEXT_BYTES, |word, has_digit| {
            let token = classify_token(word, has_digit);
            match token.kind {
                TokenKind::Wildcard => {
                    let is_status = word.len() <= 3
                        && (before.starts_with(b"HTTP/")
                            || role_of(before) == Role::Status
                            || [&b"returned"[..], b"response", b"responded", b"exit"]
                                .iter()
                                .any(|name| before.eq_ignore_ascii_case(name)));
                    if is_status {
                        self.fix(STATUS, hash_bytes(word));
                    }
                }
                TokenKind::KeyWildcard => {
                    let name = &token.bytes[..token.bytes.len() - 1];
                    self.read_value(role_of(name), name, &word[token.bytes.len()..]);
                }
                TokenKind::Static if at < 8 && !has_digit => self.find_level(word),
                TokenKind::Static => {}
            }
            self.add(token.hash);
            (before, at) = (word, at + 1);
            true
        });
    }

    /// Whether a word at the start of a text is a level (`WARN`, `level=warn`).
    fn find_level(&mut self, word: &[u8]) {
        if let Some(sep) = memchr::memchr2(b'=', b':', word) {
            let (name, value) = (&word[..sep], &word[sep + 1..]);
            self.read_value(role_of(name), name, crate::logs::trim_edge_punct(value));
        } else if self.level == 0
            && word.iter().all(u8::is_ascii_uppercase)
            && let Some(severity) = severity_of(word)
        {
            self.level = severity;
            self.fix(LEVEL, u64::from(severity));
        }
    }

    fn read_json(&mut self, text: &[u8]) {
        let mut has_message = false;
        each_member(text, |name, value| {
            let role = role_of(name);
            self.fix(hash_bytes(name), 1);
            if role == Role::Message {
                has_message = true;
                each_word(value, MAX_TEXT_BYTES, |word, has_digit| {
                    self.add(classify_token(word, has_digit).hash);
                    true
                });
            } else {
                self.read_value(role, name, value);
            }
        });
        if !has_message {
            each_member(text, |name, value| {
                let has_digit = value.iter().any(u8::is_ascii_digit);
                let value = classify_token(value, has_digit).hash;
                self.add(mix64(hash_bytes(name) ^ value.rotate_left(17)));
            });
        }
    }

    fn read_field(&mut self, name: &[u8], value: &[u8]) {
        self.fix(hash_bytes(name), 1);
        self.read_value(role_of(name), name, value);
    }

    /// `value` is an `AnyValue`.
    fn read_attribute(&mut self, name: &[u8], value: &[u8]) {
        let role = role_of(name);
        self.fix(hash_bytes(name), 1);
        // (yes / no is field 2)
        if role != Role::Other || value.first() == Some(&(2 << 3)) || !is_number(value) {
            let text = value_text(value);
            if matches!(text, Cow::Borrowed(_)) || role != Role::Other || text.len() <= 5 {
                self.read_value(role, name, &text);
            }
        }
    }

    /// Of most fields only the name counts, and whether the value is yes or no.
    fn read_value(&mut self, role: Role, name: &[u8], value: &[u8]) {
        let counts = match role {
            Role::Level => {
                if self.level == 0 {
                    self.level = severity_of(value).unwrap_or_default();
                }
                true
            }
            Role::Status => is_one_of_few(value),
            Role::Error => {
                self.fix(hash_bytes(name), hash_without_values(value));
                false
            }
            Role::Mark => {
                self.is_new = true;
                false
            }
            Role::Message | Role::Other => matches!(value, b"true" | b"false"),
        };
        if counts {
            self.fix(hash_bytes(name), hash_bytes(value));
        }
    }

    fn add(&mut self, word: u64) {
        match self.words.get_mut(usize::from(self.head.words)) {
            Some(place) => {
                *place = word;
                self.head.words += 1;
            }
            None => self.head.fixed = mix64(self.head.fixed ^ word),
        }
    }

    /// Something that always tells two logs apart, in any order.
    fn fix(&mut self, name: u64, value: u64) {
        let of = mix64(name ^ value.rotate_left(29));
        self.head.fixed = self.head.fixed.wrapping_add(of);
    }

    fn words(&self) -> &[u64] {
        &self.words[..usize::from(self.head.words)]
    }

    /// The same for all logs that can have the same pattern.
    fn hash(&self) -> u64 {
        self.hash_of(&self.head.first) ^ self.head.outputs.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    /// The name of its pattern. All machines that see this log first give it the same one.
    fn pattern(&self) -> u64 {
        self.hash_of(self.words())
    }

    fn hash_of(&self, words: &[u64]) -> u64 {
        let of = u64::from(self.head.severity) << 8 | u64::from(self.head.words);
        let start = mix64(self.head.fixed ^ of);
        words.iter().fold(start, |hash, word| mix64(hash ^ word))
    }
}

/// Names for [`LogKey::fix`] of what has none in the text.
const STATUS: u64 = 1;
const LEVEL: u64 = 2;

/// How often a pattern came, and when one of its logs is sent.
#[derive(Debug, Clone, Copy, Default)]
struct Run {
    /// Logs since the pattern was last new.
    count: u64,
    /// The log with this number is sent.
    due: u64,
    first_ns: u64,
    last_ns: u64,
    sent_ns: u64,
    /// Logs of the last seconds and of the last minutes. Older ones count less and less.
    short: f64,
    long: f64,
    /// There are more than usual, and one was sent for that.
    is_up: bool,
}

/// A log that is sent although it is not the first of its pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Again {
    pub pattern: u64,
    /// So many came since the pattern was last new, with this one.
    pub count: u64,
    /// So many times more than usual come now.
    pub jump: Option<u32>,
}

impl Again {
    /// The fields that say this in the log.
    pub(crate) fn fields(&self) -> Vec<(&'static [u8], String)> {
        let mut out: Vec<(&[u8], String)> = vec![
            (COUNT, self.count.to_string()),
            (PATTERN, format!("{:016x}", self.pattern)),
        ];
        if let Some(times) = self.jump {
            out.push((JUMP, times.to_string()));
        }
        out
    }
}

impl Run {
    const SHORT: f64 = 10.0;
    const LONG: f64 = 600.0;
    /// So many times more than usual are news.
    const JUMP: f64 = 10.0;
    /// Fewer logs than this are no jump.
    const FEW: f64 = 20.0;

    #[allow(clippy::cast_precision_loss)]
    fn seconds(from_ns: u64, to_ns: u64) -> f64 {
        to_ns.saturating_sub(from_ns) as f64 / SECOND as f64
    }

    #[allow(clippy::cast_precision_loss)]
    fn add(&mut self, logs: u64, now_ns: u64) {
        if logs == 0 {
            return;
        }
        let passed = Self::seconds(self.last_ns, now_ns);
        self.short = self.short * (-passed / Self::SHORT).exp2() + logs as f64;
        self.long = self.long * (-passed / Self::LONG).exp2() + logs as f64;
        self.count += logs;
        self.last_ns = self.last_ns.max(now_ns);
    }

    /// Count a log that comes now. Returns `None` for one more like those before, and otherwise its
    /// number and whether there are many more than usual.
    fn look(&mut self, now_ns: u64, quiet_ns: u64) -> Option<(u64, Option<u32>)> {
        if self.count == 0 || now_ns.saturating_sub(self.last_ns) >= quiet_ns {
            *self = Self {
                due: 10,
                first_ns: now_ns,
                last_ns: now_ns,
                sent_ns: now_ns,
                ..Self::default()
            };
            self.add(1, now_ns);
            return Some((1, None));
        }
        self.add(1, now_ns);
        let jump = self.jump(now_ns);
        let is_due = self.count >= self.due || now_ns.saturating_sub(self.sent_ns) >= quiet_ns;
        if !is_due && jump.is_none() {
            return None;
        }
        self.due = 10;
        while self.due <= self.count {
            self.due = self.due.saturating_mul(10);
        }
        self.sent_ns = now_ns;
        Some((self.count, jump))
    }

    /// How many times more than usual come now, once when that starts.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn jump(&mut self, now_ns: u64) -> Option<u32> {
        let age = Self::seconds(self.first_ns, now_ns);
        if age < 60.0 {
            return None;
        }
        let rate = |logs: f64, half: f64| logs / half / (1.0 - (-age / half).exp2());
        let times = rate(self.short, Self::SHORT) / rate(self.long, Self::LONG);
        if self.is_up {
            self.is_up = times > Self::JUMP / 3.0;
            return None;
        }
        self.is_up = times > Self::JUMP && self.short >= Self::FEW;
        self.is_up.then_some(times as u32)
    }
}

/// The words that came at one place of a pattern, where they change.
#[derive(Debug)]
struct Place {
    at: usize,
    count: AtomicU32,
    /// Parts of their hashes, each at the first free place from where it belongs. 0 is free.
    words: [AtomicU32; 128],
}

impl Place {
    fn new(at: usize) -> Self {
        Self {
            at,
            count: AtomicU32::new(0),
            words: [const { AtomicU32::new(0) }; 128],
        }
    }

    /// Whether there are so many that another one says nothing.
    fn is_full(&self) -> bool {
        self.count.load(Relaxed) >= MAX_WORDS
    }

    /// Where a word is, or where it can be put.
    #[allow(clippy::cast_possible_truncation)]
    fn find(&self, word: u64) -> Result<(), (&AtomicU32, u32)> {
        let part = (word >> 32) as u32 | 1;
        let mut at = word as usize % self.words.len();
        loop {
            match self.words[at].load(Relaxed) {
                0 => return Err((&self.words[at], part)),
                same if same == part => return Ok(()),
                _ => at = (at + 1) % self.words.len(),
            }
        }
    }

    /// Returns whether the word is one more.
    fn add(&self, word: u64) -> bool {
        let Err((free, part)) = self.find(word) else {
            return false;
        };
        free.store(part, Relaxed);
        self.count.fetch_add(1, Relaxed);
        true
    }
}

/// The places of a pattern whose words change. Sessions look at them without a lock, and only change
/// them with the lock of the table.
#[derive(Debug, Default)]
struct Places(Vec<Place>);

impl Places {
    /// Whether all words of a log came before, or are at places where that says nothing.
    #[inline]
    fn know(&self, words: &[u64]) -> bool {
        let mut places = self.0.iter();
        places.all(|place| place.is_full() || place.find(words[place.at]).is_ok())
    }

    /// Remember the words of a log. Returns whether one is news, after `logs` of the pattern.
    fn learn(&self, words: &[u64], logs: u64) -> bool {
        let mut news = false;
        for place in self.0.iter().filter(|place| !place.is_full()) {
            let before = u64::from(place.count.load(Relaxed));
            news |= place.add(words[place.at]) && logs >= SELDOM * before;
        }
        news
    }

    /// The same places without their words, and then those in `more`.
    fn and(&self, more: impl Iterator<Item = usize>) -> Self {
        let places = self.0.iter().map(|place| place.at).chain(more);
        Self(places.take(MAX_PLACES).map(Place::new).collect())
    }
}

/// A pattern and its place in the table.
#[derive(Debug)]
struct Slot {
    in_use: bool,
    /// Another one for each pattern that this place had.
    id: u64,
    pattern: u64,
    head: Head,
    words: [u64; MAX_LOG_TOKENS],
    changing: Option<Arc<Places>>,
    run: Run,
    /// All logs of this pattern so far, and those of them that were sent.
    total: u64,
    sent: u64,
    /// It has no level, but sounds like a problem.
    is_bad: bool,
    service: String,
    /// The start of its first log.
    text: String,
    /// Sessions that still have logs to add. The pattern stays until then.
    holds: u32,
    prev: u32,
    next: u32,
}

impl Slot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            id: 0,
            pattern: 0,
            head: Head {
                fixed: 0,
                outputs: 0,
                severity: 0,
                words: 0,
                first: [0; 3],
            },
            words: [0; MAX_LOG_TOKENS],
            changing: None,
            run: Run {
                count: 0,
                due: 0,
                first_ns: 0,
                last_ns: 0,
                sent_ns: 0,
                short: 0.0,
                long: 0.0,
                is_up: false,
            },
            total: 0,
            sent: 0,
            is_bad: false,
            service: String::new(),
            text: String::new(),
            holds: 0,
            prev: NONE,
            next: NONE,
        }
    }

    fn words(&self) -> &[u64] {
        &self.words[..usize::from(self.head.words)]
    }
}

/// Whether a log with these words has the pattern.
fn fits(pattern: &[u64], words: &[u64]) -> bool {
    let mut both = pattern.iter().zip(words);
    both.all(|(pattern, word)| pattern == word || *pattern == WILDCARD_HASH)
}

/// A pattern for the console.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PatternRow {
    pub pattern: String,
    pub service: String,
    pub severity: u8,
    /// The start of its first log.
    pub text: String,
    pub logs: u64,
    pub sent: u64,
}

/// The patterns that a machine tells its leader about.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PatternsReport {
    /// Some destination gets only new logs.
    pub on: bool,
    /// The archive takes everything now. Until it does, all logs are sent.
    pub is_safe: bool,
    pub patterns: Vec<PatternRow>,
}

/// What some machines say about their patterns, for the console. Those with the most logs come first.
pub(crate) fn patterns_json(reports: &[PatternsReport]) -> String {
    const MOST: usize = 100;
    let mut all: HashMap<&str, (PatternRow, u32)> = HashMap::new();
    for row in reports.iter().flat_map(|report| &report.patterns) {
        match all.entry(&row.pattern) {
            hash_map::Entry::Vacant(place) => drop(place.insert((row.clone(), 1))),
            hash_map::Entry::Occupied(mut same) => {
                let (sum, machines) = same.get_mut();
                sum.logs += row.logs;
                sum.sent += row.sent;
                *machines += 1;
            }
        }
    }
    let mut all: Vec<_> = all.into_values().collect();
    all.sort_unstable_by(|(a, _), (b, _)| {
        let most = b.logs.cmp(&a.logs);
        most.then_with(|| a.pattern.cmp(&b.pattern))
    });
    all.truncate(MOST);
    let rows = all.into_iter().map(|(row, machines)| {
        let mut row = serde_json::json!(row);
        row["machines"] = machines.into();
        row
    });
    let on = || reports.iter().filter(|report| report.on);
    serde_json::json!({
        "patterns": rows.collect::<Vec<_>>(),
        "machines": reports.len(),
        "machines_on": on().count(),
        "machines_safe": on().filter(|report| report.is_safe).count(),
    })
    .to_string()
}

/// The patterns of a part of the logs, in fixed memory: those that did not come for the longest time
/// make room for new ones.
#[derive(Debug)]
struct PatternTable {
    max_patterns: usize,
    quiet_ns: u64,
    similarity: f64,
    max_alike: usize,
    slots: Vec<Slot>,
    free: Vec<u32>,
    buckets: HashMap<Head, Vec<u32>>,
    /// The one that came last, and the one that did not come for the longest time.
    newest: u32,
    oldest: u32,
    made: u64,
    evicted: u64,
}

impl PatternTable {
    fn new(cfg: &LogsConfig, max_patterns: usize) -> Self {
        let mut table = Self {
            max_patterns,
            quiet_ns: 0,
            similarity: 0.0,
            max_alike: 0,
            slots: Vec::new(),
            free: Vec::new(),
            buckets: HashMap::new(),
            newest: NONE,
            oldest: NONE,
            made: 0,
            evicted: 0,
        };
        table.configure(cfg);
        table
    }

    fn configure(&mut self, cfg: &LogsConfig) {
        let quiet = cfg.quiet_after.as_duration().as_nanos();
        self.quiet_ns = u64::try_from(quiet).unwrap_or(u64::MAX);
        self.similarity = cfg.similarity_threshold;
        self.max_alike = cfg.max_children_per_node.max(MAX_VARIANTS + 1);
    }

    /// The memory is taken when the first pattern comes, all at once.
    #[allow(clippy::cast_possible_truncation)]
    fn make_room(&mut self) {
        if self.slots.is_empty() {
            self.slots.resize_with(self.max_patterns, Slot::empty);
            self.free = (0..self.max_patterns as u32).rev().collect();
            self.buckets.reserve(self.max_patterns);
        }
    }

    /// Put away every pattern: nothing is known of any log.
    fn clear(&mut self) {
        let (max, made, evicted) = (self.max_patterns, self.made, self.evicted);
        if !self.slots.is_empty() && self.slots.iter().all(|slot| slot.holds == 0) {
            *self = Self {
                slots: Vec::new(),
                free: Vec::new(),
                buckets: HashMap::new(),
                newest: NONE,
                oldest: NONE,
                max_patterns: max,
                made,
                evicted,
                ..*self
            };
        }
    }

    const fn active(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    /// The place of the pattern of a log, or `None` when there is no room for a new one.
    fn find_or_add(&mut self, key: &LogKey, log: &LogOf<'_>) -> Option<u32> {
        self.make_room();
        let words = key.words();
        let (mut alike, mut best, mut most) = (0, None, 0);
        for &at in self.buckets.get(&key.head).into_iter().flatten() {
            let pattern = self.slots[at as usize].words();
            if fits(pattern, words) {
                self.touch(at);
                return Some(at);
            }
            let same = pattern.iter().zip(words).filter(|(a, b)| a == b).count();
            #[allow(clippy::cast_precision_loss)]
            if same as f64 >= self.similarity * words.len() as f64 {
                alike += 1;
                if same > most {
                    (best, most) = (Some(at), same);
                }
            }
        }
        if alike >= MAX_VARIANTS
            && let Some(at) = best
        {
            let slot = &mut self.slots[at as usize];
            let mut changing = Vec::new();
            for (at, (pattern, word)) in slot.words.iter_mut().zip(words).enumerate() {
                if pattern != word && *pattern != WILDCARD_HASH {
                    changing.push((at, *pattern));
                    *pattern = WILDCARD_HASH;
                }
            }
            let known = slot.changing.take().unwrap_or_default();
            let places = known.and(changing.iter().map(|(at, _)| *at));
            for (old, new) in known.0.iter().zip(&places.0) {
                for (from, to) in old.words.iter().zip(&new.words) {
                    to.store(from.load(Relaxed), Relaxed);
                }
                new.count.store(old.count.load(Relaxed), Relaxed);
            }
            for (at, word) in changing {
                if let Some(place) = places.0.iter().find(|place| place.at == at) {
                    place.add(word);
                }
            }
            slot.changing = Some(Arc::new(places));
            // (this log has a word that none before it had)
            slot.run.due = slot.run.count + 1;
            self.touch(at);
            return Some(at);
        }
        self.add(key, log)
    }

    fn add(&mut self, key: &LogKey, log: &LogOf<'_>) -> Option<u32> {
        let is_full = |bucket: &&Vec<u32>| bucket.len() >= self.max_alike;
        let at = if let Some(bucket) = self.buckets.get(&key.head).filter(is_full) {
            let of = |at: &&u32| self.slots[**at as usize].run.last_ns;
            let idle = |at: &&u32| self.slots[**at as usize].holds == 0;
            let oldest = *bucket.iter().filter(idle).min_by_key(of)?;
            self.evict(oldest)
        } else if let Some(free) = self.free.pop() {
            free
        } else {
            let mut at = self.oldest;
            while at != NONE && self.slots[at as usize].holds > 0 {
                at = self.slots[at as usize].prev;
            }
            if at == NONE {
                return None;
            }
            self.evict(at)
        };
        self.made += 1;
        let shown = |text: &[u8]| {
            let end = utf8_floor_boundary(text, MAX_SHOWN_BYTES);
            String::from_utf8_lossy(&text[..end]).into_owned()
        };
        let slot = &mut self.slots[at as usize];
        *slot = Slot {
            in_use: true,
            id: mix64(key.hash() ^ self.made),
            pattern: key.pattern(),
            head: key.head,
            words: key.words,
            is_bad: log.severity == 0 && key.level == 0 && sounds_bad(log.text),
            service: shown(log.service),
            text: shown(log.text),
            ..Slot::empty()
        };
        self.buckets.entry(key.head).or_default().push(at);
        self.link(at);
        Some(at)
    }

    /// Make the place of a pattern free.
    fn evict(&mut self, at: u32) -> u32 {
        self.unlink(at);
        let slot = &mut self.slots[at as usize];
        slot.in_use = false;
        let head = slot.head;
        if let Some(bucket) = self.buckets.get_mut(&head) {
            bucket.retain(|other| *other != at);
            if bucket.is_empty() {
                self.buckets.remove(&head);
            }
        }
        self.evicted += 1;
        at
    }

    fn link(&mut self, at: u32) {
        let after = std::mem::replace(&mut self.newest, at);
        (self.slots[at as usize].prev, self.slots[at as usize].next) = (NONE, after);
        match self.slots.get_mut(after as usize) {
            Some(after) => after.prev = at,
            None => self.oldest = at,
        }
    }

    fn unlink(&mut self, at: u32) {
        let (prev, next) = (self.slots[at as usize].prev, self.slots[at as usize].next);
        match self.slots.get_mut(prev as usize) {
            Some(prev) => prev.next = next,
            None => self.newest = next,
        }
        match self.slots.get_mut(next as usize) {
            Some(next) => next.prev = prev,
            None => self.oldest = prev,
        }
    }

    fn touch(&mut self, at: u32) {
        if self.newest != at {
            self.unlink(at);
            self.link(at);
        }
    }
}

/// The patterns of all logs, in several tables so that cores do not wait for each other.
#[derive(Debug)]
pub struct Patterns {
    tables: Vec<Mutex<PatternTable>>,
    /// Without an archive every log is new.
    proof: Option<ArchiveProof>,
    origin: Instant,
    /// What sessions that have no logs now know.
    idle: Mutex<Vec<Known>>,
    always_send: RwLock<Arc<AlwaysSendFilters>>,
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Patterns {
    const MAX_IDLE: usize = 16;

    pub fn new(cfg: &LogsConfig, tables: usize, proof: Option<ArchiveProof>) -> Self {
        let tables = tables.max(1);
        let most = (cfg.max_templates / tables).max(64);
        let table = |_| Mutex::new(PatternTable::new(cfg, most));
        let always_send =
            Arc::new(AlwaysSendFilters::compile(&cfg.always_send).unwrap_or_default());
        Self {
            tables: (0..tables).map(table).collect(),
            proof,
            origin: Instant::now(),
            idle: Mutex::default(),
            always_send: RwLock::new(always_send),
        }
    }

    /// Take other settings. `is_on` says whether a route asks for new logs only.
    pub fn configure(&self, cfg: &LogsConfig, is_on: bool) {
        let compiled = Arc::new(AlwaysSendFilters::compile(&cfg.always_send).unwrap_or_default());
        *self
            .always_send
            .write()
            .unwrap_or_else(PoisonError::into_inner) = compiled;
        for table in &self.tables {
            let mut table = lock(table);
            table.configure(cfg);
            if !is_on {
                table.clear();
            }
        }
    }

    pub(crate) fn always_send(&self) -> Arc<AlwaysSendFilters> {
        Arc::clone(
            &self
                .always_send
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub(crate) fn always_send_reads_fields(&self) -> bool {
        self.always_send
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .reads_fields()
    }

    /// How many patterns there are, and how many had to make room for others.
    pub fn counts(&self) -> (usize, u64) {
        self.tables.iter().fold((0, 0), |(active, evicted), table| {
            let table = lock(table);
            (active + table.active(), evicted + table.evicted)
        })
    }

    pub fn report(&self, on: bool) -> PatternsReport {
        const MOST: usize = 50;
        PatternsReport {
            on,
            is_safe: self.is_safe(),
            patterns: self.top(MOST),
        }
    }

    /// Whether logs may be held back now.
    fn is_safe(&self) -> bool {
        self.proof.as_ref().is_some_and(ArchiveProof::holds)
    }

    /// Those with the most logs.
    pub fn top(&self, most: usize) -> Vec<PatternRow> {
        let mut all = Vec::new();
        for table in &self.tables {
            let table = lock(table);
            let slots = table.slots.iter().filter(|slot| slot.in_use);
            all.extend(slots.map(|slot| PatternRow {
                pattern: format!("{:016x}", slot.pattern),
                service: slot.service.clone(),
                severity: slot.head.severity,
                text: slot.text.clone(),
                logs: slot.total,
                sent: slot.sent,
            }));
        }
        all.sort_unstable_by(|a, b| b.logs.cmp(&a.logs).then_with(|| a.pattern.cmp(&b.pattern)));
        all.truncate(most);
        all
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn table_of(&self, hash: u64) -> &Mutex<PatternTable> {
        &self.tables[(hash % self.tables.len() as u64) as usize]
    }
}

const NOWHERE: usize = usize::MAX;

/// A pattern that a session knows.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct Entry {
    head: Head,
    words: Vec<u64>,
    changing: Option<Arc<Places>>,
    slot: u32,
    id: u64,
    /// The pattern lost its place.
    is_gone: bool,
    /// Every log of it is sent.
    is_bad: bool,
    is_held: bool,
    /// So many more logs are like those before.
    left: u64,
    /// Logs that the table does not know of yet, and those of this session that it does.
    more: u64,
    counted: u64,
    was_sent: bool,
    /// One was sent for a word in it.
    had_news: bool,
    hash: u64,
    /// The next entry with the same place in `Known::first`.
    next: usize,
}

/// The patterns that a session knows, so that it does not have to lock a table for each log.
#[derive(Default)]
struct Known {
    entries: Vec<Entry>,
    /// The first entry for some of the bits of a hash.
    first: Vec<usize>,
    /// The entries that hold their place in the table.
    held: Vec<usize>,
    key: LogKey,
    always_id: u64,
    always_caches: Vec<MetaCache>,
    tape: Option<EventTape>,
}

impl fmt::Debug for Known {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Known")
            .field("entries", &self.entries.len())
            .field("held", &self.held.len())
            .field("always_id", &self.always_id)
            .finish_non_exhaustive()
    }
}

impl Known {
    /// With more entries than this, it starts again.
    const MOST: usize = 4096;

    #[allow(clippy::cast_possible_truncation)]
    const fn place(&self, hash: u64) -> usize {
        (hash >> 32) as usize & (self.first.len() - 1)
    }

    /// The entries for a hash, in the order of the table.
    #[inline]
    fn chain(&self, hash: u64) -> impl Iterator<Item = usize> {
        let entry = |at: usize| (at != NOWHERE).then_some(at);
        let first = entry(self.first[self.place(hash)]);
        std::iter::successors(first, move |&at| entry(self.entries[at].next))
    }

    /// Take over what `table` has for logs like the one in `self.key`.
    fn learn(&mut self, hash: u64, table: &PatternTable) {
        for &slot in table.buckets.get(&self.key.head).into_iter().flatten() {
            let pattern = &table.slots[slot as usize];
            let mut last = NOWHERE;
            let known = self.chain(hash).find(|&at| {
                last = at;
                self.entries[at].id == pattern.id
            });
            if let Some(at) = known {
                self.entries[at].words.copy_from_slice(pattern.words());
                self.entries[at].changing.clone_from(&pattern.changing);
                continue;
            }
            let at = self.entries.len();
            self.entries.push(Entry {
                head: pattern.head,
                words: pattern.words().to_vec(),
                changing: pattern.changing.clone(),
                slot,
                id: pattern.id,
                is_gone: false,
                is_bad: pattern.is_bad,
                is_held: false,
                left: 0,
                more: 0,
                counted: 0,
                was_sent: false,
                had_news: false,
                hash,
                next: NOWHERE,
            });
            if last == NOWHERE {
                let place = self.place(hash);
                self.first[place] = at;
            } else {
                self.entries[last].next = at;
            }
        }
    }

    /// Get ready for a session. No entry is held now.
    fn make_room(&mut self) {
        if self.first.is_empty() || self.entries.len() > Self::MOST {
            self.entries.clear();
            self.first.clear();
            self.first.resize(Self::MOST, NOWHERE);
        }
    }
}

/// What a log is to those that only want new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    New,
    /// It is sent too, and says how many there are.
    Again(Again),
    /// It is like others before it, and only the archive gets it.
    Repeat,
}

/// Tells logs that are never held back from the others.
#[derive(Default)]
pub(crate) struct AlwaysSent {
    /// Logs with at least this severity are. 0 = none for that.
    from: u8,
    always_send: AlwaysSendFilters,
    always_id: u64,
    always_caches: Vec<MetaCache>,
    tape: Option<EventTape>,
    key: LogKey,
}

impl fmt::Debug for AlwaysSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlwaysSent")
            .field("from", &self.from)
            .field("always_send", &self.always_send)
            .finish_non_exhaustive()
    }
}

impl AlwaysSent {
    pub(crate) fn new(cfg: &LogsConfig) -> Self {
        Self {
            from: cfg.always_send_severity,
            always_send: AlwaysSendFilters::compile(&cfg.always_send).unwrap_or_default(),
            always_id: 0,
            always_caches: Vec::new(),
            tape: None,
            key: LogKey::default(),
        }
    }

    pub(crate) fn has(&mut self, log: &LogRecordView<'_>) -> bool {
        let fields = LogFields::of(log);
        let of = LogOf {
            service: log.service_name,
            severity: log.severity_number,
            timestamp_ns: log.time_unix_nano,
            text: log.body,
            fields: &fields,
            outputs: 0,
        };
        self.key.read(&of);
        let is_problem = match (log.severity_number, self.key.level) {
            (0, 0) => sounds_bad(log.body),
            (0, level) | (level, _) => level >= self.from,
        };
        self.key.is_new
            || (self.from > 0 && is_problem)
            || (!self.always_send.is_empty()
                && eval_always_send(
                    &self.always_send,
                    &mut self.always_id,
                    &mut self.always_caches,
                    &mut self.tape,
                    &of,
                    None,
                ))
    }
}

#[inline(never)]
fn eval_always_send(
    always_send: &AlwaysSendFilters,
    always_id: &mut u64,
    caches: &mut Vec<MetaCache>,
    scratch_tape: &mut Option<EventTape>,
    log: &LogOf<'_>,
    tape: Option<(&EventTape, usize)>,
) -> bool {
    if *always_id != always_send.id() {
        *caches = always_send.create_caches();
        *always_id = always_send.id();
    }
    if always_send.can_eval_direct() {
        always_send.matches_log(log, caches)
    } else if let Some((tape, ev)) = tape {
        always_send.matches_tape(tape, ev, caches)
    } else {
        let tape = scratch_tape.get_or_insert_with(|| EventTape::with_capacity(4 * 1024, 64, 4));
        always_send.matches_log_on_tape(log, tape, caches)
    }
}

/// Looks at logs one after the other. Dropping it tells the tables of all of them.
#[derive(Debug)]
pub(crate) struct Session {
    patterns: Arc<Patterns>,
    known: Known,
    always_send: Arc<AlwaysSendFilters>,
    now_ns: u64,
    /// Logs with at least this severity are always new. 0 = none are.
    always_from: u8,
    is_proven: bool,
    /// The request may still be refused, and then nothing of it counts.
    pub refusable: bool,
}

impl Session {
    pub(crate) fn new(patterns: &Arc<Patterns>, always_from: u8, refusable: bool) -> Self {
        let mut known = lock(&patterns.idle).pop().unwrap_or_default();
        known.make_room();
        let always_send = patterns.always_send();
        if always_send.is_empty() && (known.always_id != 0 || known.tape.is_some()) {
            known.always_id = 0;
            known.always_caches.clear();
            known.tape = None;
        }
        Self {
            now_ns: patterns.now_ns(),
            is_proven: patterns.is_safe(),
            patterns: Arc::clone(patterns),
            known,
            always_send,
            always_from,
            refusable,
        }
    }

    pub(crate) fn always_send_reads_source(&self) -> bool {
        self.always_send.reads_source()
    }

    #[inline]
    pub(crate) fn see(&mut self, log: &LogOf<'_>) -> Seen {
        self.see_with_tape(log, None)
    }

    #[inline]
    pub(crate) fn see_with_tape(
        &mut self,
        log: &LogOf<'_>,
        tape: Option<(&EventTape, usize)>,
    ) -> Seen {
        let always_from = self.always_from;
        let is_high = |severity: u8| always_from > 0 && severity >= always_from;
        if !self.is_proven || is_high(log.severity) {
            return Seen::New;
        }
        let known = &mut self.known;
        known.key.read(log);
        if known.key.is_new || (log.severity == 0 && is_high(known.key.level)) {
            return Seen::New;
        }
        let hash = known.key.hash();
        let (head, words) = (&known.key.head, known.key.words());
        let found = known.chain(hash).find(|&at| {
            let entry = &known.entries[at];
            !entry.is_gone && entry.head == *head && fits(&entry.words, words)
        });
        if let Some(at) = found {
            let fast_hit = {
                let entry = &self.known.entries[at];
                entry.left > 0
                    && (entry.is_bad
                        || entry
                            .changing
                            .as_ref()
                            .is_none_or(|all| all.know(self.known.key.words())))
            };
            if fast_hit {
                if self.known.entries[at].is_bad {
                    let entry = &mut self.known.entries[at];
                    entry.left -= 1;
                    entry.more += 1;
                    return Seen::New;
                }
                if !self.always_send.is_empty()
                    && eval_always_send(
                        &self.always_send,
                        &mut self.known.always_id,
                        &mut self.known.always_caches,
                        &mut self.known.tape,
                        log,
                        tape,
                    )
                {
                    return Seen::New;
                }
                let entry = &mut self.known.entries[at];
                entry.left -= 1;
                entry.more += 1;
                return Seen::Repeat;
            }
        }
        self.look_up(hash, found, log, tape)
    }

    /// Ask the table about a log.
    #[inline(never)]
    fn look_up(
        &mut self,
        hash: u64,
        found: Option<usize>,
        log: &LogOf<'_>,
        tape: Option<(&EventTape, usize)>,
    ) -> Seen {
        let known = &mut self.known;
        let mut table = lock(self.patterns.table_of(hash));
        let found = found.filter(|&at| {
            let entry = &mut known.entries[at];
            let slot = table.slots.get(entry.slot as usize);
            entry.is_gone = slot.is_none_or(|slot| !slot.in_use || slot.id != entry.id);
            !entry.is_gone
        });
        let at = if let Some(at) = found {
            table.touch(known.entries[at].slot);
            at
        } else {
            let Some(slot) = table.find_or_add(&known.key, log) else {
                return Seen::New;
            };
            let id = table.slots[slot as usize].id;
            known.learn(hash, &table);
            let mut chain = known.chain(hash);
            let Some(at) = chain.find(|&at| known.entries[at].id == id) else {
                return Seen::New;
            };
            at
        };
        let entry = &mut known.entries[at];
        let quiet_ns = table.quiet_ns;
        let slot = &mut table.slots[entry.slot as usize];
        if !entry.is_held {
            entry.is_held = true;
            slot.holds += 1;
            known.held.push(at);
        }
        let more = std::mem::take(&mut entry.more);
        entry.counted += more + 1;
        slot.total += more + 1;
        slot.run.add(more, self.now_ns);
        let run_before = slot.run;
        entry.is_bad &= self.always_from > 0;
        if entry.is_bad {
            slot.sent += more + 1;
            entry.left = u64::MAX;
            return Seen::New;
        }
        let mut is_news = false;
        if let Some(all) = &slot.changing {
            is_news = all.learn(known.key.words(), slot.total);
            entry.had_news |= is_news;
            let is_same = |own: &Arc<Places>| Arc::ptr_eq(own, all);
            if !entry.changing.as_ref().is_some_and(is_same) {
                entry.changing = Some(Arc::clone(all));
                entry.words.copy_from_slice(slot.words());
            }
        }
        let seen = match slot.run.look(self.now_ns, quiet_ns) {
            None if is_news => Seen::New,
            None => Seen::Repeat,
            Some((1, _)) => Seen::New,
            Some((count, jump)) => Seen::Again(Again {
                pattern: slot.pattern,
                count,
                jump,
            }),
        };
        if seen == Seen::Repeat
            && !self.always_send.is_empty()
            && eval_always_send(
                &self.always_send,
                &mut known.always_id,
                &mut known.always_caches,
                &mut known.tape,
                log,
                tape,
            )
        {
            slot.run = run_before;
            slot.total -= 1;
            entry.counted -= 1;
            entry.left = slot.run.due.saturating_sub(slot.run.count + 1);
            return Seen::New;
        }
        entry.left = slot.run.due.saturating_sub(slot.run.count + 1);
        if seen != Seen::Repeat {
            entry.was_sent = true;
            slot.sent += 1;
        }
        seen
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut known = std::mem::take(&mut self.known);
        for at in known.held.drain(..) {
            let entry = &mut known.entries[at];
            let mut table = lock(self.patterns.table_of(entry.hash));
            let slot = &mut table.slots[entry.slot as usize];
            slot.holds -= 1;
            let (more, counted) = (entry.more, entry.counted);
            if self.refusable {
                slot.run.count = slot.run.count.saturating_sub(counted);
                slot.total = slot.total.saturating_sub(counted);
                if entry.was_sent {
                    // (the one that was sent did not arrive)
                    slot.run.due = slot.run.count + 1;
                    slot.sent = slot.sent.saturating_sub(1);
                }
                if entry.had_news {
                    let all = slot.changing.as_ref();
                    slot.changing = all.map(|all| Arc::new(all.and(std::iter::empty())));
                }
            } else {
                slot.run.add(more, self.now_ns);
                slot.total += more;
                slot.sent += if entry.is_bad { more } else { 0 };
            }
            (entry.is_held, entry.was_sent, entry.had_news) = (false, false, false);
            (entry.left, entry.more, entry.counted) = (0, 0, 0);
        }
        let mut idle = lock(&self.patterns.idle);
        if idle.len() < Patterns::MAX_IDLE {
            idle.push(known);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::destinations::fields::SyslogHeader;
    use std::time::Duration;

    fn patterns(cfg: &LogsConfig, tables: usize) -> Arc<Patterns> {
        let proof = ArchiveProof::new(Duration::from_secs(30));
        proof.renew();
        Arc::new(Patterns::new(cfg, tables, Some(proof)))
    }

    /// Looks at logs one after the other at times that the test sets.
    struct Look(Session);

    impl Look {
        fn new(patterns: &Arc<Patterns>) -> Self {
            Self(Session::new(patterns, 13, false))
        }

        fn at(&mut self, second: u64) -> &mut Self {
            self.0.now_ns = second * SECOND;
            self
        }

        fn see(&mut self, severity: u8, text: &str) -> Seen {
            self.0.see(&LogOf {
                service: b"shop",
                severity,
                timestamp_ns: 0,
                text: text.as_bytes(),
                fields: &LogFields::default(),
                outputs: 0,
            })
        }
    }

    /// Whether `other` has the same pattern as `one`.
    fn alike(one: LogOf<'_>, other: LogOf<'_>) -> bool {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut session = Session::new(&patterns, 0, false);
        assert_eq!(session.see(&one), Seen::New);
        assert_eq!(session.see(&one), Seen::Repeat);
        session.see(&other) == Seen::Repeat
    }

    fn text_of<'a>(text: &'a str, fields: &'a LogFields<'a>) -> LogOf<'a> {
        LogOf {
            service: b"shop",
            severity: 0,
            timestamp_ns: 0,
            text: text.as_bytes(),
            fields,
            outputs: 0,
        }
    }

    #[test]
    fn logs_that_only_differ_in_values_are_alike() {
        let none = LogFields::default();
        let long = |end: &str| format!("{} {end}", "word ".repeat(80));
        for (one, other) in [
            ("GET /users/17 took 5ms", "GET /users/18 took 7ms"),
            (
                "2026-12-28T10:00:00Z order 17 of 10.0.0.1:80 done",
                "2026-12-28T10:00:01Z order 9 of 10.0.0.2:81 done",
            ),
            (
                "INFO saved id=550e8400-e29b-41d4-a716-446655440000",
                "INFO saved id=7",
            ),
            ("GET /a HTTP/1.1 200 17", "GET /a HTTP/1.1 200 99"),
            (
                r#"{"ts":"10:00","level":"info","user":"ann","msg":"paid 5, then 6","tags":["a"]}"#,
                r#"{ "ts": 1, "level":"info", "user": null, "msg":"paid 7, then 81", "tags":["b"]}"#,
            ),
            (r#"{"a":"b1"}"#, r#"{"a":"b2"}"#),
            (&long("end 17"), &long("end 18")),
        ] {
            assert!(alike(text_of(one, &none), text_of(other, &none)), "{other}");
        }
    }

    /// Another word without digits for each number.
    fn name(number: u32) -> String {
        let letter = |digit: u8| char::from(digit - b'0' + b'g');
        number.to_string().bytes().map(letter).collect()
    }

    #[test]
    fn a_word_is_news_where_words_are_seldom_new() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut look = Look::new(&patterns);
        let module = |name: &str| format!("kernel: loaded the module {name} on this node");
        for i in 0..2_000 {
            look.see(9, &module(&name(i % 20)));
        }
        assert_eq!(look.see(9, &module(&name(19))), Seen::Repeat);
        assert_eq!(look.see(9, &module("broken")), Seen::New);
        assert_eq!(look.see(9, &module("broken")), Seen::Repeat);

        // Each of these users comes for the first time, and that is not news.
        let login = |user: u32| format!("the front door let in {} at night", name(user));
        for user in 0..2_000 {
            look.see(9, &login(user));
        }
        let sent = |user: &u32| look.see(9, &login(*user)) != Seen::Repeat;
        assert_eq!((2_000..3_000).filter(sent).count(), 0);
    }

    #[test]
    fn two_words_that_change_are_not_news_again_and_again() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut look = Look::new(&patterns);
        let text = |user: u32, city: u32| {
            let (user, city) = (name(user), name(city));
            format!("the front door let in {user} from {city} late at night")
        };
        // First one of them changes, then the other one too, then both.
        for n in 0..4_000 {
            let (user, city) = match n / 1_000 {
                0 => (n, 0),
                1 => (0, n),
                _ => (n % 60, n % 50),
            };
            look.see(9, &text(user, city));
        }
        let sent = |n: &u32| look.see(9, &text(n % 60, n % 50)) != Seen::Repeat;
        assert_eq!((4_000..7_000).filter(sent).count(), 0);
    }

    #[test]
    fn a_new_word_in_a_refused_request_is_news_again() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let module = |name: &str| format!("kernel: loaded the module {name} on this node");
        let mut look = Look::new(&patterns);
        for i in 0..2_000 {
            look.see(9, &module(&name(i % 20)));
        }
        drop(look);
        let mut refused = Look(Session::new(&patterns, 13, true));
        assert_eq!(refused.see(9, &module("broken")), Seen::New);
        assert_eq!(refused.see(9, &module("broken")), Seen::Repeat);
        drop(refused);
        let mut again = Look::new(&patterns);
        assert_ne!(again.see(9, &module(&name(19))), Seen::Repeat);
        assert_eq!(again.see(9, &module("broken")), Seen::New);
        assert_eq!(again.see(9, &module("broken")), Seen::Repeat);
    }

    #[test]
    fn logs_that_say_something_else_are_told_apart() {
        let none = LogFields::default();
        let long = |end: &str| format!("{} {end}", "word ".repeat(80));
        let json = r#"{"message":"login","http.status_code":200,"status": "200","event.outcome":"success","log.level":"info","ok":true,"n":1,"error":""}"#;
        let changed = |from: &str, to: &str| {
            assert!(json.contains(from));
            (json.to_owned(), json.replace(from, to))
        };
        let two = |one: &str, other: &str| (one.to_owned(), other.to_owned());
        for (one, other) in [
            two("payment 17 for ann accepted", "payment 17 for ann declined"),
            two("INFO disk ok", "WARN disk ok"),
            two("level=info disk ok", "level=warn disk ok"),
            two("GET /a HTTP/1.1 200 17", "GET /a HTTP/1.1 500 17"),
            two("GET /a status=200 took=5ms", "GET /a status=503 took=5ms"),
            two("worker exit 0", "worker exit 137"),
            two("one two", "one two three"),
            (long("accepted"), long("declined")),
            changed(":200,", ":500,"),
            changed(r#""200""#, r#""403""#),
            changed("success", "failure"),
            changed(r#""info""#, r#""error""#),
            changed("true", "false"),
            changed("login", "logout"),
            changed(r#""n""#, r#""m""#),
            changed(r#""error":"""#, r#""error":"disk full""#),
            two(r#"{"a":"b"}"#, r#"{"a":"c"}"#),
        ] {
            assert!(
                !alike(text_of(&one, &none), text_of(&other, &none)),
                "{one}\n{other}"
            );
        }
        let one = text_of("saved", &none);
        for other in [
            LogOf {
                service: b"cart",
                ..one
            },
            LogOf { severity: 9, ..one },
            LogOf { outputs: 2, ..one },
        ] {
            assert!(!alike(one, other), "{other:?}");
        }
    }

    #[test]
    fn the_fields_of_a_log_count_too() {
        let attributes = |pairs: &[(&str, &str)]| {
            let mut encoder = crate::sources::OtlpLogBatchEncoder::new("test");
            let pairs = pairs
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes()));
            let pairs: Vec<_> = pairs.collect();
            encoder.push_record(b"shop", 1, 9, b"INFO", b"saved", &pairs);
            encoder.finish().unwrap().0
        };
        let check = |one: &[(&str, &str)], other: &[(&str, &str)]| {
            let logs = [attributes(one), attributes(other)];
            let mut views = Vec::new();
            for logs in &logs {
                crate::wire::scan_export_logs_request(logs, |log| views.push(log)).unwrap();
            }
            let fields = [LogFields::of(&views[0]), LogFields::of(&views[1])];
            alike(text_of("saved", &fields[0]), text_of("saved", &fields[1]))
        };
        let log = [
            ("host", "a"),
            ("http.response.status_code", "200"),
            ("ok", "true"),
        ];
        assert!(check(&log, &[("host", "b"), log[1], log[2]]));
        for other in [
            [log[0], ("http.response.status_code", "500"), log[2]].as_slice(),
            &[log[0], log[1], ("ok", "false")],
            &[log[0], log[1]],
            &[log[0], log[1], log[2], ("error.type", "timeout")],
        ] {
            assert!(!check(&log, other), "{other:?}");
        }
        let list = |list| LogFields {
            list,
            ..Default::default()
        };
        let (one, other) = (
            list(&[(b"event.action", b"add")]),
            list(&[(b"event.action", b"sub")]),
        );
        assert!(!alike(text_of("saved", &one), text_of("saved", &other)));
        let header = |message| SyslogHeader {
            message: Some(message),
            ..Default::default()
        };
        let headers = [header(b"TCPIN"), header(b"TCPOUT")];
        let [one, other] = headers.each_ref().map(|header| LogFields {
            syslog: Some(header),
            ..Default::default()
        });
        assert!(!alike(text_of("saved", &one), text_of("saved", &other)));
    }

    #[test]
    fn the_first_tenth_and_hundredth_log_of_a_pattern_are_sent() {
        let patterns = patterns(&LogsConfig::default(), 4);
        // (settled after each log, after some, and at the end)
        for (service, every) in [("a", 1), ("b", 7), ("c", usize::MAX)] {
            let mut look = Look::new(&patterns);
            let mut sent = Vec::new();
            for number in 1..=2500 {
                if number % every == 0 {
                    look = Look::new(&patterns);
                }
                match look.at(5).see(9, &format!("{service} took {number} ms")) {
                    Seen::New => sent.push((number as u64, 1)),
                    Seen::Again(again) => sent.push((number as u64, again.count)),
                    Seen::Repeat => {}
                }
            }
            assert_eq!(
                sent,
                [(1, 1), (10, 10), (100, 100), (1000, 1000)],
                "{every}"
            );
        }
        let top = patterns.top(2);
        assert_eq!(top.len(), 2);
        for row in top {
            assert_eq!((row.logs, row.sent, row.severity), (2500, 4, 9));
            assert_eq!((&*row.service, row.pattern.len()), ("shop", 16));
            assert!(row.text.ends_with("took 1 ms"));
        }
        assert_eq!(patterns.counts(), (3, 0));
    }

    #[test]
    fn a_pattern_that_was_quiet_or_comes_much_more_often_is_news() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut look = Look::new(&patterns);
        for (second, expected) in [(0, Seen::New), (599, Seen::Repeat), (1199, Seen::New)] {
            assert_eq!(look.at(second).see(9, "tick 1"), expected);
            // (a session is short)
            look = Look::new(&patterns);
        }
        // One each second, and then a hundred.
        let mut news = Vec::new();
        for second in 2000..4000 {
            let logs = if (3500..3600).contains(&second) {
                100
            } else {
                1
            };
            for _ in 0..logs {
                look = Look::new(&patterns);
                if let Seen::Again(again) = look.at(second).see(9, "beat 1")
                    && let Some(times) = again.jump
                {
                    news.push((second, times));
                }
            }
        }
        assert_eq!(news.len(), 1, "{news:?}");
        assert!(
            (3500..3505).contains(&news[0].0) && news[0].1 >= 10,
            "{news:?}"
        );
    }

    #[test]
    fn a_pattern_that_never_ends_is_sent_now_and_then() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut sent = 0;
        for second in 0..36_000 {
            let mut look = Look::new(&patterns);
            sent += u64::from(look.at(second).see(9, "beat 1") != Seen::Repeat);
        }
        // (once each ten minutes, and the 10th, 100th, 1,000th and 10,000th)
        assert!((55..=65).contains(&sent), "{sent}");
    }

    #[test]
    fn problems_are_always_sent() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut look = Look::new(&patterns);
        for _ in 0..3 {
            for (severity, text) in [
                (13, "disk is slow"),
                (17, "disk is gone"),
                (0, "ERROR disk is gone"),
                (0, "level=warning disk is slow"),
                (0, r#"{"level":"error","msg":"no disk"}"#),
                (0, r#"{"level":50,"msg":"no disk"}"#),
                (0, "Traceback of 17 calls"),
                (0, r#"{"msg":"done","error":"no disk"}"#),
            ] {
                assert_eq!(look.at(1).see(severity, text), Seen::New, "{text}");
            }
        }
        for text in ["INFO no error", r#"{"msg":"done","error":null}"#] {
            assert_eq!(look.at(1).see(0, text), Seen::New);
            assert_eq!(look.at(1).see(0, text), Seen::Repeat, "{text}");
        }
        // Levels do not matter if that is what someone wants.
        look.0.always_from = 0;
        assert_eq!(look.at(1).see(17, "disk is gone"), Seen::New);
        assert_eq!(look.at(1).see(17, "disk is gone"), Seen::Repeat);
    }

    #[test]
    fn always_send_filters_never_hold_back_matching_logs() {
        let without = patterns(&LogsConfig::default(), 1);
        let mut s_off = Session::new(&without, 13, false);
        let pay = LogOf {
            service: b"payments",
            severity: 9,
            timestamp_ns: 1,
            text: b"charged order 1",
            fields: &LogFields::default(),
            outputs: 0,
        };
        assert_eq!(s_off.see(&pay), Seen::New);
        assert_eq!(s_off.see(&pay), Seen::Repeat);

        let with = patterns(
            &LogsConfig {
                always_send: vec![
                    r#"service == "payments""#.to_owned(),
                    r#"lower(host) == "edge-1""#.to_owned(),
                ],
                ..Default::default()
            },
            1,
        );
        let mut s_on = Session::new(&with, 13, false);
        for n in 0..15 {
            if n == 5 {
                s_on = Session::new(&with, 13, false);
            }
            assert_eq!(s_on.see(&pay), Seen::New, "log {n}");
        }
        // Non-matching service is still held back, unless another filter matches.
        let other_fields = LogFields {
            list: &[(b"host", b"EDGE-2")],
            ..Default::default()
        };
        let match_fields = LogFields {
            list: &[(b"host", b"EDGE-1")],
            ..Default::default()
        };
        let shop_other = LogOf {
            service: b"shop",
            fields: &other_fields,
            ..pay
        };
        let shop_match = LogOf {
            service: b"shop",
            fields: &match_fields,
            ..pay
        };
        assert_eq!(s_on.see(&shop_other), Seen::New);
        assert_eq!(s_on.see(&shop_other), Seen::Repeat);
        assert_eq!(s_on.see(&shop_match), Seen::New);
        assert_eq!(s_on.see(&shop_match), Seen::New);
        drop(s_on);
        let pay_row = with
            .top(10)
            .into_iter()
            .find(|r| r.service == "payments")
            .unwrap();
        assert_eq!(pay_row.sent, pay_row.logs);
    }

    #[test]
    fn everything_is_sent_while_the_archive_does_not_work() {
        let cfg = LogsConfig::default();
        let without = Arc::new(Patterns::new(&cfg, 1, None));
        let proof = ArchiveProof::new(Duration::from_secs(1));
        let with = Arc::new(Patterns::new(&cfg, 1, Some(proof.clone())));
        let is_sent = |patterns| {
            let mut look = Look::new(patterns);
            let first = look.see(9, "a 1");
            (first, look.see(9, "a 2"))
        };
        let all = (Seen::New, Seen::New);
        assert_eq!((is_sent(&without), is_sent(&with)), (all, all));
        proof.renew();
        assert_eq!(is_sent(&with), (Seen::New, Seen::Repeat));
        proof.end();
        assert_eq!(is_sent(&with), all);
    }

    #[test]
    fn a_word_that_changes_all_the_time_stops_to_count() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut look = Look::new(&patterns);
        let names: Vec<String> = ('a'..='z')
            .map(|name| format!("user{name}{name}"))
            .collect();
        let mut sent = Vec::new();
        for name in &names {
            let seen = look.at(1).see(9, &format!("the login of {name} is done"));
            sent.push(seen != Seen::Repeat);
        }
        // The first ones are new, then one that says that the word does not count, and of those after
        // it the tenth.
        let (first, others) = sent.split_at(MAX_VARIANTS + 1);
        assert!(first.iter().all(|sent| *sent));
        assert_eq!(others.iter().position(|sent| *sent), Some(7), "{sent:?}");
        assert_eq!(others.iter().filter(|sent| **sent).count(), 1);
        assert_eq!(patterns.counts().0, MAX_VARIANTS);
        // Another word somewhere else is something else.
        let other = look.at(1).see(9, "the login of userzz is slow");
        assert_ne!(other, Seen::Repeat);
    }

    #[test]
    fn all_machines_give_a_pattern_the_same_id() {
        let id_of = |tables: usize, before: usize, outputs: u64, text: &str| {
            let patterns = patterns(&LogsConfig::default(), tables);
            let mut session = Session::new(&patterns, 13, false);
            let none = LogFields::default();
            let mut see = |text: &str| {
                session.see(&LogOf {
                    outputs,
                    ..text_of(text, &none)
                })
            };
            for number in 0..before {
                see(&"other ".repeat(number + 1));
            }
            let seen: Vec<_> = (0..10).map(|n| see(&format!("{text} {n}"))).collect();
            let Seen::Again(again) = seen[9] else {
                panic!("{seen:?}");
            };
            again.pattern
        };
        let one = id_of(1, 0, 0, "GET /users took");
        assert_eq!(one, id_of(4, 3, 2, "GET /users took"));
        assert_ne!(one, id_of(1, 0, 0, "GET /users gave"));
        // (only a word far from the start is another one)
        assert_ne!(
            id_of(1, 0, 0, "the login of ann is done"),
            id_of(1, 0, 0, "the login of ann is slow")
        );
    }

    #[test]
    fn a_log_that_another_hallow_sent_is_not_counted_again() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let mut session = Session::new(&patterns, 13, false);
        let again = Again {
            pattern: 1,
            count: 10,
            jump: None,
        };
        let own = again.fields();
        let own = own.iter().map(|(name, value)| (*name, value.as_bytes()));
        let own: Vec<(&[u8], &[u8])> = own.collect();
        let fields = LogFields {
            list: &own,
            ..Default::default()
        };
        for _ in 0..3 {
            assert_eq!(session.see(&text_of("saved", &fields)), Seen::New);
        }
        assert_eq!(patterns.counts().0, 0);
    }

    #[test]
    fn a_refused_request_does_not_count() {
        let patterns = patterns(&LogsConfig::default(), 1);
        let refuse = || {
            let mut look = Look::new(&patterns);
            look.0.refusable = true;
            let seen = [1, 2, 3].map(|n| look.at(1).see(9, &format!("a {n}")));
            assert_eq!(seen, [Seen::New, Seen::Repeat, Seen::Repeat]);
        };
        // (the client sends it again)
        refuse();
        refuse();
        let mut look = Look::new(&patterns);
        assert_eq!(look.at(1).see(9, "a 1"), Seen::New);
        drop(look);
        assert_eq!(patterns.top(1)[0].logs, 1);
    }

    #[test]
    fn memory_is_limited_and_no_log_is_forgotten() {
        let cfg = LogsConfig {
            max_templates: 64,
            ..Default::default()
        };
        let patterns = patterns(&cfg, 1);
        let mut look = Look::new(&patterns);
        for number in 0..10_000_u64 {
            // (letters only, so that every one is another word)
            let word = |of: u64| {
                let digits = mix64(of).to_string().into_bytes();
                String::from_utf8(digits.iter().map(|digit| digit + 49).collect()).unwrap()
            };
            let text = format!("{} {} {}", word(number), word(number + 1), word(number + 2));
            if number % 50 == 0 {
                look = Look::new(&patterns);
            }
            assert_eq!(look.at(1).see(9, &text), Seen::New);
        }
        drop(look);
        let (known, evicted) = patterns.counts();
        assert_eq!((known, evicted), (64, 10_000 - 64));
        let huge = "x".repeat(MAX_TEXT_BYTES + 1);
        let mut look = Look::new(&patterns);
        assert_eq!([look.see(9, &huge), look.see(9, &huge)], [Seen::New; 2]);
    }

    #[test]
    fn sessions_at_the_same_time_count_each_log_once() {
        let patterns = patterns(&LogsConfig::default(), 4);
        let sent = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        let mut look = Look::new(&patterns);
                        for number in 0..100 {
                            let text = format!("job {} of {number}", ["a", "b", "c"][number % 3]);
                            if look.at(1).see(9, &text) != Seen::Repeat {
                                sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });
        let rows = patterns.top(10);
        assert_eq!(rows.iter().map(|row| row.logs).sum::<u64>(), 160_000);
        let sent = sent.into_inner();
        assert_eq!(rows.iter().map(|row| row.sent).sum::<u64>(), sent);
        // (sessions that look at the same time may each send one)
        assert!((15..200).contains(&sent), "{sent}");
    }
}
