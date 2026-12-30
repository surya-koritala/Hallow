//! Knows the type of a log, such as one of nginx, and makes fields of its text.
//!
//! How the type of a log is found, in this order:
//!
//! 1. A field of the log that names it: `hallow.log_type`, `log.source`, the source of a Datadog
//!    or Splunk log. Or the name of what wrote it: its container, program, file or service.
//! 2. A log with the same words was seen before.
//! 3. The log has text that only one type has, and the steps of that type fit. When another type
//!    fits nearly as well, the log stays as it is.
//!
//! The types come from open source definitions, see `THIRD_PARTY_NOTICES.md`.

mod builtin;
mod definition;
mod detect;
mod event;
mod gate;
pub mod grok;
mod kind;
mod query;
mod report;
mod steps;
mod values;
mod web;

use crate::destinations::fields::LogFields;
use crate::logs::{hash_bytes, mix64, tokenize_log_body};
use crate::tape::{EventTape, FieldValue};
pub use definition::*;
use detect::{Detector, Found, MAX_HITS, Scratch};
pub use event::ParsedLogEvent;
use kind::{LogType, Marks};
use memchr::memmem;
pub use report::LogTypesReport;
pub(crate) use report::log_types_json;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use steps::ExecTrack;
use values::epoch_to_unix_ns;

/// How many shapes of logs one worker remembers.
const SHAPES: usize = 4_096;

/// After so many logs in vain, only one of so many is tried with all types.
const IN_VAIN: u32 = 64;

/// How many recently matched types one worker remembers by their texts.
const RECENT_TYPES: usize = 8;

/// Largest reusable message buffer kept in [`LogShapeCache`].
const MAX_KEPT_MSG_BYTES: usize = 64 * 1024;

/// How many names one worker remembers, and how long they can be.
const NAMES: usize = 256;
const MAX_NAME_BYTES: usize = 256;

/// Fields that say what type a log is of. Its steps must still fit.
const NAMED_IN: [&[u8]; 5] = [
    b"hallow.log_type",
    b"log.source",
    b"ddsource",
    b"dd.source",
    b"splunk.sourcetype",
];

/// Fields with the name of what wrote the log, which is often also the name of its type.
const WRITTEN_BY: [&[u8]; 3] = [b"k8s.container.name", b"app_name", b"syslog.identifier"];

/// Usual names of programs and containers that differ from the name of the type.
const OTHER_NAMES: [(&str, &str); 7] = [
    ("audit", "linux-audit-logs"),
    ("postgres", "postgresql"),
    ("mongo", "mongodb"),
    ("mongod", "mongodb"),
    ("httpd", "apache"),
    ("apache2", "apache"),
    ("mysqld", "mysql"),
];

/// Settings of `[log_types]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogTypesConfig {
    /// Finds the type of each log and makes fields of its text. Off by default.
    pub enabled: bool,
    /// The names of the only types to look for. Empty means all.
    pub allow: Vec<String>,
    /// A folder with definitions of your own, one JSON file for each. One with the name of a type
    /// that comes with Hallow is used in its place.
    pub definitions_dir: String,
    /// Puts the message that was found in a log in place of its whole text.
    pub replace_body: bool,
    /// Also writes a copy of the fields under the names of the Open Cybersecurity Schema
    /// Framework (OCSF), for the types that have them.
    pub ocsf: bool,
}

impl LogTypesConfig {
    /// Checks the names, unless some may be of definitions that only the machine has.
    ///
    /// # Errors
    /// When there is no type with one of the names.
    pub fn check(&self) -> Result<(), String> {
        if !self.enabled || !self.definitions_dir.trim().is_empty() {
            return Ok(());
        }
        let is_type = |name: &&String| {
            let name = name.trim();
            let mut types = builtin::BUILTIN.iter();
            name.is_empty() || types.any(|(other, _)| other.eq_ignore_ascii_case(name))
        };
        let wrong = self.allow.iter().find(|name| !is_type(name));
        wrong.map_or(Ok(()), |name| Err(format!("there is no log type '{name}'")))
    }
}

/// The names of the log types that come with Hallow.
pub fn builtin_names() -> impl Iterator<Item = &'static str> {
    builtin::BUILTIN.iter().map(|(name, _)| *name)
}

/// The same for logs that differ only in numbers, ids and times.
fn log_shape_id(service: &[u8], body: &[u8]) -> u64 {
    let words = tokenize_log_body(body);
    let words = words.as_slice();
    let start = hash_bytes(service) ^ words.len() as u64;
    words.iter().fold(start, |all, word| mix64(all ^ word.hash))
}

/// What was found out about logs of one shape.
#[derive(Debug, Clone, Copy)]
enum Known {
    /// The type, and the number of a text that such a log must have.
    Type(usize, Option<usize>),
    Unknown,
    /// More than one type fits.
    Unclear,
}

/// A type remembered by the distinguishing texts of a log matched in `compare`.
#[derive(Debug)]
struct RecentType {
    type_idx: usize,
    service: Vec<u8>,
    is_json: bool,
    texts: [u32; MAX_HITS],
    texts_len: u8,
}

/// What one worker remembers from log to log.
#[derive(Debug)]
pub struct LogShapeCache {
    cap: usize,
    entries: HashMap<u64, Known>,
    order: VecDeque<u64>,
    recent: Vec<RecentType>,
    /// Which texts logs had that are of no type or of more than one, and how many there were.
    no_type: HashMap<u64, (Known, u32)>,
    /// The last log was not tried with all types.
    is_skipped: bool,
    /// The file of the last log, and the type that its name says.
    file: (Vec<u8>, Option<usize>),
    /// Names of services and programs, and whether each is also that of a type.
    names: Vec<(Vec<u8>, bool)>,
    /// The attributes of the last log, and whether they name a type.
    record: (Vec<u8>, bool),
    scratch: Scratch,
    /// Reusable event buffers for `read`, `compare`, and `apply_to_tape`.
    event: ParsedLogEvent,
    trial: ParsedLogEvent,
    start: ParsedLogEvent,
    /// Reusable dot-joined field path buffer for `apply_to_tape`.
    path: String,
    counts: Counts,
}

impl Default for LogShapeCache {
    fn default() -> Self {
        Self::with_capacity(SHAPES)
    }
}

impl LogShapeCache {
    /// Remembers up to `cap` shapes.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            recent: Vec::new(),
            no_type: HashMap::new(),
            is_skipped: false,
            file: (Vec::new(), None),
            names: vec![(Vec::new(), false); NAMES],
            record: (Vec::new(), false),
            scratch: Scratch::default(),
            event: empty_event(),
            trial: empty_event(),
            start: empty_event(),
            path: String::new(),
            counts: Counts::default(),
        }
    }

    fn insert(&mut self, shape: u64, known: Known) {
        if self.entries.insert(shape, known).is_some() {
            return;
        }
        self.order.push_back(shape);
        if self.order.len() > self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
    }

    fn remember_recent(
        &mut self,
        type_idx: usize,
        service: &[u8],
        is_json: bool,
        texts: [u32; MAX_HITS],
        texts_len: u8,
    ) {
        if texts_len == 0 {
            return;
        }
        let slice = &texts[..usize::from(texts_len)];
        if let Some(pos) = self.recent.iter().position(|r| {
            r.type_idx == type_idx
                && r.is_json == is_json
                && r.service.as_slice() == service
                && &r.texts[..usize::from(r.texts_len)] == slice
        }) {
            self.recent[..=pos].rotate_right(1);
            return;
        }
        if self.recent.len() < RECENT_TYPES {
            self.recent.push(RecentType {
                type_idx,
                service: service.to_vec(),
                is_json,
                texts,
                texts_len,
            });
            self.recent.rotate_right(1);
        } else {
            self.recent.rotate_right(1);
            let slot = &mut self.recent[0];
            slot.type_idx = type_idx;
            slot.service.clear();
            slot.service.extend_from_slice(service);
            slot.is_json = is_json;
            slot.texts = texts;
            slot.texts_len = texts_len;
        }
    }

    /// Forgets all, for when the settings change.
    pub fn clear(&mut self) {
        *self = Self::with_capacity(self.cap);
    }
}

/// How many logs of each kind there were.
#[derive(Debug, Default)]
struct Counters {
    unknown: AtomicU64,
    unclear: AtomicU64,
    named: AtomicU64,
    remembered: AtomicU64,
    checked_again: AtomicU64,
}

/// What one worker counted and did not add to the [`Counters`] yet. With an addition for each log
/// the cores would wait for each other.
#[derive(Debug, Default)]
struct Counts {
    unknown: u64,
    unclear: u64,
    named: u64,
    remembered: u64,
    checked_again: u64,
    /// The logs of each type.
    seen: Vec<u64>,
}

/// The counts of a [`LogTypeRegistry`] at one time.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LogTypesStatsSnapshot {
    /// Logs whose type was found.
    pub parsed_total: u64,
    /// Logs of no type.
    pub unknown_total: u64,
    /// Logs that may be of more than one type.
    pub ambiguous_total: u64,
    /// Logs with a field that named the type.
    pub hint_hits_total: u64,
    /// Logs of a shape that was seen before.
    pub cache_hits_total: u64,
    /// Logs of a shape that was seen before, but that were not of the same type.
    pub cache_rechecks_total: u64,
}

/// One type whose steps fit a log, and how sure that is.
#[derive(Clone, Copy)]
struct Fit {
    found: Found,
    /// A pattern for more than "any text" fits.
    structural: bool,
    sufficient: bool,
    score: u32,
}

impl Fit {
    /// `least` is how many texts of the type the log must have.
    fn new(found: Found, least: u32, track: &ExecTrack, is_json: bool) -> Self {
        let structural = track.matched_non_catchall_grok;
        let changes = track.specific_changes;
        let sufficient = if structural {
            let text = !is_json || found.specific_hits >= 2 || found.strong;
            text && (found.unique_hits >= 1
                || found.specific >= 160
                || (track.matched_rule_has_literals && found.specific > 0))
        } else {
            // Steps that fit any log say nothing: the text must be that of the type, and there
            // must be fields.
            let text = (found.specific_hits >= 2
                && (found.unique_hits >= 1 || found.specific >= 360))
                || found.strong
                || (is_json && found.json_key && changes >= 3);
            text && changes >= 1 && (is_json || track.grok_extracted_fields > 0)
        } && found.texts >= least;
        let score = text_score(&found)
            .saturating_add(if structural { 300 } else { 0 })
            .saturating_add(changes.min(10) * 20);
        Self {
            found,
            structural,
            sufficient,
            score,
        }
    }

    /// Whether this one is clearly better than one with `score`.
    fn beats(&self, score: u32, unique: u32, sufficient: bool, structural: bool) -> bool {
        let ahead = |by: u32| {
            self.score >= score.saturating_add(by)
                && self.score.saturating_mul(2) >= score.saturating_mul(3)
        };
        if sufficient {
            ahead(300) && self.found.unique > unique
        } else if self.structural && structural {
            ahead(200) && (self.found.specific_hits >= 2 || self.found.strong)
        } else {
            ahead(200)
        }
    }

    /// Whether the type of `other` cannot come close, whatever its steps find.
    fn beats_any_fit_of(&self, other: &Found) -> bool {
        let best = text_score(other).saturating_add(500);
        self.sufficient
            && self.beats(best, other.unique, true, true)
            && self.beats(best, other.unique, false, true)
    }
}

fn text_score(found: &Found) -> u32 {
    found
        .unique
        .saturating_mul(3)
        .saturating_add(found.specific)
}

/// All log types that are looked for.
#[derive(Debug, Default)]
pub struct LogTypeRegistry {
    settings: LogTypesConfig,
    enabled: bool,
    replace_body: bool,
    types: Vec<LogType>,
    /// The number of a type by its name, and by other names for it.
    by_name: HashMap<String, usize>,
    detector: Detector,
    counters: Counters,
    /// How many logs of each type there were.
    seen: Vec<AtomicU64>,
}

impl LogTypeRegistry {
    /// Reads the settings. The steps of the types that come with Hallow are made ready when the
    /// first log needs them.
    ///
    /// # Errors
    /// When a definition is wrong or a name is not one of a type.
    pub fn compile(cfg: &LogTypesConfig) -> Result<Self, String> {
        if !cfg.enabled {
            return Ok(Self::default());
        }
        let mut missing: HashSet<String> = cfg
            .allow
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        let all = missing.is_empty();

        let own = if cfg.definitions_dir.trim().is_empty() {
            Vec::new()
        } else {
            read_folder(Path::new(cfg.definitions_dir.trim()), cfg.ocsf)?
        };
        let own_names: HashSet<String> = own.iter().map(|(t, _)| t.id.to_lowercase()).collect();
        let mut types = Vec::new();
        for (kind, marks) in own {
            if missing.remove(&kind.id.to_lowercase()) || all {
                types.push((kind, marks));
            }
        }
        for &(name, json) in builtin::BUILTIN {
            let lower = name.to_ascii_lowercase();
            if (missing.remove(&lower) || all) && !own_names.contains(&lower) {
                let kind = LogType::builtin(json, cfg.ocsf);
                types.push(kind.map_err(|e| format!("log type '{name}': {e}"))?);
            }
        }
        if let Some(name) = missing.iter().min() {
            return Err(format!("there is no log type '{name}'"));
        }
        let mut registry = Self::new(types)?;
        registry.replace_body = cfg.replace_body;
        registry.settings = cfg.clone();
        Ok(registry)
    }

    /// Whether compiling these settings would give the same again.
    pub(crate) fn is_made_from(&self, cfg: &LogTypesConfig) -> bool {
        // (the files in a folder may be other ones now)
        cfg.definitions_dir.trim().is_empty() && self.settings == *cfg
    }

    /// Checks and uses these definitions, with their OCSF fields.
    ///
    /// # Errors
    /// When a definition is wrong.
    pub fn from_defs(defs: Vec<LogTypeDef>) -> Result<Self, String> {
        let types: Result<Vec<_>, String> = defs
            .into_iter()
            .map(|def| LogType::from_def(def, true))
            .collect();
        Self::new(types?)
    }

    fn new(types: Vec<(LogType, Marks)>) -> Result<Self, String> {
        let texts = types.iter().enumerate().flat_map(|(number, (_, marks))| {
            let texts = marks.detect_literals.iter();
            texts.map(move |text| (number, text.as_str()))
        });
        let detector = Detector::new(texts, |number| types[number].0.json_hint)?;
        let mut by_name = HashMap::new();
        for (number, (kind, _)) in types.iter().enumerate() {
            by_name.insert(kind.id.to_ascii_lowercase(), number);
        }
        for (number, (_, marks)) in types.iter().enumerate() {
            for name in &marks.sources {
                let name = name.trim().to_ascii_lowercase();
                by_name.entry(name).or_insert(number);
            }
        }
        by_name.remove("");
        for (other, name) in OTHER_NAMES {
            if let Some(&number) = by_name.get(name) {
                by_name.entry(other.to_owned()).or_insert(number);
            }
        }
        Ok(Self {
            settings: LogTypesConfig::default(),
            enabled: true,
            replace_body: false,
            seen: types.iter().map(|_| AtomicU64::new(0)).collect(),
            types: types.into_iter().map(|(kind, _)| kind).collect(),
            by_name,
            detector,
            counters: Counters::default(),
        })
    }

    /// Whether logs are looked at.
    #[inline]
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// How many types are looked for.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.types.len()
    }

    /// Whether no types are looked for.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    /// The counts since the start or since the settings changed.
    #[must_use]
    pub fn stats_snapshot(&self) -> LogTypesStatsSnapshot {
        let of = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        LogTypesStatsSnapshot {
            parsed_total: self.seen.iter().map(of).sum(),
            unknown_total: of(&self.counters.unknown),
            ambiguous_total: of(&self.counters.unclear),
            hint_hits_total: of(&self.counters.named),
            cache_hits_total: of(&self.counters.remembered),
            cache_rechecks_total: of(&self.counters.checked_again),
        }
    }

    /// The types that were seen and how many logs of each there were.
    pub fn seen(&self) -> impl Iterator<Item = (&str, u64)> {
        self.types
            .iter()
            .zip(&self.seen)
            .map(|(kind, seen)| (kind.id.as_str(), seen.load(Ordering::Relaxed)))
            .filter(|(_, seen)| *seen > 0)
    }

    /// Writes the counts in the form of Prometheus.
    pub fn render_prometheus(&self, out: &mut String) {
        if !self.enabled {
            return;
        }
        out.push_str(
            "# HELP hallow_log_types_logs_total Logs of each type that was found.\n\
             # TYPE hallow_log_types_logs_total counter\n",
        );
        for (name, logs) in self.seen() {
            let _ = writeln!(out, "hallow_log_types_logs_total{{type=\"{name}\"}} {logs}");
        }
        let counts = self.stats_snapshot();
        let _ = write!(
            out,
            "# HELP hallow_log_types_unknown_total Logs of no known type.\n\
             # TYPE hallow_log_types_unknown_total counter\n\
             hallow_log_types_unknown_total {}\n\
             # HELP hallow_log_types_unclear_total Logs that fit more than one type.\n\
             # TYPE hallow_log_types_unclear_total counter\n\
             hallow_log_types_unclear_total {}\n",
            counts.unknown_total, counts.ambiguous_total,
        );
    }

    /// Reads a log as one of the type `name`, with the service and tags it came with. The result
    /// may have `matched = false`.
    #[must_use]
    pub fn parse_with_type_and_meta(
        &self,
        name: &str,
        text: &str,
        service: Option<&str>,
        tags: &[String],
        received_ms: i64,
    ) -> Option<ParsedLogEvent> {
        let kind = &self.types[self.type_named(name)?];
        let mut event = ParsedLogEvent::new_at(text, received_ms);
        event.tags.extend_from_slice(tags);
        kind.run(&mut event, service, received_ms)?;
        Some(event)
    }

    /// The number of the type with this name.
    fn type_named(&self, name: &str) -> Option<usize> {
        let name = name.trim();
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        self.by_name.get(name.as_ref()).copied()
    }

    /// Reads a log as one of the type `number` into `event`. `None` when it is not one.
    fn read(
        &self,
        number: usize,
        text: &str,
        service: Option<&str>,
        received_ms: i64,
        event: &mut ParsedLogEvent,
    ) -> Option<ExecTrack> {
        let _ = reset_event(event, text, received_ms);
        let track = self.types[number].run(event, service, received_ms)?;
        event.matched.then_some(track)
    }

    /// Finds the type of a log and reads it. `hint` is what a field of the log says its type is.
    pub fn detect_and_parse(
        &self,
        hint: Option<&str>,
        service: &[u8],
        text: &str,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Option<(&str, ParsedLogEvent)> {
        let named = hint.and_then(|name| self.type_named(name));
        let found = self.detect(named, [None; 4], service, text, received_ms, cache);
        self.flush_counts(cache);
        let number = found?;
        let event = std::mem::replace(&mut cache.event, empty_event());
        Some((self.types[number].id.as_str(), event))
    }

    /// The type that the name of a file or of one of its folders says, like `/var/log/nginx/a.log`.
    fn type_of_file(&self, path: &str) -> Option<usize> {
        let mut parts = path.rsplit('/');
        let file = parts.next()?;
        let words = file.split_once('.').map_or(file, |(name, _)| name);
        let word = words.split(['-', '_']).next()?;
        [words, word]
            .into_iter()
            .chain(parts)
            .find_map(|name| self.type_named(name))
    }

    /// Adds what a worker counted to the counts of all.
    pub(crate) fn flush_counts(&self, cache: &mut LogShapeCache) {
        let counts = &mut cache.counts;
        let all = &self.counters;
        let add = |total: &AtomicU64, count: &mut u64| {
            if *count > 0 {
                total.fetch_add(std::mem::take(count), Ordering::Relaxed);
            }
        };
        add(&all.unknown, &mut counts.unknown);
        add(&all.unclear, &mut counts.unclear);
        add(&all.named, &mut counts.named);
        add(&all.remembered, &mut counts.remembered);
        add(&all.checked_again, &mut counts.checked_again);
        for (total, count) in self.seen.iter().zip(&mut counts.seen) {
            add(total, count);
        }
    }

    /// Whether a log may be of a known type, going by its text and the names it came with. If not,
    /// it counts as one of no known type, and [`Self::apply_to_tape`] would leave it as it is.
    #[inline]
    pub(crate) fn may_know(
        &self,
        service: &[u8],
        fields: &LogFields<'_>,
        text: &[u8],
        cache: &mut LogShapeCache,
    ) -> bool {
        let may = self.is_name(service, cache)
            || self.has_name(fields, cache)
            || self.detector.may_find(text);
        cache.counts.unknown += u64::from(!may);
        may
    }

    /// Whether a type has this name.
    fn is_name(&self, name: &[u8], cache: &mut LogShapeCache) -> bool {
        let is_name =
            |name| std::str::from_utf8(name).is_ok_and(|name| self.type_named(name).is_some());
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            return is_name(name);
        }
        let place = usize::try_from(hash_bytes(name) % NAMES as u64).unwrap_or(0);
        let (known, known_is) = &mut cache.names[place];
        if known != name {
            *known_is = is_name(name);
            known.clear();
            known.extend_from_slice(name);
        }
        *known_is
    }

    /// Whether a field may name the type of a log or what wrote it.
    fn has_name(&self, fields: &LogFields<'_>, cache: &mut LogShapeCache) -> bool {
        let is_record = fields.list.is_empty() && fields.syslog.is_none();
        if is_record && cache.record.0 == fields.record {
            return cache.record.1;
        }
        let mut found = false;
        fields.for_each_of_source(|name, value| {
            found = found
                || !value.is_simple()
                || match name {
                    b"log.file.path" => std::str::from_utf8(&value.text())
                        .is_ok_and(|path| self.type_of_file(path).is_some()),
                    _ if NAMED_IN.contains(&name) || WRITTEN_BY.contains(&name) => {
                        self.is_name(&value.text(), cache)
                    }
                    _ => false,
                };
        });
        if is_record {
            cache.record.0.clear();
            cache.record.0.extend_from_slice(fields.record);
            cache.record.1 = found;
        }
        found
    }

    /// Finds the type of a log, leaving the parsed result in `cache.event`. `named` is the one
    /// that a field says it has, and `written_by` are those that what wrote it is named after.
    fn detect(
        &self,
        named: Option<usize>,
        written_by: [Option<usize>; 4],
        service: &[u8],
        text: &str,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Option<usize> {
        let found = self.find(named, written_by, service, text, received_ms, cache);
        if let Some(number) = found {
            cache.counts.seen.resize(self.seen.len(), 0);
            cache.counts.seen[number] += 1;
        }
        found
    }

    fn find(
        &self,
        named: Option<usize>,
        written_by: [Option<usize>; 4],
        service: &[u8],
        text: &str,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Option<usize> {
        if let Some(number) = named {
            let _ = reset_event(&mut cache.event, text, received_ms);
            let is_json = !cache.event.custom.is_empty();
            let ran = self.types[number].run(&mut cache.event, None, received_ms);
            if ran.is_some() && (cache.event.matched || is_json) {
                cache.counts.named += 1;
                return Some(number);
            }
        }
        let service_name = std::str::from_utf8(service).ok().filter(|s| !s.is_empty());
        let of_service = service_name.and_then(|name| self.type_named(name));
        for number in written_by.into_iter().chain([of_service]).flatten() {
            if let Some(track) =
                self.read(number, text, service_name, received_ms, &mut cache.event)
                && (track.matched_non_catchall_grok || track.specific_changes > 0)
            {
                cache.counts.named += 1;
                return Some(number);
            }
        }

        if !self.detector.may_find(text.as_bytes()) {
            cache.counts.unknown += 1;
            return None;
        }
        let shape = log_shape_id(service, text.as_bytes());
        match cache.entries.get(&shape).copied() {
            Some(Known::Type(number, marker)) => {
                let marker = marker.and_then(|marker| self.detector.text(marker));
                if marker
                    .is_none_or(|marker| memmem::find(text.as_bytes(), marker.as_bytes()).is_some())
                    && self
                        .read(number, text, None, received_ms, &mut cache.event)
                        .is_some()
                {
                    cache.counts.remembered += 1;
                    return Some(number);
                }
                cache.counts.checked_again += 1;
            }
            Some(Known::Unknown) => {
                cache.counts.unknown += 1;
                return None;
            }
            Some(Known::Unclear) => {
                cache.counts.unclear += 1;
                return None;
            }
            None => {
                let is_json = text.trim_start().starts_with('{');
                if let Some((number, marker)) =
                    self.try_recent(service, text, is_json, received_ms, cache)
                {
                    cache.insert(shape, Known::Type(number, Some(marker)));
                    cache.counts.remembered += 1;
                    return Some(number);
                }
            }
        }
        let is_json = text.trim_start().starts_with('{');
        let result = self.compare(text, is_json, received_ms, cache);
        let known = match &result {
            Ok(fit) => {
                let has_form = fit.structural || self.types[fit.found.type_idx].json_hint;
                if fit.found.unique_hits >= if has_form { 1 } else { 3 } {
                    let (texts, texts_len) = fit.found.top_texts();
                    cache.remember_recent(fit.found.type_idx, service, is_json, texts, texts_len);
                }
                Known::Type(fit.found.type_idx, fit.found.marker.map(|(_, text)| text))
            }
            Err(known) => *known,
        };
        if !std::mem::take(&mut cache.is_skipped) {
            cache.insert(shape, known);
        }
        match known {
            Known::Type(..) => {}
            Known::Unknown => cache.counts.unknown += 1,
            Known::Unclear => cache.counts.unclear += 1,
        }
        result.ok().map(|fit| fit.found.type_idx)
    }

    /// Tries recently matched types whose distinguishing texts all appear in `text`.
    /// On `Some((number, marker))`, `cache.event` holds the parsed event and the hit moves first.
    fn try_recent(
        &self,
        service: &[u8],
        text: &str,
        is_json: bool,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Option<(usize, usize)> {
        let mut hit = None;
        for (idx, recent) in cache.recent.iter().enumerate() {
            if recent.is_json != is_json || recent.service.as_slice() != service {
                continue;
            }
            let texts = &recent.texts[..usize::from(recent.texts_len)];
            if texts.is_empty()
                || !texts.iter().all(|&id| {
                    self.detector.text(id as usize).is_some_and(|needle| {
                        memmem::find(text.as_bytes(), needle.as_bytes()).is_some()
                    })
                })
            {
                continue;
            }
            if let Some(track) =
                self.read(recent.type_idx, text, None, received_ms, &mut cache.event)
                && (track.matched_non_catchall_grok
                    || track.grok_extracted_fields > 0
                    || self.types[recent.type_idx].json_hint)
            {
                hit = Some((idx, recent.type_idx, recent.texts[0] as usize));
                break;
            }
        }
        let (idx, number, marker) = hit?;
        cache.recent[..=idx].rotate_right(1);
        Some((number, marker))
    }

    /// Runs the steps of the types whose text is in the log, and takes the one that fits best.
    /// On `Ok`, the winning parsed event is in `cache.event`.
    fn compare(
        &self,
        text: &str,
        is_json: bool,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Result<Fit, Known> {
        self.detector
            .find(text, is_json, &self.types, &mut cache.scratch);
        // No steps can make up for text that is missing.
        let may_be = |found: &Found| found.has_enough(is_json, self.types[found.type_idx].least);
        if !cache.scratch.found.iter().any(may_be) {
            return Err(Known::Unknown);
        }
        // To try all types takes long. When it was in vain for many logs with the same texts, only
        // one of many is tried.
        let texts = cache.scratch.all_texts;
        if let Some((known, count)) = cache.no_type.get_mut(&texts) {
            *count = count.wrapping_add(1);
            if *count > IN_VAIN && !count.is_multiple_of(IN_VAIN) {
                cache.is_skipped = true;
                return Err(*known);
            }
        }
        let result = self.try_types(text, is_json, received_ms, cache);
        match &result {
            Ok(_) => {
                cache.no_type.remove(&texts);
            }
            Err(known) => {
                if cache.no_type.len() >= cache.cap {
                    cache.no_type.clear();
                }
                cache.no_type.entry(texts).or_insert((*known, 1)).0 = *known;
            }
        }
        result
    }

    /// Runs the steps of all types in `cache.scratch.found`.
    fn try_types(
        &self,
        text: &str,
        is_json: bool,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> Result<Fit, Known> {
        let has_json_obj = is_json && reset_event(&mut cache.start, text, received_ms);
        let mut best: Option<Fit> = None;
        let mut second: Option<Fit> = None;
        let total = cache.scratch.found.len();
        for idx in 0..total {
            let found = cache.scratch.found[idx];
            if best.as_ref().is_some_and(|b| b.beats_any_fit_of(&found)) {
                continue;
            }
            if has_json_obj {
                if idx + 1 == total {
                    std::mem::swap(&mut cache.trial, &mut cache.start);
                } else {
                    clone_event_from(&mut cache.trial, &cache.start);
                }
            } else {
                reset_plain(&mut cache.trial, text);
            }
            let kind = &self.types[found.type_idx];
            let Some(track) = kind.run(&mut cache.trial, None, received_ms) else {
                continue;
            };
            if !cache.trial.matched {
                continue;
            }
            let fit = Fit::new(found, kind.least, &track, is_json);
            let rank = |fit: &Fit| (fit.sufficient, fit.score);
            if best.as_ref().is_none_or(|best| rank(&fit) > rank(best)) {
                second = best.replace(fit);
                std::mem::swap(&mut cache.event, &mut cache.trial);
            } else if second
                .as_ref()
                .is_none_or(|second| rank(&fit) > rank(second))
            {
                second = Some(fit);
            }
        }
        let best = best.ok_or(Known::Unknown)?;
        let Some(second) = second else {
            return best.sufficient.then_some(best).ok_or(Known::Unknown);
        };
        let (unique, sufficient) = (second.found.unique, second.sufficient);
        if best.sufficient && best.beats(second.score, unique, sufficient, second.structural) {
            Ok(best)
        } else {
            Err(Known::Unclear)
        }
    }

    /// Finds the type of a log and adds the fields that its text has. Fields that the log came
    /// with stay as they are, and so does a log of no known type.
    pub fn apply_to_tape(
        &self,
        tape: &mut EventTape,
        event: usize,
        received_ms: i64,
        cache: &mut LogShapeCache,
    ) -> bool {
        let Some(meta) = tape.event(event).copied() else {
            return false;
        };
        let Some(text) = tape.str_slice(meta.body) else {
            cache.counts.unknown += 1;
            return false;
        };
        let field = |name: &[u8]| std::str::from_utf8(tape.get_str(event, name)?).ok();
        let (mut named, mut written_by) = (None, [None; 4]);
        if !tape.raw_fields(event).is_empty() {
            named = NAMED_IN.iter().find_map(|name| field(name));
            for (number, name) in written_by.iter_mut().zip(WRITTEN_BY) {
                *number = field(name).and_then(|name| self.type_named(name));
            }
            if let Some(path) = field(b"log.file.path") {
                if cache.file.0 != path.as_bytes() {
                    cache.file = (path.as_bytes().to_vec(), self.type_of_file(path));
                }
                written_by[3] = cache.file.1;
            }
        }
        let named = named.and_then(|name| self.type_named(name));
        let service = tape.slice(meta.service);
        let Some(number) = self.detect(named, written_by, service, text, received_ms, cache) else {
            return false;
        };

        let parsed = &cache.event;
        let new_text = self.replace_body && parsed.message != text;
        let new_service = parsed.service.as_ref().filter(|_| service.is_empty());
        if new_text {
            tape.set_body(event, parsed.message.as_bytes());
        }
        if let Some(service) = new_service {
            tape.set_service(event, service.as_bytes());
        }
        if let Some(ev) = tape.event_mut(event) {
            if let Some(time) = parsed.timestamp_ms.filter(|time| *time > 0) {
                ev.timestamp_ns = epoch_to_unix_ns(time);
            }
            if let Some(severity) = parsed.otlp_severity() {
                ev.severity = severity;
            }
        }
        let name = self.types[number].id.as_bytes();
        let _ = tape.set_str(event, b"hallow.log_type", name);
        let ids = [
            ("status", &parsed.status),
            ("trace_id", &parsed.trace_id),
            ("span_id", &parsed.span_id),
        ];
        let tags = parsed.tags.iter().filter_map(|tag| tag.split_once(':'));
        for (name, value) in ids
            .iter()
            .filter_map(|(name, value)| Some((*name, value.as_deref()?)))
            .chain(tags)
        {
            if !name.is_empty() && tape.get_field(event, name.as_bytes()).is_none() {
                let range = tape.push_bytes(value.as_bytes());
                let _ = tape.push_new_field(event, name.as_bytes(), FieldValue::Str(range));
            }
        }
        let path = &mut cache.path;
        path.clear();
        if path.capacity() > 1024 {
            path.shrink_to(1024);
        }
        let mut state = AddState {
            prefix: tape.raw_fields(event).len(),
            appended: false,
            empty_root: false,
            path,
        };
        add_fields(tape, event, &mut state, &parsed.custom, false);
        true
    }
}

fn empty_event() -> ParsedLogEvent {
    ParsedLogEvent {
        message: String::new(),
        timestamp_ms: None,
        status: None,
        service: None,
        trace_id: None,
        span_id: None,
        tags: Vec::new(),
        custom: Map::new(),
        matched: false,
    }
}

fn clear_message(msg: &mut String) {
    msg.clear();
    if msg.capacity() > MAX_KEPT_MSG_BYTES {
        msg.shrink_to(MAX_KEPT_MSG_BYTES);
    }
}

fn reset_plain(ev: &mut ParsedLogEvent, text: &str) {
    if ev.message != text {
        clear_message(&mut ev.message);
        ev.message.push_str(text);
    }
    ev.timestamp_ms = None;
    ev.status = None;
    ev.service = None;
    ev.trace_id = None;
    ev.span_id = None;
    ev.tags.clear();
    ev.custom.clear();
    ev.matched = false;
}

/// Resets `ev` like `ParsedLogEvent::new_at`, reusing its buffers.
/// Returns `true` when `raw_message` parsed as a JSON object.
fn reset_event(ev: &mut ParsedLogEvent, raw_message: &str, received_ms: i64) -> bool {
    ev.timestamp_ms = None;
    ev.status = None;
    ev.service = None;
    ev.trace_id = None;
    ev.span_id = None;
    ev.tags.clear();
    ev.custom.clear();
    ev.matched = false;

    let trimmed = raw_message.trim_start();
    if trimmed.starts_with('{') {
        let trimmed = trimmed.trim_end();
        if trimmed.ends_with('}')
            && let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(trimmed)
        {
            clear_message(&mut ev.message);
            if let Some(Value::String(m)) = obj.get("message") {
                ev.message.push_str(m);
                obj.remove("message");
            } else {
                ev.message.push_str(raw_message);
            }
            if let Some(Value::String(s)) = obj.get("status") {
                ev.status = Some(values::normalize_status_str(s));
            }
            if let Some(Value::String(s)) = obj.get("service") {
                ev.service = Some(s.clone());
            }
            if let Some(ts) = obj
                .get("timestamp")
                .and_then(|v| values::parse_value_to_epoch_ms(v, received_ms))
            {
                ev.timestamp_ms = Some(ts);
            }
            values::strip_json_nulls(&mut obj);
            ev.custom = obj;
            return true;
        }
    }
    if ev.message != raw_message {
        clear_message(&mut ev.message);
        ev.message.push_str(raw_message);
    }
    false
}

fn clone_event_from(dst: &mut ParsedLogEvent, src: &ParsedLogEvent) {
    dst.message.clone_from(&src.message);
    dst.timestamp_ms = src.timestamp_ms;
    dst.status.clone_from(&src.status);
    dst.service.clone_from(&src.service);
    dst.trace_id.clone_from(&src.trace_id);
    dst.span_id.clone_from(&src.span_id);
    dst.tags.clone_from(&src.tags);
    dst.custom.clone_from(&src.custom);
    dst.matched = src.matched;
}

struct AddState<'a> {
    /// Raw field count on the event before `parsed.custom` starts.
    prefix: usize,
    /// Set after the first custom field is pushed (relocation can only happen then).
    appended: bool,
    /// Set if a top-level empty key was seen, which can collide with later dot-free paths.
    empty_root: bool,
    path: &'a mut String,
}

fn has_field_before(tape: &EventTape, event: usize, limit: usize, key: &[u8]) -> bool {
    let bytes = tape.bytes();
    let fields = tape.raw_fields(event);
    let end = limit.min(fields.len());
    fields[..end]
        .iter()
        .any(|f| f.active && f.key.as_slice(bytes) == key)
}

/// Adds the fields of an object, each under its path with dots.
fn add_fields(
    tape: &mut EventTape,
    event: usize,
    state: &mut AddState<'_>,
    fields: &Map<String, Value>,
    dotted: bool,
) {
    let length = state.path.len();
    for (name, value) in fields {
        if length == 0 && name.is_empty() {
            state.empty_root = true;
        }
        // In BTreeMap order, `"a"` visits before `"a.b"`, so only a key with a dot
        // (or empty key) can collide with an earlier path from `parsed.custom`.
        let check_all = dotted || state.empty_root || name.is_empty() || name.contains('.');
        if length > 0 {
            state.path.push('.');
        }
        state.path.push_str(name);
        if let Value::Object(inner) = value {
            add_fields(tape, event, state, inner, check_all);
        } else {
            add_custom_value(tape, event, state, value, check_all);
        }
        state.path.truncate(length);
    }
}

/// Adds a custom field unless an existing field already has its name.
fn add_custom_value(
    tape: &mut EventTape,
    event: usize,
    state: &mut AddState<'_>,
    value: &Value,
    check_all: bool,
) {
    let name = state.path.as_bytes();
    if name.is_empty() {
        return;
    }
    let limit = if check_all { usize::MAX } else { state.prefix };
    if has_field_before(tape, event, limit, name) {
        return;
    }
    let field_val = match value {
        Value::Null | Value::Object(_) => return,
        Value::Bool(b) => FieldValue::Bool(*b),
        Value::String(s) => FieldValue::Str(tape.push_bytes(s.as_bytes())),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => FieldValue::Int(i),
            (None, Some(f)) => FieldValue::Float(f),
            (None, None) => return,
        },
        Value::Array(_) => FieldValue::Json(tape.push_bytes(value.to_string().as_bytes())),
    };
    if tape.push_new_field(event, name, field_val) && !state.appended {
        state.appended = true;
        // If pushing relocated an earlier event, tombstones in `prefix` were compacted away.
        state.prefix = tape.raw_fields(event).len().saturating_sub(1);
    }
}

/// Reads and checks all definitions in a folder.
fn read_folder(folder: &Path, ocsf: bool) -> Result<Vec<(LogType, Marks)>, String> {
    let wrong = |path: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(|e| wrong(folder, &e))? {
        let path = entry.map_err(|e| wrong(folder, &e))?.path();
        if path.extension().is_some_and(|end| end == "json") {
            paths.push(path);
        }
    }
    paths.sort();
    let read = |path: &std::path::PathBuf| {
        let text = std::fs::read_to_string(path).map_err(|e| wrong(path, &e))?;
        let def: LogTypeDef = serde_json::from_str(&text).map_err(|e| wrong(path, &e))?;
        LogType::from_def(def, ocsf).map_err(|e| wrong(path, &e))
    };
    paths.iter().map(read).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::grok::set_nested_value;
    use super::query::{eval_query, parse_query};
    use super::web::{parse_datadog_url, parse_user_agent};
    use super::*;

    #[test]
    fn disabled_config_costs_nothing() {
        let cfg = LogTypesConfig::default();
        assert!(!cfg.enabled);
        let reg = LogTypeRegistry::compile(&cfg).unwrap();
        assert!(!reg.is_enabled());
        assert!(reg.is_empty());
    }

    #[test]
    fn url_and_user_agent_parsers_match_datadog_shape() {
        let url = parse_datadog_url("/datadoghq/company?test=var1%20Pl", false);
        assert_eq!(url["path"], Value::from("/datadoghq/company"));
        assert_eq!(url["queryString"]["test"], Value::from("var1%20Pl"));

        let url2 = parse_datadog_url("http://174.138.82.103:80/sql/sql-admin/", false);
        assert_eq!(url2["scheme"], Value::from("http"));
        assert_eq!(url2["host"], Value::from("174.138.82.103"));
        assert_eq!(url2["port"], Value::from(80));
        assert_eq!(url2["path"], Value::from("/sql/sql-admin/"));

        let ua = parse_user_agent(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/40.0.2214.111 Safari/537.36",
        );
        assert_eq!(ua["browser"]["family"], Value::from("Chrome"));
        assert_eq!(ua["browser"]["major"], Value::from("40"));
        assert_eq!(ua["browser"]["patch_minor"], Value::from("111"));
        assert_eq!(ua["device"]["brand"], Value::from("Apple"));
        assert_eq!(ua["device"]["family"], Value::from("Mac"));
        assert_eq!(ua["os"]["family"], Value::from("Mac OS X"));
        assert_eq!(ua["os"]["patch"], Value::from("1"));
    }

    #[test]
    fn browsers_systems_and_devices_are_known() {
        let windows = "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 Chrome/40.0 Safari/537.36";
        for (agent, wanted) in [
            (windows, "Chrome 40|Windows 7|Other"),
            (
                "Mozilla/5.0 (Windows NT 10.0) Edg/120.0",
                "Edge 120|Windows 10|Other",
            ),
            (
                "Mozilla/5.0 (Windows NT 6.0) Firefox/50.1",
                "Firefox 50|Windows Vista|Other",
            ),
            (
                "Mozilla/4.0 (compatible; MSIE 6.0; Windows 98)",
                "IE 6|Windows 98|Other",
            ),
            (
                "Mozilla/4.0 (compatible; MSIE 5.0; Windows 95)",
                "IE 5|Windows 95|Other",
            ),
            (
                "Mozilla/4.0 (compatible; MSIE 5.0; Windows 2000)",
                "IE 5|Windows 2000|Other",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Version/17.1 Safari/604",
                "Safari 17|iOS 17|iPhone",
            ),
            (
                "Mozilla/5.0 (iPad; CPU OS 16_2) CriOS/119.0",
                "Chrome Mobile iOS 119|iOS 16|iPad",
            ),
            (
                "Mozilla/5.0 (Linux; Android 13; Pixel) Chrome/120.0 Mobile",
                "Chrome 120|Android 13|",
            ),
            ("python-requests/2.31.0", "Python Requests 2||"),
            ("Java/1.8.0_181", "Java 8||"),
            ("Mediatoolkitbot (x)", "Mediatoolkitbot ||"),
            ("x GoogleImageProxy", "GmailImageProxy ||"),
        ] {
            let found = parse_user_agent(agent);
            let text = |part: &str, name: &str| {
                let value = found.get(part).and_then(|part| part.get(name));
                value.and_then(Value::as_str).unwrap_or_default().to_owned()
            };
            let wanted: Vec<&str> = wanted.split('|').collect();
            let browser = format!("{} {}", text("browser", "family"), text("browser", "major"));
            assert_eq!(browser, wanted[0], "{agent}");
            if !wanted[1].is_empty() {
                let system = format!("{} {}", text("os", "family"), text("os", "major"));
                assert_eq!(system, wanted[1], "{agent}");
            }
            if !wanted[2].is_empty() {
                assert_eq!(text("device", "family"), wanted[2], "{agent}");
            }
        }
        let url = parse_datadog_url("http://[::1]:80/a%20b?x=1+2", false);
        assert_eq!((&url["host"], &url["port"]), (&"[::1]".into(), &80.into()));
    }

    #[test]
    fn every_form_of_a_query_works() {
        let mut ev = ParsedLogEvent::new("one two");
        ev.status = Some("error".to_owned());
        ev.service = Some("web".to_owned());
        ev.tags = vec!["env:prod".to_owned()];
        for (path, value) in [
            ("n", Value::from(5)),
            ("text", Value::from("a \"b\"")),
            ("on", Value::from(true)),
            ("list", serde_json::json!(["x", "y"])),
        ] {
            set_nested_value(&mut ev.custom, path, value);
        }
        for (query, wanted) in [
            ("*", true),
            ("status:error", true),
            ("service:(api OR web)", true),
            ("env:prod", true),
            ("env:test", false),
            ("@n:>4 @n:>=5 @n:<6 @n:<=5", true),
            ("@n:>5", false),
            ("@n:[* TO 5]", true),
            ("@n:{5 TO *}", false),
            ("@n:5", true),
            ("@n:x", false),
            ("@on:true", true),
            ("@list:y", true),
            ("NOT @n:5", false),
            ("(@n:1 OR @n:5) AND -status:info", true),
            (r#"@text:"a \"b\"""#, true),
            ("two", true),
            ("three", false),
        ] {
            assert_eq!(eval_query(&parse_query(query), &ev), wanted, "{query}");
        }
    }

    #[test]
    fn logs_that_no_type_fits_are_not_tried_each_time() {
        let mut def = crate::log_types::definition::LogTypeDef {
            id: "own".to_owned(),
            name: "Own".to_owned(),
            upstream_repo: String::new(),
            upstream_commit: String::new(),
            upstream_path: String::new(),
            license: String::new(),
            sources: Vec::new(),
            detect_literals: vec!["OWN_MARK_ONE".to_owned(), "OWN_MARK_TWO".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![ProcessorDef::GrokParser {
                name: String::new(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules: "r OWN_MARK_ONE %{integer:n} %{data:rest}".to_owned(),
            }],
            unsupported_processors: Vec::new(),
        };
        let reg = LogTypeRegistry::from_defs(vec![def.clone()]).unwrap();
        let mut cache = LogShapeCache::default();
        let mut is_known = |text: &str| {
            let found = reg.detect_and_parse(None, b"", text, 0, &mut cache);
            found.is_some()
        };
        let words = ["alpha", "beta", "gamma", "delta", "omega"];
        let word = |n: usize| format!("{} {}", words[n % 5], words[n / 5 % 5]);
        for n in 0..25 {
            assert!(!is_known(&format!("OWN_MARK_ONE wrong {}", word(n))));
        }
        // One that fits is found, and then the others are looked at again.
        assert!(is_known("OWN_MARK_ONE 5 fits"));
        for n in 0..200 {
            let more = format!("{} {}", word(n), word(n / 25));
            assert!(!is_known(&format!("OWN_MARK_ONE wrong {more}")));
        }
        let later = (0..130)
            .filter(|n| is_known(&format!("OWN_MARK_ONE 5 {} x{}", word(*n), word(n / 25))));
        assert!(later.count() >= 60);

        // With too little of its text, a log is not taken for one of the type.
        def.detect_least = 2;
        let reg = LogTypeRegistry::from_defs(vec![def]).unwrap();
        let mut cache = LogShapeCache::default();
        let mut is_known = |text: &str| {
            let found = reg.detect_and_parse(None, b"", text, 0, &mut cache);
            found.is_some()
        };
        assert!(!is_known("OWN_MARK_ONE 5 x"));
        assert!(is_known("OWN_MARK_ONE 5 OWN_MARK_TWO"));
    }

    #[test]
    fn query_evaluator_handles_ranges_or_wildcards_and_negation() {
        let mut ev = ParsedLogEvent::new("hello");
        set_nested_value(&mut ev.custom, "http.status_code", Value::from(404));
        set_nested_value(
            &mut ev.custom,
            "http.useragent_details.os.family",
            Value::from("FreeBSD"),
        );

        assert!(eval_query(
            &parse_query("@http.status_code:[400 TO 499]"),
            &ev
        ));
        assert!(!eval_query(
            &parse_query("@http.status_code:[200 TO 299]"),
            &ev
        ));
        assert!(eval_query(
            &parse_query("@http.useragent_details.os.family:(Linux OR *BSD*)"),
            &ev
        ));
        assert!(eval_query(&parse_query("-@missing_field:*"), &ev));
    }

    #[test]
    fn shape_cache_remembers_and_rechecks_on_failure() {
        let def_a = LogTypeDef {
            id: "alpha".to_owned(),
            name: "Alpha".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "a.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["alpha".to_owned()],
            detect_literals: vec!["ALPHA_EVENT".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![ProcessorDef::GrokParser {
                name: "parse".to_owned(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules: "r ALPHA_EVENT id=%{integer:event_id}".to_owned(),
            }],
            unsupported_processors: Vec::new(),
        };
        let reg = LogTypeRegistry::from_defs(vec![def_a]).unwrap();
        let mut cache = LogShapeCache::default();

        let recv_ms = 1_767_225_600_000_i64; // 2026-01-01T00:00:00Z
        let (id1, ev1) = reg
            .detect_and_parse(None, b"", "ALPHA_EVENT id=42", recv_ms, &mut cache)
            .unwrap();
        assert_eq!(id1, "alpha");
        assert_eq!(ev1.custom["event_id"], Value::from(42));
        assert_eq!(reg.stats_snapshot().cache_hits_total, 0);

        // Same shape (different number) hits shape cache!
        let (id2, ev2) = reg
            .detect_and_parse(None, b"", "ALPHA_EVENT id=999", recv_ms, &mut cache)
            .unwrap();
        assert_eq!(id2, "alpha");
        assert_eq!(ev2.custom["event_id"], Value::from(999));
        assert_eq!(reg.stats_snapshot().cache_hits_total, 1);

        // Unknown log passes through as None and increments unknown metric.
        assert!(
            reg.detect_and_parse(None, b"", "completely unknown line", recv_ms, &mut cache)
                .is_none()
        );
        assert_eq!(reg.stats_snapshot().unknown_total, 1);
    }

    #[test]
    fn apply_to_tape_resolves_yearless_dates_from_receive_time() {
        use crate::log_types::grok::days_from_civil;
        use crate::tape::EventKind;

        let def = LogTypeDef {
            id: "syslog_test".to_owned(),
            name: "Syslog Test".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "s.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["syslog_test".to_owned()],
            detect_literals: vec!["SYSLOG_TURN".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![
                ProcessorDef::GrokParser {
                    name: "parse".to_owned(),
                    enabled: true,
                    source: "message".to_owned(),
                    support_rules: String::new(),
                    match_rules: r#"r %{date("MMM dd HH:mm:ss"):ts} SYSLOG_TURN %{data:msg}"#
                        .to_owned(),
                },
                ProcessorDef::DateRemapper {
                    name: "date".to_owned(),
                    enabled: true,
                    sources: vec!["ts".to_owned()],
                },
            ],
            unsupported_processors: Vec::new(),
        };
        let reg = LogTypeRegistry::from_defs(vec![def]).unwrap();
        let mut cache = LogShapeCache::default();

        // Dec 31 received on 2027-01-01T00:00:05Z -> 2026-12-31.
        let recv_jan1_2027 = days_from_civil(2027, 1, 1) * 86_400_000 + 5_000;
        let expected_dec31_2026 =
            days_from_civil(2026, 12, 31) * 86_400_000 + (23 * 3600 + 59 * 60 + 50) * 1_000;
        let mut tape = EventTape::with_capacity(4096, 64, 8);
        let idx = tape.push_event(EventKind::Log, 0, 0, b"", b"Dec 31 23:59:50 SYSLOG_TURN ok");
        assert!(reg.apply_to_tape(&mut tape, idx, recv_jan1_2027, &mut cache));
        assert_eq!(
            tape.event(idx).unwrap().timestamp_ns,
            expected_dec31_2026.cast_unsigned() * 1_000_000
        );

        // Jan 1 received on 2026-12-31T23:59:50Z -> 2027-01-01.
        let recv_dec31_2026 = expected_dec31_2026;
        let expected_jan1_2027 = recv_jan1_2027;
        let idx2 = tape.push_event(EventKind::Log, 0, 0, b"", b"Jan 01 00:00:05 SYSLOG_TURN ok");
        assert!(reg.apply_to_tape(&mut tape, idx2, recv_dec31_2026, &mut cache));
        assert_eq!(
            tape.event(idx2).unwrap().timestamp_ns,
            expected_jan1_2027.cast_unsigned() * 1_000_000
        );
    }

    #[test]
    fn apply_to_tape_preserves_original_body_and_sender_service() {
        use crate::tape::EventKind;

        let def = LogTypeDef {
            id: "msgsvc_test".to_owned(),
            name: "MsgSvc Test".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "m.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["msgsvc_test".to_owned()],
            detect_literals: vec!["MSGSVC_TAG".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![
                ProcessorDef::GrokParser {
                    name: "parse".to_owned(),
                    enabled: true,
                    source: "message".to_owned(),
                    support_rules: String::new(),
                    match_rules:
                        r"r MSGSVC_TAG svc=%{word:parsed_svc} msg=%{word:short_msg} extra=%{data:extra}"
                            .to_owned(),
                },
                ProcessorDef::MessageRemapper {
                    name: "msg".to_owned(),
                    enabled: true,
                    sources: vec!["short_msg".to_owned()],
                },
                ProcessorDef::ServiceRemapper {
                    name: "svc".to_owned(),
                    enabled: true,
                    sources: vec!["parsed_svc".to_owned()],
                },
            ],
            unsupported_processors: Vec::new(),
        };
        let reg = LogTypeRegistry::from_defs(vec![def]).unwrap();
        let mut cache = LogShapeCache::default();
        let raw_line = b"MSGSVC_TAG svc=parsed_service msg=hello extra=keep-this-context";
        let recv_ms = 1_767_225_600_000_i64;

        // 1. Default behavior: keeps original body AND never replaces sender's service.
        let mut tape = EventTape::with_capacity(4096, 64, 8);
        let idx = tape.push_event(EventKind::Log, 0, 0, b"sender-svc", raw_line);
        assert!(reg.apply_to_tape(&mut tape, idx, recv_ms, &mut cache));
        let ev = tape.event(idx).unwrap();
        assert_eq!(tape.slice(ev.body), raw_line);
        assert_eq!(tape.slice(ev.service), b"sender-svc");

        // 2. When sender service is empty, parsed service is applied.
        let idx2 = tape.push_event(EventKind::Log, 0, 0, b"", raw_line);
        assert!(reg.apply_to_tape(&mut tape, idx2, recv_ms, &mut cache));
        let ev2 = tape.event(idx2).unwrap();
        assert_eq!(tape.slice(ev2.body), raw_line);
        assert_eq!(tape.slice(ev2.service), b"parsed_service");

        // 3. Opt-in `replace_body = true` replaces body, but still preserves sender's service.
        let mut reg_replace = reg;
        reg_replace.replace_body = true;
        let idx3 = tape.push_event(EventKind::Log, 0, 0, b"sender-svc", raw_line);
        assert!(reg_replace.apply_to_tape(&mut tape, idx3, recv_ms, &mut cache));
        let ev3 = tape.event(idx3).unwrap();
        assert_eq!(tape.slice(ev3.body), b"hello");
        assert_eq!(tape.slice(ev3.service), b"sender-svc");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ambiguous_and_catchall_logs_never_guess() {
        let make_http_type = |id: &str| {
            LogTypeDef {
            id: id.to_owned(),
            name: id.to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: format!("{id}.yaml"),
            license: "BSD-3-Clause".to_owned(),
            sources: vec![id.to_owned()],
            detect_literals: vec!["HTTP/".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![ProcessorDef::GrokParser {
                name: "access".to_owned(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules:
                    r#"r %{ip:client} - %{word:user} "%{word:method} %{notSpace:url} HTTP/%{notSpace:ver}" %{integer:status}"#
                        .to_owned(),
            }],
            unsupported_processors: Vec::new(),
        }
        };
        let catchall_text = LogTypeDef {
            id: "generic_text".to_owned(),
            name: "Generic Text".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "g.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["generic_text".to_owned()],
            detect_literals: vec!["INFO".to_owned()],
            detect_least: 0,
            json_hint: false,
            processors: vec![ProcessorDef::GrokParser {
                name: "catchall".to_owned(),
                enabled: true,
                source: "message".to_owned(),
                support_rules: String::new(),
                match_rules: r#"r %{date("yyyy-MM-dd HH:mm:ss"):ts} %{word:level} %{data:msg}"#
                    .to_owned(),
            }],
            unsupported_processors: Vec::new(),
        };
        let catchall_json = LogTypeDef {
            id: "generic_json".to_owned(),
            name: "Generic JSON".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "j.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["generic_json".to_owned()],
            detect_literals: vec!["\"timestamp\"".to_owned()],
            detect_least: 0,
            json_hint: true,
            processors: vec![ProcessorDef::DateRemapper {
                name: "date".to_owned(),
                enabled: true,
                sources: vec!["timestamp".to_owned()],
            }],
            unsupported_processors: Vec::new(),
        };

        let reg = LogTypeRegistry::from_defs(vec![
            make_http_type("nginx"),
            make_http_type("apache"),
            catchall_text,
            catchall_json,
        ])
        .unwrap();
        let mut cache = LogShapeCache::default();
        let recv_ms = 1_767_225_600_000_i64;

        let access_line = r#"127.0.0.1 - frank "GET /index.html HTTP/1.1" 200"#;
        // Two types have the same format: none is taken, the second time as well.
        assert!(
            reg.detect_and_parse(None, b"", access_line, recv_ms, &mut cache)
                .is_none()
        );
        let undecided = |reg: &LogTypeRegistry| {
            let stats = reg.stats_snapshot();
            stats.ambiguous_total + stats.unknown_total
        };
        assert_eq!(undecided(&reg), 1);
        assert!(
            reg.detect_and_parse(None, b"", access_line, recv_ms, &mut cache)
                .is_none()
        );
        assert_eq!(undecided(&reg), 2);
        assert_eq!(reg.stats_snapshot().cache_hits_total, 0);

        // Hint or service settles it cleanly.
        assert_eq!(
            reg.detect_and_parse(Some("nginx"), b"", access_line, recv_ms, &mut cache)
                .map(|(id, _)| id),
            Some("nginx")
        );
        assert_eq!(
            reg.detect_and_parse(None, b"apache", access_line, recv_ms, &mut cache)
                .map(|(id, _)| id),
            Some("apache")
        );

        // Catch-all text and JSON rules must never win without type-specific text.
        assert!(
            reg.detect_and_parse(
                None,
                b"",
                "2026-01-01 00:00:00 INFO unrelated app log",
                recv_ms,
                &mut cache
            )
            .is_none()
        );
        assert!(
            reg.detect_and_parse(
                None,
                b"",
                r#"{"timestamp":1700000000000,"message":"unrelated json"}"#,
                recv_ms,
                &mut cache
            )
            .is_none()
        );
        assert_eq!(undecided(&reg), 4);
    }

    #[test]
    fn engine_handles_inplace_cast_trace_removal_status_reuse_arrays_and_ua() {
        let def = LogTypeDef {
            id: "eng_test".to_owned(),
            name: "Engine Test".to_owned(),
            upstream_repo: "test".to_owned(),
            upstream_commit: "0000".to_owned(),
            upstream_path: "e.yaml".to_owned(),
            license: "BSD-3-Clause".to_owned(),
            sources: vec!["eng_test".to_owned()],
            detect_literals: vec!["\"eng_marker\"".to_owned()],
            detect_least: 0,
            json_hint: true,
            processors: vec![
                ProcessorDef::DateRemapper {
                    name: "date".to_owned(),
                    enabled: true,
                    sources: vec!["detectedTime".to_owned()],
                },
                ProcessorDef::StatusRemapper {
                    name: "status".to_owned(),
                    enabled: true,
                    sources: vec!["status".to_owned()],
                },
                ProcessorDef::AttributeRemapper {
                    name: "reuse_status".to_owned(),
                    enabled: true,
                    sources: vec!["status".to_owned()],
                    source_type: "attribute".to_owned(),
                    target: "orig_status".to_owned(),
                    target_type: "attribute".to_owned(),
                    preserve_source: true,
                    override_on_conflict: true,
                    target_format: None,
                },
                ProcessorDef::StringBuilderProcessor {
                    name: "sb_num".to_owned(),
                    enabled: true,
                    target: "ocsf.activity_id".to_owned(),
                    template: "99".to_owned(),
                    replace_missing: false,
                },
                ProcessorDef::AttributeRemapper {
                    name: "cast_inplace".to_owned(),
                    enabled: true,
                    sources: vec!["ocsf.activity_id".to_owned()],
                    source_type: "attribute".to_owned(),
                    target: "ocsf.activity_id".to_owned(),
                    target_type: "attribute".to_owned(),
                    preserve_source: false,
                    override_on_conflict: false,
                    target_format: Some("integer".to_owned()),
                },
                ProcessorDef::TraceIdRemapper {
                    name: "trace".to_owned(),
                    enabled: true,
                    sources: vec!["knative.dev/traceid".to_owned()],
                },
                ProcessorDef::SpanIdRemapper {
                    name: "span".to_owned(),
                    enabled: true,
                    sources: vec!["spanId".to_owned()],
                },
                ProcessorDef::StringBuilderProcessor {
                    name: "join_nested_arr".to_owned(),
                    enabled: true,
                    target: "joined_ips".to_owned(),
                    template: "%{items.ip}".to_owned(),
                    replace_missing: false,
                },
            ],
            unsupported_processors: Vec::new(),
        };
        let reg = LogTypeRegistry::from_defs(vec![def]).unwrap();
        let sample = r#"{"eng_marker":true,"detectedTime":"1765979488","status":"INFO","empty_arr":[],"knative.dev/traceid":"t-1","spanId":"s-1","items":[{"ip":"10.0.0.1"},{"ip":"10.0.0.2"}]}"#;
        let ev = reg
            .parse_with_type_and_meta("eng_test", sample, None, &[], 1_767_225_600_000)
            .unwrap();

        assert_eq!(ev.timestamp_ms, Some(1_765_979_488));
        assert_eq!(ev.status.as_deref(), Some("info"));
        assert_eq!(ev.custom["orig_status"], Value::from("INFO"));
        assert_eq!(ev.custom["ocsf"]["activity_id"], Value::from(99));
        assert!(ev.custom.get("empty_arr").is_none());
        assert!(ev.custom.get("knative.dev/traceid").is_none());
        assert!(ev.custom.get("spanId").is_none());
        assert_eq!(ev.custom["joined_ips"], Value::from("10.0.0.1,10.0.0.2"));

        let ua_dd = parse_user_agent("Datadog/Synthetics");
        assert_eq!(ua_dd["browser"]["family"], Value::from("Other"));
        let ua_safari =
            parse_user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15");
        assert_eq!(ua_safari["browser"]["family"], Value::from("Safari"));
        assert!(ua_safari["browser"].get("major").is_none());
        let ua_java = parse_user_agent("Java/1.8.0_181 MarkLogicXCC/8.0-5");
        assert_eq!(ua_java["browser"]["major"], Value::from("8"));
        assert_eq!(ua_java["browser"]["patch"], Value::from("181"));
        assert_eq!(ua_java["device"]["brand"], Value::from("Spider"));
    }
}
