//! What each destination gets of what comes in, and which logs take up most of it.
//!
//! Every few seconds up to a hundred logs are taken as they come in, and followed through the rules
//! and routes. That tells how large logs are and where they go. How many there were is counted
//! exactly. A busy machine brings a hundred logs at once, so taking them does not slow it down.

use super::live::{CapturedEvent, LiveCaptureHub};
use crate::config::{HallowConfig, LogLevel};
use crate::destinations::{DestSignal, DestinationsConfig, RouteLists, name_matches, takes_all};
use crate::log_types::LogTypesConfig;
use crate::lookup::LookupRegistry;
use crate::needless;
use crate::obslog::log_event;
use crate::patterns::{message_of, sounds_bad};
use crate::pipeline::{PipelineEngine, PipelineVmState, PipelinesConfig, SOURCE_FIELD, text_regex};
use crate::tape::{EventKind, EventTape, FieldValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How often logs are taken, how many at most, and how long to wait for them.
pub(crate) const EVERY: Duration = Duration::from_secs(3);
const LOOK: usize = 100;
const WAIT: Duration = Duration::from_secs(1);
const HOUR_MS: u64 = 3_600_000;
const HOURS: usize = 24;
const DAY_SECONDS: u64 = 86_400;
/// A log counts half after this many seconds, for its size and its kind.
const HALF_LIFE: f64 = 1_800.0;
const MAX_KINDS: usize = 512;
/// A kind is told when so many of its logs were taken, and it is so much of what a destination gets.
const MIN_SEEN: u32 = 30;
const MIN_SHARE: f64 = 0.01;
/// The most kinds that are told.
const MOST: usize = 12;
const MAX_WORDS: usize = 24;
const MAX_FILTER: usize = 700;
const MAX_EXAMPLE: usize = 240;
/// The first severity of a warning.
const WARN: u8 = 13;

/// A price in dollars, kept in millionths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Dollars(u64);

impl TryFrom<f64> for Dollars {
    type Error = String;

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn try_from(usd: f64) -> Result<Self, String> {
        if !(0.0..1e6).contains(&usd) {
            return Err(format!("{usd} is not a price in dollars"));
        }
        Ok(Self((usd * 1e6).round() as u64))
    }
}

impl From<Dollars> for f64 {
    #[allow(clippy::cast_precision_loss)]
    fn from(price: Dollars) -> Self {
        price.0 as Self / 1e6
    }
}

/// What a destination asks for logs. Nothing is known of a price of 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Price {
    pub per_gb: Dollars,
    /// For a million logs.
    pub per_million: Dollars,
}

impl Price {
    #[must_use]
    pub fn is_known(&self) -> bool {
        *self != Self::default()
    }
}

/// What a machine found out. All of it is about the last `seconds`, a day at most.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavingsReport {
    pub seconds: u64,
    pub logs: u64,
    pub bytes: u64,
    /// Bytes of archive files that `[cold_tap]` stored in the same time.
    pub archive_bytes: u64,
    /// All that comes in is stored too, also what a rule drops.
    pub archived: bool,
    pub destinations: Vec<Got>,
    pub kinds: Vec<Kind>,
}

/// What a destination got.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Got {
    pub name: String,
    pub kind: String,
    pub logs: u64,
    pub bytes: u64,
    pub price: Price,
}

/// Logs that a rule could take out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kind {
    /// `health_checks`, `static_files`, `debug` or `same_line`
    pub what: String,
    pub service: String,
    pub example: String,
    /// For a rule that takes these logs, and no others.
    pub filter: String,
    pub logs: u64,
    /// What they add to each destination, in bytes and in logs.
    pub to: BTreeMap<String, u64>,
    pub to_logs: BTreeMap<String, u64>,
}

/// Counts since the start.
#[derive(Debug, Clone, Default)]
pub(crate) struct Counts {
    pub logs: u64,
    pub spans: u64,
    pub archive_bytes: u64,
    /// The name of a destination, what was sent there, and what it did not get because it is like
    /// others before.
    pub to: Vec<(String, u64, u64)>,
}

impl Counts {
    fn of(&self, name: &str) -> (u64, u64) {
        let mut all = self.to.iter();
        let found = all.find(|(of, ..)| of == name);
        found.map_or((0, 0), |&(_, sent, held_back)| (sent, held_back))
    }
}

/// How much a count grew. New settings can start it again.
const fn grown(before: u64, now: u64) -> u64 {
    if now < before { now } else { now - before }
}

#[derive(Debug, Clone, Copy, Default)]
struct Size {
    logs: f64,
    bytes: f64,
}

impl Size {
    fn add(&mut self, logs: f64, bytes: f64) {
        self.logs += logs;
        self.bytes += bytes;
    }

    fn fade(&mut self, by: f64) {
        self.logs *= by;
        self.bytes *= by;
    }

    fn of_one(self) -> Option<f64> {
        (self.logs > 0.0).then(|| self.bytes / self.logs)
    }
}

#[derive(Debug)]
struct Hour {
    from_ms: u64,
    all: Size,
    archive_bytes: u64,
    got: Vec<Size>,
}

#[derive(Debug)]
struct SeenKind {
    what: &'static str,
    service: String,
    example: String,
    seen: u32,
    logs: f64,
    /// What each destination gets of them.
    got: Vec<Size>,
}

/// What logs with the same text have in common.
#[derive(Debug)]
struct KindOf {
    what: &'static str,
    filter: String,
    /// The part of the filter that looks at the text.
    pattern: Option<String>,
}

/// The rules and routes that are in use, to follow a log through.
#[derive(Debug)]
struct Rules {
    made_from: (PipelinesConfig, LogTypesConfig),
    engine: PipelineEngine,
    lookups: Arc<LookupRegistry>,
    destinations: DestinationsConfig,
    vm: PipelineVmState,
    tape: EventTape,
    archived: bool,
}

impl Rules {
    fn of(cfg: &HallowConfig, lookups: Arc<LookupRegistry>) -> Result<Self, String> {
        let engine = PipelineEngine::for_config(cfg, None)?;
        Ok(Self {
            made_from: (cfg.pipelines.clone(), cfg.log_types.clone()),
            vm: PipelineVmState::new(&engine, None),
            engine,
            lookups,
            destinations: cfg.destinations.clone(),
            tape: EventTape::with_capacity(64 * 1024, 512, 16),
            archived: cfg.cold_tap.enabled,
        })
    }

    /// Whether logs still go the same way with these settings.
    fn still_fit(&self, cfg: &HallowConfig) -> bool {
        let (ours, theirs) = (&self.destinations, &cfg.destinations);
        let mut places = ours.destinations.iter().zip(&theirs.destinations);
        self.archived == cfg.cold_tap.enabled
            && self.made_from.0 == cfg.pipelines
            && self.made_from.1 == cfg.log_types
            && ours.enabled == theirs.enabled
            && ours.routes == theirs.routes
            && ours.destinations.len() == theirs.destinations.len()
            && places.all(|(a, b)| {
                (&a.name, a.kind, a.enabled, &a.signals, a.weight)
                    == (&b.name, b.kind, b.enabled, &b.signals, b.weight)
            })
    }

    /// The bytes of a log as it came, and what it adds to each destination.
    #[allow(clippy::cast_precision_loss)]
    fn follow(&mut self, log: &CapturedEvent, got: &mut [Size]) -> (f64, Option<KindOf>) {
        let tape = &mut self.tape;
        tape.clear();
        let (service, body) = (log.service.as_bytes(), log.body.as_bytes());
        let at = tape.push_event(
            EventKind::Log,
            log.timestamp_ns,
            log.severity,
            service,
            body,
        );
        for (name, value) in &log.attributes {
            if name.as_bytes() == SOURCE_FIELD {
                tape.set_source(at, value.as_bytes());
            } else {
                let value = tape.push_bytes(value.as_bytes());
                tape.set_field(at, name.as_bytes(), FieldValue::Str(value));
            }
        }
        // (a long text is cut before it gets here)
        let not_here = if log.is_cut() {
            log.raw_bytes.saturating_sub(log.body.len())
        } else {
            0
        };
        let bytes = (tape.text_len(at) + not_here) as f64;
        let now_ms = log.timestamp_ns / 1_000_000;
        self.engine.find_type_first(tape, at, &mut self.vm, now_ms);
        let kind = tape.event(at).and_then(|event| {
            let (service, body) = (tape.slice(event.service), tape.slice(event.body));
            let service = std::str::from_utf8(service).ok()?;
            kind_of(event.severity, service, body)
        });
        let lookups = Some(&*self.lookups);
        self.engine
            .execute_event(tape, at, &mut self.vm, None, lookups, now_ms);
        for (idx, event) in tape.kept_from(0) {
            let service = String::from_utf8_lossy(tape.slice(event.service));
            let outputs: Vec<&str> = self.engine.outputs_in(event.outputs).collect();
            let bytes = (tape.text_len(idx) + not_here) as f64;
            each_destination(&self.destinations, &service, &outputs, |to, share| {
                got[to].add(share, share * bytes);
            });
        }
        (bytes, kind)
    }
}

/// Call `give` with each destination that a log goes to, and how much of such logs it gets.
fn each_destination(
    cfg: &DestinationsConfig,
    service: &str,
    outputs: &[&str],
    mut give: impl FnMut(usize, f64),
) {
    let all = &cfg.destinations;
    let takes = |at: &usize| all[*at].enabled && all[*at].accepts_signal(DestSignal::Logs);
    if !cfg.enabled {
        return;
    }
    if cfg.routes.is_empty() {
        (0..all.len()).filter(takes).for_each(|at| give(at, 1.0));
        return;
    }
    let mut left = vec![1.0; all.len()];
    let mut lists = RouteLists::default();
    for route in &cfg.routes {
        let signal = route.match_signal.trim();
        let output = route.match_output.trim();
        let matches = (takes_all(signal) || signal.eq_ignore_ascii_case("logs"))
            && name_matches(route.match_service.trim(), service)
            && (takes_all(output) || outputs.iter().any(|of| name_matches(output, of)));
        if !lists.takes(route.own, matches, route.final_route) {
            continue;
        }
        let named = |name: &String| all.iter().position(|d| d.name.trim() == name.trim());
        let targets: Vec<usize> = route
            .targets
            .iter()
            .filter_map(named)
            .filter(takes)
            .collect();
        let weight = |at: usize| f64::from(all[at].weight.clamp(1, 100));
        let weights: f64 = targets.iter().map(|&at| weight(at)).sum();
        let mode = route.pool_mode.trim().to_ascii_lowercase();
        for (place, &at) in targets.iter().enumerate() {
            let share = match mode.as_str() {
                "weighted" => weight(at) / weights,
                "failover" if place > 0 => 0.0,
                _ => 1.0,
            };
            // (a destination gets a log once, however many routes lead there)
            let gets = f64::min(share, left[at]);
            if gets > 0.0 {
                left[at] -= gets;
                give(at, gets);
            }
        }
    }
}

/// A text in a filter.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The kind of logs that this one is of, if a rule could take them out.
fn kind_of(severity: u8, service: &str, body: &[u8]) -> Option<KindOf> {
    if severity >= WARN {
        return None;
    }
    let of = |what, filter: String| {
        Some(KindOf {
            what,
            filter,
            pattern: None,
        })
    };
    if needless::is_health_check(body) {
        return of(
            "health_checks",
            format!("severity < {WARN} && is_health_check(body)"),
        );
    }
    if needless::is_static_file(body) {
        return of(
            "static_files",
            format!("severity < {WARN} && is_static_file(body)"),
        );
    }
    let from = format!("service == {}", quoted(service));
    if (1..9).contains(&severity) {
        return of("debug", format!("severity > 0 && severity < 9 && {from}"));
    }
    if needless::is_debug(body) {
        return of(
            "debug",
            format!("severity < {WARN} && {from} && is_debug(body)"),
        );
    }
    // (people count the requests to a web server, so these all stay)
    if needless::went_wrong(body) || needless::is_request(body) || sounds_bad(body) {
        return None;
    }
    let pattern = words_of(body)?;
    let filter = format!(
        "severity < {WARN} && {from} && body ~= {}",
        quoted(&pattern)
    );
    (filter.len() <= MAX_FILTER).then_some(KindOf {
        what: "same_line",
        filter,
        pattern: Some(pattern),
    })
}

/// A pattern for texts with the same words. A word with a digit in it can be another one.
fn words_of(body: &[u8]) -> Option<String> {
    let (mut out, text, any) = if body.first() == Some(&b'{') {
        let (name, text) = message_of(body)?;
        let name = regex_syntax::escape(std::str::from_utf8(name).ok()?);
        (format!("\"{name}\" *: *\""), text, "[^ \"]+")
    } else {
        ("^".to_owned(), body, "[^ ]+")
    };
    let is_json = out.len() > 1;
    let text = std::str::from_utf8(text).ok()?;
    let (mut real_words, mut has_status) = (0, false);
    let mut words = text.trim().split(' ');
    for (at, word) in words.by_ref().take(MAX_WORDS).enumerate() {
        if at > 0 {
            out.push(' ');
        }
        let is_status = !has_status
            && word.len() == 3
            && word.bytes().all(|b| b.is_ascii_digit())
            && matches!(word.as_bytes()[0], b'1'..=b'5');
        has_status |= is_status;
        match word.find(|c: char| c.is_ascii_digit()) {
            Some(digit) if !is_status => {
                let start = word[..digit].rfind(['=', ':', '[', '(', '"', '\'', '/', ',']);
                let start = start.map_or(0, |sign| sign + 1);
                out.push_str(&regex_syntax::escape(&word[..start]));
                out.push_str(any);
            }
            _ => {
                let letters = word.bytes().filter(u8::is_ascii_alphabetic).count();
                real_words += usize::from(letters >= 3);
                out.push_str(&regex_syntax::escape(word));
            }
        }
    }
    let is_whole = words.next().is_none();
    if is_whole {
        out.push_str(if is_json { " *\"" } else { "\\s*$" });
    }
    (real_words >= 2).then_some(out)
}

/// What was found out so far, for the settings that are in use.
#[derive(Debug, Default)]
struct Learned {
    rules: Option<Rules>,
    /// The settings that the rules are of.
    version: Option<u64>,
    before: Counts,
    before_ms: u64,
    /// These fade.
    all: Size,
    got: Vec<Size>,
    kinds: HashMap<String, SeenKind>,
    hours: VecDeque<Hour>,
}

impl Learned {
    /// Start again when the settings say something else about where logs go.
    fn use_settings(&mut self, version: u64, cfg: &HallowConfig, lookups: Arc<LookupRegistry>) {
        self.version = Some(version);
        if let Some(rules) = self.rules.as_mut().filter(|rules| rules.still_fit(cfg)) {
            rules.destinations = cfg.destinations.clone();
            return;
        }
        self.got = vec![Size::default(); cfg.destinations.destinations.len()];
        self.all = Size::default();
        self.kinds.clear();
        self.hours.clear();
        self.rules = Rules::of(cfg, lookups)
            .inspect_err(|e| log_event(LogLevel::Warn, "savings_unknown", &[("error", e)]))
            .ok();
    }

    #[allow(clippy::cast_precision_loss)]
    fn learn(&mut self, logs: &[Arc<CapturedEvent>], now: Counts, now_ms: u64) {
        let Some(rules) = &mut self.rules else {
            return;
        };
        let is_first = self.hours.is_empty();
        let before = std::mem::replace(&mut self.before, now);
        let before_ms = std::mem::replace(&mut self.before_ms, now_ms);
        if is_first {
            self.hours.push_back(Hour {
                from_ms: now_ms,
                all: Size::default(),
                archive_bytes: 0,
                got: vec![Size::default(); self.got.len()],
            });
            return;
        }
        let now = &self.before;
        let came = grown(before.logs, now.logs) as f64;
        let fade = (-(now_ms.saturating_sub(before_ms) as f64) / 1000.0 / HALF_LIFE).exp2();
        self.all.fade(fade);
        self.got.iter_mut().for_each(|size| size.fade(fade));
        for kind in self.kinds.values_mut() {
            kind.logs *= fade;
            kind.got.iter_mut().for_each(|size| size.fade(fade));
        }

        // Each of these logs stands for as many.
        let each = f64::max(came / logs.len().max(1) as f64, 1.0);
        let mut got = vec![Size::default(); self.got.len()];
        for log in logs {
            got.fill(Size::default());
            let (bytes, kind) = rules.follow(log, &mut got);
            self.all.add(each, each * bytes);
            for (sum, size) in self.got.iter_mut().zip(&got) {
                sum.add(each * size.logs, each * size.bytes);
            }
            if let Some(kind) = kind {
                note_kind(&mut self.kinds, kind, log, each, &got);
            }
        }
        if self.kinds.len() > MAX_KINDS {
            let mut most: Vec<f64> = self.kinds.values().map(|kind| kind.logs).collect();
            most.sort_by(|a, b| b.total_cmp(a));
            let least = most[MAX_KINDS / 2];
            self.kinds.retain(|_, kind| kind.logs > least);
        }

        let archived_bytes = if rules.archived {
            grown(before.archive_bytes, now.archive_bytes)
        } else {
            0
        };
        let size = self.all.of_one();
        if size.is_none() && archived_bytes == 0 {
            return;
        }
        if self
            .hours
            .back()
            .is_none_or(|hour| now_ms / HOUR_MS != hour.from_ms / HOUR_MS)
        {
            self.hours.push_back(Hour {
                from_ms: now_ms,
                all: Size::default(),
                archive_bytes: 0,
                got: vec![Size::default(); self.got.len()],
            });
            if self.hours.len() > HOURS {
                self.hours.pop_front();
            }
        }
        let Some(hour) = self.hours.back_mut() else {
            return;
        };
        hour.archive_bytes = hour.archive_bytes.saturating_add(archived_bytes);
        let Some(size) = size else {
            return;
        };
        hour.all.add(came, came * size);
        for (at, to) in rules.destinations.destinations.iter().enumerate() {
            let (was, is) = (before.of(to.name.trim()), now.of(to.name.trim()));
            let mean = self.got[at];
            // What is sent is counted together with spans, if there are any.
            let logs = if now.spans == 0 {
                grown(was.0, is.0) as f64
            } else {
                let held_back = grown(was.1, is.1) as f64;
                f64::max(came * mean.logs / self.all.logs - held_back, 0.0)
            };
            hour.got[at].add(logs, logs * mean.of_one().unwrap_or(size));
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn report(&self, now_ms: u64) -> SavingsReport {
        let (Some(rules), Some(first)) = (&self.rules, self.hours.front()) else {
            return SavingsReport::default();
        };
        let whole = |n: f64| n.max(0.0).round() as u64;
        let (mut all, mut archive_bytes, mut got) =
            (Size::default(), 0u64, vec![Size::default(); self.got.len()]);
        for hour in &self.hours {
            all.add(hour.all.logs, hour.all.bytes);
            archive_bytes = archive_bytes.saturating_add(hour.archive_bytes);
            for (sum, size) in got.iter_mut().zip(&hour.got) {
                sum.add(size.logs, size.bytes);
            }
        }
        let places = &rules.destinations.destinations;
        let mut kinds: Vec<Kind> = Vec::new();
        for (filter, seen) in self.kinds.iter().filter(|(_, kind)| kind.seen >= MIN_SEEN) {
            let shares = seen.got.iter().zip(&self.got).enumerate();
            let shares: Vec<(usize, Size)> = shares
                .filter(|(_, (_, all))| all.bytes > 0.0)
                .map(|(at, (of_kind, all))| {
                    let share = Size {
                        logs: of_kind.logs / all.logs,
                        bytes: of_kind.bytes / all.bytes,
                    };
                    (at, share)
                })
                .collect();
            if shares.iter().any(|(_, share)| share.bytes >= MIN_SHARE) {
                let part = |of: fn(&Size) -> f64| {
                    let parts = shares.iter();
                    let parts = parts.filter(|(at, share)| whole(share.bytes * got[*at].bytes) > 0);
                    let parts = parts.map(|(at, share)| {
                        (places[*at].name.clone(), whole(of(share) * of(&got[*at])))
                    });
                    parts.collect::<BTreeMap<_, _>>()
                };
                kinds.push(Kind {
                    what: seen.what.to_owned(),
                    service: seen.service.clone(),
                    example: seen.example.clone(),
                    filter: filter.clone(),
                    logs: whole(seen.logs / self.all.logs * all.logs),
                    to: part(|size| size.bytes),
                    to_logs: part(|size| size.logs),
                });
            }
        }
        sort_kinds(&mut kinds);
        let is_used = |at: &usize| {
            let to = &places[*at];
            rules.destinations.enabled && to.enabled && to.accepts_signal(DestSignal::Logs)
        };
        let destinations = (0..places.len()).filter(is_used).map(|at| Got {
            name: places[at].name.clone(),
            kind: places[at].kind.as_str().to_owned(),
            logs: whole(got[at].logs),
            bytes: whole(got[at].bytes),
            price: places[at].price(),
        });
        SavingsReport {
            seconds: now_ms.saturating_sub(first.from_ms) / 1000,
            logs: whole(all.logs),
            bytes: whole(all.bytes),
            archive_bytes: if rules.archived { archive_bytes } else { 0 },
            archived: rules.archived,
            destinations: destinations.collect(),
            kinds,
        }
    }
}

/// The largest first.
fn sort_kinds(kinds: &mut Vec<Kind>) {
    kinds.sort_by(|a, b| {
        let bytes = |kind: &Kind| kind.to.values().sum::<u64>();
        let most = bytes(b).cmp(&bytes(a));
        most.then_with(|| a.filter.cmp(&b.filter))
    });
    kinds.truncate(MOST);
}

fn note_kind(
    kinds: &mut HashMap<String, SeenKind>,
    kind: KindOf,
    log: &CapturedEvent,
    each: f64,
    got: &[Size],
) {
    if !kinds.contains_key(&kind.filter) {
        // The pattern has to be right for the log that it was made of.
        let is_right = |pattern: &String| {
            text_regex(pattern).is_ok_and(|regex| regex.is_match(log.body.as_bytes()))
        };
        if !kind.pattern.as_ref().is_none_or(is_right) {
            return;
        }
    }
    let seen = kinds.entry(kind.filter).or_insert_with(|| SeenKind {
        what: kind.what,
        service: log.service.clone(),
        example: String::new(),
        seen: 0,
        logs: 0.0,
        got: vec![Size::default(); got.len()],
    });
    if seen.example.is_empty() {
        let end = log.body.floor_char_boundary(MAX_EXAMPLE);
        log.body[..end].clone_into(&mut seen.example);
    }
    seen.seen = seen.seen.saturating_add(1);
    seen.logs += each;
    for (sum, size) in seen.got.iter_mut().zip(got) {
        sum.add(each * size.logs, each * size.bytes);
    }
}

/// What this machine found out about what it sends.
#[derive(Debug, Default)]
pub struct Savings {
    learned: Mutex<Learned>,
}

impl Savings {
    fn lock(&self) -> MutexGuard<'_, Learned> {
        self.learned.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Some of the logs that come in now.
    pub(crate) async fn take(hub: &Arc<LiveCaptureHub>) -> Vec<Arc<CapturedEvent>> {
        hub.sample(LOOK, WAIT).await
    }

    /// Learn from `logs`, and what was counted up to now. `settings` is asked when there is another
    /// `version` of them.
    pub(crate) fn learn(
        &self,
        logs: &[Arc<CapturedEvent>],
        counts: Counts,
        now_ms: u64,
        version: u64,
        settings: impl FnOnce() -> (HallowConfig, Arc<LookupRegistry>),
    ) {
        let mut learned = self.lock();
        if learned.version != Some(version) {
            let (cfg, lookups) = settings();
            learned.use_settings(version, &cfg, lookups);
        }
        learned.learn(logs, counts, now_ms);
    }

    pub fn report(&self) -> SavingsReport {
        self.lock()
            .report(crate::sources::unix_now_ns() / 1_000_000)
    }
}

/// What the machines of a group found out, for a day at the pace of the last hours.
#[derive(Debug, Default, Serialize)]
pub struct GroupSavings {
    pub group: String,
    pub machines: usize,
    /// How long the machine that watches longest did so.
    pub seconds: u64,
    pub logs_a_day: u64,
    pub bytes_a_day: u64,
    pub archive_bytes_a_day: u64,
    pub archived: bool,
    pub destinations: Vec<Got>,
    pub kinds: Vec<Kind>,
}

impl GroupSavings {
    pub fn of(group: &str, reports: &[SavingsReport]) -> Self {
        let mut out = Self {
            group: group.to_owned(),
            archived: true,
            ..Self::default()
        };
        let mut kinds: BTreeMap<String, Kind> = BTreeMap::new();
        for report in reports.iter().filter(|report| report.seconds > 0) {
            let a_day = |n: u64| {
                let n = u128::from(n) * u128::from(DAY_SECONDS) / u128::from(report.seconds);
                u64::try_from(n).unwrap_or(u64::MAX)
            };
            out.machines += 1;
            out.seconds = out.seconds.max(report.seconds);
            out.logs_a_day += a_day(report.logs);
            out.bytes_a_day += a_day(report.bytes);
            if report.archived {
                out.archive_bytes_a_day += a_day(report.archive_bytes);
            }
            out.archived &= report.archived;
            for got in &report.destinations {
                let known = out.destinations.iter().position(|d| d.name == got.name);
                let at = known.unwrap_or_else(|| {
                    out.destinations.push(Got {
                        logs: 0,
                        bytes: 0,
                        ..got.clone()
                    });
                    out.destinations.len() - 1
                });
                out.destinations[at].logs += a_day(got.logs);
                out.destinations[at].bytes += a_day(got.bytes);
            }
            for kind in &report.kinds {
                let sum = kinds.entry(kind.filter.clone()).or_insert_with(|| Kind {
                    logs: 0,
                    to: BTreeMap::new(),
                    to_logs: BTreeMap::new(),
                    ..kind.clone()
                });
                sum.logs += a_day(kind.logs);
                for (name, bytes) in &kind.to {
                    *sum.to.entry(name.clone()).or_default() += a_day(*bytes);
                    // (0.31.1 does not say how many logs these are)
                    let logs = kind.to_logs.get(name).copied().unwrap_or_else(|| {
                        let mut all = report.destinations.iter();
                        let got = all.find(|got| got.name == *name);
                        got.map_or(kind.logs, |got| got.logs.min(kind.logs))
                    });
                    *sum.to_logs.entry(name.clone()).or_default() += a_day(logs);
                }
            }
        }
        out.archived &= out.machines > 0;
        out.kinds = kinds.into_values().collect();
        sort_kinds(&mut out.kinds);
        out
    }
}

pub fn savings_json(groups: &[GroupSavings]) -> String {
    serde_json::json!({ "groups": groups }).to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::float_cmp)]
mod tests {
    use super::*;

    const GET: &str = r#"10.0.0.7 - - [30/Dec/2026:10:00:01 +0000] "GET "#;

    fn log(service: &str, severity: u8, body: &str) -> Arc<CapturedEvent> {
        Arc::new(CapturedEvent {
            seq: 1,
            timestamp_ns: 1_798_000_000_000_000_000,
            signal: "logs",
            service: service.to_owned(),
            severity,
            body: body.to_owned(),
            raw_bytes: body.len(),
            attributes: Vec::new(),
        })
    }

    fn kind(service: &str, severity: u8, body: &str) -> Option<KindOf> {
        kind_of(severity, service, body.as_bytes())
    }

    /// Whether a rule with this filter takes a log.
    fn takes(filter: &str, log: &CapturedEvent) -> bool {
        let rule = format!(
            "[pipelines]\nenabled = true\n[[pipelines.routes]]\nname = \"less\"\nfilter = {}\n\
             pipeline = \"drop\"\n[[pipelines.pipelines]]\nname = \"drop\"\n\
             steps = [{{ type = \"drop_event\" }}]\n",
            toml::Value::from(filter)
        );
        let cfg = HallowConfig::from_toml_str(&rule).unwrap();
        let mut rules = Rules::of(&cfg, Arc::default()).unwrap();
        rules.follow(log, &mut []);
        rules.tape.first_kept(0).is_none()
    }

    #[test]
    fn a_filter_takes_the_logs_it_was_made_of_and_nothing_that_matters() {
        let web = |request: &str, status: u16| format!("{GET}{request} HTTP/1.1\" {status} 612");
        let health = kind("web", 9, &web("/healthz", 200)).unwrap();
        assert_eq!(health.what, "health_checks");
        for body in [
            web("/healthz", 200),
            web("/api/health?full=1", 204),
            r#"{"path":"/readyz","status":200}"#.to_owned(),
            "GET /x 200 kube-probe/1.31".to_owned(),
        ] {
            let same = kind("other", 0, &body).unwrap();
            assert_eq!(same.filter, health.filter, "{body}");
            assert!(takes(&health.filter, &log("other", 0, &body)), "{body}");
        }
        for body in [
            web("/healthz", 503),
            web("/healthy-food", 200),
            web("/live?channel=4", 200),
            r#"{"path":"/readyz","level":"error"}"#.to_owned(),
        ] {
            assert!(!takes(&health.filter, &log("web", 9, &body)), "{body}");
        }
        assert!(!takes(
            &health.filter,
            &log("web", 17, &web("/healthz", 200))
        ));

        let files = kind("web", 9, &web("/a/logo.svg?v=3", 304)).unwrap();
        assert_eq!(files.what, "static_files");
        assert!(takes(&files.filter, &log("web", 9, &web("/main.css", 200))));
        assert!(!takes(
            &files.filter,
            &log("web", 9, &web("/main.css", 404))
        ));
        assert!(!takes(
            &files.filter,
            &log("web", 9, &web("/api/orders", 200))
        ));

        let debug = kind("shop", 5, "cart has 3 items").unwrap();
        assert_eq!(debug.what, "debug");
        assert!(takes(&debug.filter, &log("shop", 5, "anything")));
        for (service, severity) in [("shop", 9), ("shop", 0), ("other", 5)] {
            let other = log(service, severity, "anything");
            assert!(!takes(&debug.filter, &other), "{service} {severity}");
        }
        let json = kind("shop", 9, r#"{"level":"debug","msg":"cart has items"}"#).unwrap();
        assert_eq!(json.what, "debug");
        let info = log("shop", 9, r#"{"level":"info","msg":"a debug level"}"#);
        assert!(!takes(&json.filter, &info));
    }

    #[test]
    fn the_same_line_is_found_whatever_its_numbers_are() {
        let line = kind("billing", 9, "cache refreshed items=1200 in 31ms").unwrap();
        assert_eq!(line.what, "same_line");
        for (body, is_same) in [
            ("cache refreshed items=7 in 4ms", true),
            ("cache refreshed items=7 in 4ms again", false),
            ("cache cleared items=7 in 4ms", false),
        ] {
            assert_eq!(
                takes(&line.filter, &log("billing", 9, body)),
                is_same,
                "{body}"
            );
        }
        assert!(!takes(
            &line.filter,
            &log("web", 9, "cache refreshed items=7 in 4ms")
        ));

        // In JSON it is the message that counts.
        let json = |msg: &str, id: u32| format!(r#"{{"id":{id},"level":"info","msg":"{msg}"}}"#);
        let line = kind("billing", 9, &json("paid \\\"order\\\" 77 now", 1)).unwrap();
        assert!(takes(
            &line.filter,
            &log("billing", 9, &json("paid \\\"order\\\" 9 now", 2))
        ));
        assert!(!takes(
            &line.filter,
            &log("billing", 9, &json("lost \\\"order\\\" 9 now", 2))
        ));

        // The first number with three digits can be a status, so it counts.
        let done = |status: u16| format!("request {status} is done in 612 ms");
        let line = kind("web", 9, &done(200)).unwrap();
        assert!(takes(&line.filter, &log("web", 9, &done(200))));
        assert!(!takes(&line.filter, &log("web", 9, &done(201))));
        for body in [
            done(500),
            format!("{GET}/api/orders HTTP/1.1\" 200 612 fast enough"),
            "payment failed for order 12 today".to_owned(),
            "17 42".to_owned(),
            r#"{"id":3}"#.to_owned(),
            String::new(),
        ] {
            assert!(kind("web", 9, &body).is_none(), "{body}");
        }
        assert!(kind("web", 13, "cache refreshed items=1200 in 31ms").is_none());
    }

    #[test]
    fn a_log_goes_where_the_routes_send_it() {
        let ways = |routes: &str, service: &str, outputs: &[&str]| {
            let names = ["a", "b", "off"];
            let to = names.map(|name| {
                format!(
                    "[[destinations.destinations]]\nname = \"{name}\"\nkind = \"webhook\"\n\
                     endpoint = \"http://127.0.0.1:1\"\nweight = {}\nenabled = {}\n",
                    if name == "a" { 3 } else { 1 },
                    name != "off"
                )
            });
            let text = format!("[destinations]\nenabled = true\n{}{routes}", to.concat());
            let cfg = HallowConfig::from_toml_str(&text).unwrap().destinations;
            let mut got = [0.0; 3];
            each_destination(&cfg, service, outputs, |at, share| got[at] += share);
            got
        };
        let route = |more: &str| format!("[[destinations.routes]]\n{more}\n");
        assert_eq!(ways("", "x", &[]), [1.0, 1.0, 0.0]);
        let both = "targets = [\"a\", \"b\", \"off\"]";
        let weighted = route(&format!("{both}\npool_mode = \"weighted\""));
        assert_eq!(ways(&weighted, "x", &[]), [0.75, 0.25, 0.0]);
        let failover = route(&format!("{both}\npool_mode = \"failover\""));
        assert_eq!(ways(&failover, "x", &[]), [1.0, 0.0, 0.0]);
        let split = [
            route("match_output = \"keep*\"\ntargets = [\"a\"]\nfinal_route = true"),
            route("match_service = \"pay*\"\ntargets = [\"b\"]"),
            route("match_signal = \"traces\"\ntargets = [\"a\"]"),
        ]
        .concat();
        assert_eq!(ways(&split, "pay", &["keep-all"]), [1.0, 0.0, 0.0]);
        assert_eq!(ways(&split, "pay", &[]), [0.0, 1.0, 0.0]);
        assert_eq!(ways(&split, "web", &[]), [0.0, 0.0, 0.0]);
        // Two routes to the same place send a log once.
        assert_eq!(
            ways(&route("targets = [\"a\"]").repeat(2), "x", &[]),
            [1.0, 0.0, 0.0]
        );
    }

    const RULES: &str = r#"
[pipelines]
enabled = true
[[pipelines.routes]]
name = "less"
filter = "service == \"noisy\""
pipeline = "drop"
[[pipelines.pipelines]]
name = "drop"
steps = [ { type = "drop_event" } ]
[cold_tap]
enabled = true
destination = "file:///tmp/hallow-savings-test"
[destinations]
enabled = true
[[destinations.destinations]]
name = "splunk"
kind = "webhook"
endpoint = "http://127.0.0.1:1"
price_per_gb = 2
price_per_million = 0.5
"#;

    #[test]
    fn learns_what_a_destination_gets_and_what_else_could_go() {
        let cfg = || HallowConfig::from_toml_str(RULES).unwrap();
        let savings = Savings::default();
        let counts = |logs, sent, spans| Counts {
            logs,
            spans,
            archive_bytes: 0,
            to: vec![("splunk".to_owned(), sent, 0)],
        };
        // Half of the logs are dropped, a quarter is for debugging.
        let text = "x".repeat(96);
        let one = |at: usize| match at % 4 {
            0 | 1 => log("noisy", 9, &text),
            2 => log("shop", 5, &text),
            _ => log("shop", 17, &text),
        };
        let logs: Vec<_> = (0..100).map(one).collect();
        let start = 1_798_000_000_000;
        let ask = || (cfg(), Arc::default());
        savings.learn(&[], counts(1_000, 700, 0), start, 1, ask);
        for round in 1..=20 {
            let now = start + round * 3_000;
            let counts = counts(1_000 + round * 10_000, 700 + round * 5_000, 0);
            savings.learn(&logs, counts, now, 1, || unreachable!());
        }
        let now = start + 60_000;
        let report = savings.lock().report(now);
        assert_eq!((report.seconds, report.logs), (60, 200_000));
        assert!(report.archived);
        let [splunk] = &report.destinations[..] else {
            panic!("{report:?}");
        };
        assert_eq!((splunk.name.as_str(), splunk.logs), ("splunk", 100_000));
        assert_eq!(
            (
                f64::from(splunk.price.per_gb),
                f64::from(splunk.price.per_million)
            ),
            (2.0, 0.5)
        );
        // (100 bytes with "shop", 101 with "noisy")
        assert_eq!((report.bytes, splunk.bytes), (20_100_000, 10_000_000));
        let [debug] = &report.kinds[..] else {
            panic!("{report:?}");
        };
        assert_eq!(
            (debug.what.as_str(), debug.service.as_str()),
            ("debug", "shop")
        );
        assert_eq!((debug.logs, debug.to["splunk"]), (50_000, 5_000_000));
        assert_eq!(debug.to_logs["splunk"], 50_000);

        // Another price changes nothing else, and another rule starts it all again.
        let priced = || {
            let mut cfg = cfg();
            cfg.destinations.destinations[0].price_per_million = Dollars::default();
            (cfg, Arc::default())
        };
        savings.learn(&logs, counts(211_000, 105_700, 0), now + 3_000, 2, priced);
        assert_eq!(savings.lock().report(now + 3_000).logs, 210_000);
        let other = || {
            let mut cfg = cfg();
            cfg.pipelines.enabled = false;
            (cfg, Arc::default())
        };
        savings.learn(&logs, counts(221_000, 110_700, 0), now + 6_000, 3, other);
        assert_eq!(savings.lock().report(now + 6_000).logs, 0);
        // With spans in the same count, what is sent is what the logs say.
        savings.learn(&logs, counts(231_000, 999_999, 5), now + 9_000, 3, ask);
        let report = savings.lock().report(now + 9_000);
        assert_eq!((report.logs, report.destinations[0].logs), (10_000, 10_000));
    }

    #[test]
    fn a_group_is_the_sum_of_its_machines_at_their_own_pace() {
        let machine = |seconds, bytes: u64, archived| SavingsReport {
            seconds,
            logs: bytes / 100,
            bytes,
            archive_bytes: if archived { bytes / 20 } else { 0 },
            archived,
            destinations: vec![Got {
                name: "splunk".to_owned(),
                kind: "splunk_hec".to_owned(),
                logs: bytes / 200,
                bytes: bytes / 2,
                price: Price::default(),
            }],
            kinds: vec![Kind {
                what: "debug".to_owned(),
                filter: "severity < 9".to_owned(),
                logs: bytes / 1000,
                to: BTreeMap::from([("splunk".to_owned(), bytes / 10)]),
                ..Kind::default()
            }],
        };
        let new = SavingsReport::default();
        let reports = [
            machine(3_600, 1_000_000, true),
            machine(7_200, 1_000_000, true),
            new,
        ];
        let group = GroupSavings::of("web", &reports);
        assert_eq!((group.machines, group.seconds), (2, 7_200));
        assert_eq!((group.bytes_a_day, group.logs_a_day), (36_000_000, 360_000));
        assert_eq!(group.archive_bytes_a_day, 1_800_000);
        assert_eq!(group.destinations[0].bytes, 18_000_000);
        assert_eq!(group.kinds.len(), 1);
        assert_eq!(group.kinds[0].to["splunk"], 3_600_000);
        assert!(group.archived);
        let some = [machine(60, 1, true), machine(60, 1, false)];
        assert!(!GroupSavings::of("web", &some).archived);
        assert!(!GroupSavings::of("web", &[]).archived);
    }

    #[test]
    fn a_price_is_a_number_of_dollars() {
        let read = |text: &str| serde_json::from_str::<Price>(text);
        let price = read(r#"{"per_gb":2.55,"per_million":1}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&price).unwrap(),
            r#"{"per_gb":2.55,"per_million":1.0}"#
        );
        assert!(price.is_known() && !read("{}").unwrap().is_known());
        for bad in [r#"{"per_gb":-1}"#, r#"{"per_gb":1e9}"#, r#"{"per_gb":"2"}"#] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn archive_bytes_a_day_tracks_cold_tap_and_accepts_old_heartbeats() {
        let mut cfg = HallowConfig::from_toml_str(RULES).unwrap();
        let logs = vec![log("shop", 9, "hello world")];
        let start = 1_798_000_000_000;

        // With [cold_tap] enabled: archive_bytes grows and scales to a day like bytes_a_day.
        let savings = Savings::default();
        let ask = || (cfg.clone(), Arc::default());
        savings.learn(
            &[],
            Counts {
                logs: 100,
                spans: 0,
                archive_bytes: 500,
                to: vec![("splunk".to_owned(), 100, 0)],
            },
            start,
            1,
            ask,
        );
        savings.learn(
            &logs,
            Counts {
                logs: 1_100,
                spans: 0,
                archive_bytes: 2_500,
                to: vec![("splunk".to_owned(), 1_100, 0)],
            },
            start + 3_600_000,
            1,
            || unreachable!(),
        );
        let report = savings.lock().report(start + 3_600_000);
        assert!(report.archived);
        assert_eq!(report.archive_bytes, 2_000);
        let group = GroupSavings::of("prod", &[report]);
        assert_eq!(group.archive_bytes_a_day, 2_000 * 24);
        let json: serde_json::Value = serde_json::from_str(&savings_json(&[group])).unwrap();
        assert_eq!(json["groups"][0]["archive_bytes_a_day"], 48_000);

        // When [cold_tap] is off: archive_bytes_a_day is 0 even if counter is non-zero.
        cfg.cold_tap.enabled = false;
        let off = Savings::default();
        off.learn(
            &[],
            Counts {
                logs: 10,
                spans: 0,
                archive_bytes: 100,
                to: vec![("splunk".to_owned(), 10, 0)],
            },
            start,
            1,
            || (cfg.clone(), Arc::default()),
        );
        off.learn(
            &logs,
            Counts {
                logs: 110,
                spans: 0,
                archive_bytes: 900,
                to: vec![("splunk".to_owned(), 110, 0)],
            },
            start + 3_600_000,
            1,
            || unreachable!(),
        );
        let off_report = off.lock().report(start + 3_600_000);
        assert!(!off_report.archived);
        assert_eq!(off_report.archive_bytes, 0);
        assert_eq!(
            GroupSavings::of("prod", &[off_report]).archive_bytes_a_day,
            0
        );

        // Heartbeat from an older machine without `archive_bytes` is still accepted.
        let old_hb: crate::control::worker::WorkerHeartbeat = serde_json::from_str(
            r#"{"worker_id":"w-old","group":"prod","savings":{"seconds":3600,"logs":100,"bytes":10000,"archived":true}}"#,
        )
        .unwrap();
        let old_report = old_hb.savings.unwrap();
        assert_eq!(old_report.archive_bytes, 0);
        let old_group = GroupSavings::of("prod", &[old_report]);
        assert_eq!(old_group.bytes_a_day, 240_000);
        assert_eq!(old_group.archive_bytes_a_day, 0);
    }
}
