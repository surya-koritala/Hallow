// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! What went through the fleet in the last 30 days, for the charts of the console.
//!
//! Machines report counters. This keeps how much they grew: per minute for a day, per 10 minutes
//! for a week and per hour for a month, for each group, machine and destination.

use crate::agents::{AgentUse, AgentsReport, Called, Counts, ModelPrice, Who};
use crate::config::LogLevel;
use crate::control::worker::{VolumeCut, WorkerHeartbeat};
use crate::obslog::log_event;
use redb::backends::InMemoryBackend;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::AddAssign;
use std::path::Path;
use std::sync::{Mutex, PoisonError, RwLock};

/// Level, series and time slot, to received, removed, sent, bytes and lost.
const ROWS: TableDefinition<(u8, &str, u32), Row> = TableDefinition::new("rows");
/// Series and the last hour that has something.
const SERIES: TableDefinition<&str, u32> = TableDefinition::new("series");
type Row = (u64, u64, u64, u64, u64);

/// Minutes per time slot, and how many slots are kept.
const LEVELS: [(u32, u32); 3] = [(1, 25 * 60), (10, 8 * 24 * 6), (60, 31 * 24)];
/// The level that leaders share.
const SHARED: u8 = 1;
const HOURS: u8 = 2;
const MINUTES_PER_DAY: u32 = 24 * 60;
/// Between the parts of a series name.
const SEP: char = '\u{1f}';
const CACHE_BYTES: usize = 16 * 1024 * 1024;

/// How much went through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sums {
    pub received: u64,
    pub removed: u64,
    pub sent: u64,
    pub bytes: u64,
    /// Refused or lost.
    pub lost: u64,
}

impl Sums {
    const fn row(self) -> Row {
        (
            self.received,
            self.removed,
            self.sent,
            self.bytes,
            self.lost,
        )
    }

    const fn of((received, removed, sent, bytes, lost): Row) -> Self {
        Self {
            received,
            removed,
            sent,
            bytes,
            lost,
        }
    }

    fn largest(self, other: Self) -> Self {
        Self {
            received: self.received.max(other.received),
            removed: self.removed.max(other.removed),
            sent: self.sent.max(other.sent),
            bytes: self.bytes.max(other.bytes),
            lost: self.lost.max(other.lost),
        }
    }
}

impl AddAssign for Sums {
    fn add_assign(&mut self, more: Self) {
        self.received = self.received.saturating_add(more.received);
        self.removed = self.removed.saturating_add(more.removed);
        self.sent = self.sent.saturating_add(more.sent);
        self.bytes = self.bytes.saturating_add(more.bytes);
        self.lost = self.lost.saturating_add(more.lost);
    }
}

/// Before the series of what agents did. It has more numbers than a row, so it has two series.
const AGENT_ROWS: [char; 2] = ['a', 'b'];
/// Before the series of the bytes that agents sent, and sent again.
const AGENT_BYTES: char = 'r';

const fn agent_sums(counts: &Counts) -> [Sums; 2] {
    [
        Sums {
            received: counts.calls,
            removed: counts.failed,
            sent: counts.input,
            bytes: counts.output,
            lost: counts.cost_nanos,
        },
        Sums {
            received: counts.cached,
            removed: counts.time_ms,
            sent: counts.loops,
            bytes: 0,
            lost: 0,
        },
    ]
}

/// The part of the numbers that a row has.
fn agent_counts(row: char, sums: Sums) -> Counts {
    if row == AGENT_ROWS[0] {
        Counts {
            calls: sums.received,
            failed: sums.removed,
            input: sums.sent,
            output: sums.bytes,
            cost_nanos: sums.lost,
            ..Counts::default()
        }
    } else {
        Counts {
            cached: sums.received,
            time_ms: sums.removed,
            loops: sums.sent,
            ..Counts::default()
        }
    }
}

/// What agents did since the report `before`.
fn agent_rows(
    before: &AgentsReport,
    now: &AgentsReport,
    group: &str,
    prices: &[ModelPrice],
) -> Vec<(String, Sums)> {
    let mut rows = Vec::with_capacity(now.uses.len() * 2 + 1);
    let bytes = Sums {
        received: grown(before.bytes, now.bytes),
        removed: grown(before.repeated, now.repeated),
        ..Sums::default()
    };
    rows.push((format!("{AGENT_BYTES}{SEP}{group}"), bytes));
    let old: BTreeMap<&Who, &Counts> = before.uses.iter().map(|u| (&u.who, &u.counts)).collect();
    for AgentUse { who, counts } in &now.uses {
        let old = old.get(who).copied().copied().unwrap_or_default();
        let mut new = old.zip(*counts, grown);
        if new.cost_nanos == 0 && who.called == Called::Model {
            new.cost_nanos = ModelPrice::cost(prices, &who.name, &new).unwrap_or_default();
        }
        let kind = who.called.as_str();
        for (row, sums) in AGENT_ROWS.iter().zip(agent_sums(&new)) {
            let name = format!(
                "{row}{SEP}{group}{SEP}{}{SEP}{kind}{SEP}{}",
                who.service, who.name
            );
            rows.push((name, sums));
        }
    }
    rows
}

/// Growth of a counter. It starts at 0 again when a machine does.
pub(super) const fn grown(before: u64, now: u64) -> u64 {
    if now >= before { now - before } else { now }
}

/// What a chart is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of<'a> {
    Group(&'a str),
    Machine(&'a str, &'a str),
    Destination(&'a str, &'a str),
}

impl Of<'_> {
    fn series(self) -> String {
        match self {
            Self::Group(group) => format!("g{SEP}{group}"),
            Self::Machine(group, name) => format!("m{SEP}{group}{SEP}{name}"),
            Self::Destination(group, name) => format!("d{SEP}{group}{SEP}{name}"),
        }
    }
}

#[derive(Debug, Default)]
struct Minute {
    at: u32,
    sums: BTreeMap<String, Sums>,
}

/// The stored history and the minute that is being counted.
#[derive(Debug)]
pub struct History {
    db: Database,
    minute: Mutex<Minute>,
    /// For models whose cost the machines do not know.
    prices: RwLock<Vec<ModelPrice>>,
}

fn failed(e: impl Into<redb::Error>) -> String {
    format!("history: {}", e.into())
}

fn minute_of(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 60_000).unwrap_or(u32::MAX)
}

impl History {
    /// Open the history in `dir`, or one that lasts until the leader stops. A damaged file is put
    /// aside: a leader without old charts is better than none.
    ///
    /// # Errors
    /// Returns a message if not even a new history can be made.
    pub fn open(dir: Option<&Path>) -> Result<Self, String> {
        let mut builder = Database::builder();
        builder.set_cache_size(CACHE_BYTES);
        let stored = dir.and_then(|dir| {
            let path = dir.join("history.redb");
            let _ = std::fs::create_dir_all(dir);
            let opened = builder.create(&path).or_else(|e| {
                let error = e.to_string();
                log_event(LogLevel::Warn, "history_not_readable", &[("error", &error)]);
                if !matches!(e, redb::DatabaseError::DatabaseAlreadyOpen) {
                    let _ = std::fs::rename(&path, dir.join("history.redb.damaged"));
                }
                builder.create(&path)
            });
            opened.ok()
        });
        let db = match stored {
            Some(db) => db,
            None => builder
                .create_with_backend(InMemoryBackend::new())
                .map_err(failed)?,
        };
        let write = db.begin_write().map_err(failed)?;
        write.open_table(ROWS).map_err(failed)?;
        write.open_table(SERIES).map_err(failed)?;
        write.commit().map_err(failed)?;
        Ok(Self {
            db,
            minute: Mutex::default(),
            prices: RwLock::default(),
        })
    }

    pub fn prices(&self) -> Vec<ModelPrice> {
        let prices = self.prices.read().unwrap_or_else(PoisonError::into_inner);
        prices.clone()
    }

    /// Use these prices from now on.
    pub fn set_prices(&self, prices: Vec<ModelPrice>) {
        *self.prices.write().unwrap_or_else(PoisonError::into_inner) = prices;
    }

    /// Count what a machine did since its report `before`.
    pub fn add(&self, before: &WorkerHeartbeat, now: &WorkerHeartbeat, now_ms: u64) {
        let (cut_before, cut_now) = (VolumeCut::of(before), VolumeCut::of(now));
        let mut total = Sums {
            received: grown(cut_before.received, cut_now.received),
            removed: grown(cut_before.removed, cut_now.removed),
            ..Sums::default()
        };
        let mut rows = Vec::with_capacity(now.destinations.len() + 2);
        for dest in &now.destinations {
            let old = before.destinations.iter().find(|old| old.name == dest.name);
            let of = |count: fn(&crate::control::worker::WorkerDestSnapshot) -> u64| {
                grown(old.map_or(0, count), count(dest))
            };
            let sums = Sums {
                sent: of(|d| d.events_sent),
                bytes: of(|d| d.bytes_sent),
                lost: of(|d| d.refused).saturating_add(of(|d| d.dropped)),
                ..Sums::default()
            };
            total += sums;
            rows.push((Of::Destination(&now.group, &dest.name).series(), sums));
        }
        rows.push((Of::Group(&now.group).series(), total));
        rows.push((Of::Machine(&now.group, &now.worker_id).series(), total));
        if let Some(ref agents) = now.agents {
            let none = AgentsReport::default();
            let before = before.agents.as_ref().unwrap_or(&none);
            rows.extend(agent_rows(before, agents, &now.group, &self.prices()));
        }

        let Ok(mut minute) = self.minute.lock() else {
            return;
        };
        if minute.at == 0 {
            minute.at = minute_of(now_ms);
        }
        for (series, sums) in rows {
            // Groups are always written, so a gap in their chart means that nobody listened.
            if series.starts_with('g') || sums != Sums::default() {
                *minute.sums.entry(series).or_default() += sums;
            }
        }
    }

    /// Store the last minute when it is over, and forget what is too old.
    ///
    /// # Errors
    /// Returns a message if it cannot be stored.
    pub fn keep(&self, now_ms: u64) -> Result<(), String> {
        let now = minute_of(now_ms);
        let done = {
            let mut minute = self.minute.lock().unwrap_or_else(PoisonError::into_inner);
            if minute.at == now {
                return Ok(());
            }
            std::mem::replace(
                &mut *minute,
                Minute {
                    at: now,
                    sums: BTreeMap::new(),
                },
            )
        };
        if done.sums.is_empty() {
            return Ok(());
        }
        let write = self.db.begin_write().map_err(failed)?;
        {
            let mut rows = write.open_table(ROWS).map_err(failed)?;
            let mut series = write.open_table(SERIES).map_err(failed)?;
            for (name, sums) in &done.sums {
                for (level, (minutes, _)) in (0u8..).zip(LEVELS) {
                    let key = (level, name.as_str(), done.at / minutes);
                    let mut all = *sums;
                    if let Some(old) = rows.get(key).map_err(failed)? {
                        all += Sums::of(old.value());
                    }
                    rows.insert(key, all.row()).map_err(failed)?;
                }
                series.insert(name.as_str(), done.at / 60).map_err(failed)?;
            }
            if now / 60 != done.at / 60 {
                Self::forget_old(&mut rows, &mut series, now)?;
            }
        }
        write.commit().map_err(failed)
    }

    fn forget_old(
        rows: &mut redb::Table<'_, (u8, &'static str, u32), Row>,
        series: &mut redb::Table<'_, &'static str, u32>,
        now: u32,
    ) -> Result<(), String> {
        let mut all = Vec::new();
        for entry in series.iter().map_err(failed)? {
            let (name, last) = entry.map_err(failed)?;
            all.push((name.value().to_owned(), last.value()));
        }
        for (name, last_hour) in all {
            for (level, (minutes, kept)) in (0u8..).zip(LEVELS) {
                let oldest = (now / minutes).saturating_sub(kept);
                let old = (level, name.as_str(), 0)..(level, name.as_str(), oldest);
                rows.retain_in(old, |_, _| false).map_err(failed)?;
            }
            if last_hour.saturating_add(LEVELS[usize::from(HOURS)].1) < now / 60 {
                series.remove(name.as_str()).map_err(failed)?;
            }
        }
        Ok(())
    }

    /// The names that match a list of series.
    fn series_like(&self, start: &str) -> Result<Vec<String>, String> {
        let read = self.db.begin_read().map_err(failed)?;
        let series = read.open_table(SERIES).map_err(failed)?;
        let mut out = Vec::new();
        for entry in series.range(start..).map_err(failed)? {
            let (name, _) = entry.map_err(failed)?;
            if !name.value().starts_with(start) {
                break;
            }
            out.push(name.value().to_owned());
        }
        Ok(out)
    }

    /// The groups that have a history.
    ///
    /// # Errors
    /// Returns a message if it cannot be read.
    pub fn groups(&self) -> Result<Vec<String>, String> {
        let start = Of::Group("").series();
        let names = self.series_like(&start)?;
        Ok(names
            .iter()
            .map(|name| name[start.len()..].to_owned())
            .collect())
    }

    /// One chart: everything in `of` added up, for the last `minutes`.
    ///
    /// # Errors
    /// Returns a message if it cannot be read.
    pub fn chart(&self, of: &[Of<'_>], minutes: u32, now_ms: u64) -> Result<Value, String> {
        // The finest level that goes back far enough, and slots per point.
        let (mut level, mut slots) = match minutes {
            0..=120 => (0u8, 1),
            121..=1_440 => (0, 5),
            1_441..=10_080 => (SHARED, 3),
            _ => (HOURS, 2),
        };
        let now = minute_of(now_ms);
        // (a leader that took over only has the shared level of the time before)
        if level < SHARED && self.starts_later(of, now.saturating_sub(minutes))? {
            (level, slots) = (SHARED, 1);
        }
        let slot_minutes = LEVELS[usize::from(level)].0;
        let step = slot_minutes * slots;
        // The last point goes on until the minute that is being counted.
        let to = now.div_ceil(step);
        let from = to.saturating_sub(minutes / step);
        let mut points: Vec<Option<Sums>> = vec![None; (to - from) as usize];
        let read = self.db.begin_read().map_err(failed)?;
        let rows = read.open_table(ROWS).map_err(failed)?;
        let mut groups = BTreeSet::new();
        let mut add = |series: &str, counts: bool| -> Result<(), String> {
            let range = (level, series, from * slots)..(level, series, to * slots);
            for entry in rows.range(range).map_err(failed)? {
                let (key, row) = entry.map_err(failed)?;
                let at = (key.value().2 / slots).saturating_sub(from) as usize;
                if let Some(point) = points.get_mut(at) {
                    let sums = point.get_or_insert_default();
                    if counts {
                        *sums += Sums::of(row.value());
                    }
                }
            }
            Ok(())
        };
        for of in of {
            add(&of.series(), true)?;
            // Where the group has something, a quiet machine or destination had nothing.
            if let Of::Machine(group, _) | Of::Destination(group, _) = of
                && groups.insert(*group)
            {
                add(&Of::Group(group).series(), false)?;
            }
        }
        let list = |pick: fn(&Sums) -> u64| -> Vec<Option<u64>> {
            points.iter().map(|p| p.as_ref().map(pick)).collect()
        };
        Ok(json!({
            "from_ms": u64::from(from * step) * 60_000,
            "to_ms": u64::from(now) * 60_000,
            "step_ms": u64::from(step) * 60_000,
            "received": list(|s| s.received),
            "removed": list(|s| s.removed),
            "sent": list(|s| s.sent),
            "bytes": list(|s| s.bytes),
            "lost": list(|s| s.lost),
        }))
    }

    /// Whether the finest level of these series has nothing of a time after `from` that the shared
    /// level has.
    fn starts_later(&self, of: &[Of<'_>], from: u32) -> Result<bool, String> {
        let read = self.db.begin_read().map_err(failed)?;
        let rows = read.open_table(ROWS).map_err(failed)?;
        let first = |level: u8, series: &str| {
            let minutes = LEVELS[usize::from(level)].0;
            let range = (level, series, from.div_ceil(minutes))..(level, series, u32::MAX);
            let first = rows.range(range).map_err(failed)?.next();
            let first = first.transpose().map_err(failed)?;
            Ok::<_, String>(first.map_or(u32::MAX, |(key, _)| key.value().2 * minutes))
        };
        for series in of.iter().copied().map(Of::series) {
            let slot = LEVELS[usize::from(SHARED)].0;
            if first(SHARED, &series)?.saturating_add(slot) < first(0, &series)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Give what a series has in the time slots `from..to` of a level to `each`, also what is
    /// being counted now.
    fn read(
        &self,
        (level, from, to): (u8, u32, u32),
        series: &str,
        mut each: impl FnMut(u32, Sums),
    ) -> Result<(), String> {
        let read = self.db.begin_read().map_err(failed)?;
        let rows = read.open_table(ROWS).map_err(failed)?;
        let range = (level, series, from)..(level, series, to);
        for entry in rows.range(range).map_err(failed)? {
            let (key, row) = entry.map_err(failed)?;
            each(key.value().2, Sums::of(row.value()));
        }
        if let Ok(minute) = self.minute.lock()
            && let Some(sums) = minute.sums.get(series)
        {
            each(minute.at / LEVELS[usize::from(level)].0, *sums);
        }
        Ok(())
    }

    /// The names of all series that start like this, also of new ones.
    fn all_like(&self, start: &str) -> Result<BTreeSet<String>, String> {
        let mut names = BTreeSet::from_iter(self.series_like(start)?);
        if let Ok(minute) = self.minute.lock() {
            let new = minute.sums.keys().filter(|name| name.starts_with(start));
            names.extend(new.cloned());
        }
        Ok(names)
    }

    /// What agents did in the last `minutes`, with a chart of the calls to models. That one can be
    /// about one service only.
    ///
    /// # Errors
    /// Returns a message if it cannot be read.
    #[allow(clippy::cast_precision_loss)]
    pub fn agents(
        &self,
        groups: &[String],
        service: &str,
        minutes: u32,
        now_ms: u64,
    ) -> Result<Value, String> {
        let (mut level, slots) = match minutes {
            0..=120 => (0u8, 1),
            121..=1_440 => (SHARED, 1),
            1_441..=10_080 => (HOURS, 1),
            _ => (HOURS, 4),
        };
        // (a leader that took over only has the shared level of the time before)
        let of: Vec<Of<'_>> = groups.iter().map(|group| Of::Group(group)).collect();
        let since = minute_of(now_ms).saturating_sub(minutes);
        if level < SHARED && self.starts_later(&of, since)? {
            level = SHARED;
        }
        let step = LEVELS[usize::from(level)].0 * slots;
        let to = minute_of(now_ms) / step + 1;
        let from = to.saturating_sub(minutes / step);
        let time = (level, from * slots, to * slots);
        let point = |slot: u32| (slot / slots).saturating_sub(from) as usize;

        let mut points: Vec<Option<Counts>> = vec![None; (to - from) as usize];
        let mut uses: BTreeMap<(&str, Who), Counts> = BTreeMap::new();
        let mut bytes = Sums::default();
        for group in groups {
            // Where the group has something, agents that did nothing count as 0.
            self.read(time, &Of::Group(group).series(), |slot, _| {
                if let Some(point) = points.get_mut(point(slot)) {
                    point.get_or_insert_default();
                }
            })?;
            let series = format!("{AGENT_BYTES}{SEP}{group}");
            self.read(time, &series, |_, sums| bytes += sums)?;
            for row in AGENT_ROWS {
                let start = format!("{row}{SEP}{group}{SEP}");
                for name in self.all_like(&start)? {
                    let mut parts = name[start.len()..].splitn(3, SEP);
                    let (Some(of), Some(kind), Some(called)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    let who = Who {
                        service: of.to_owned(),
                        called: Called::of(kind).unwrap_or_default(),
                        name: called.to_owned(),
                    };
                    let in_chart =
                        who.called == Called::Model && (service.is_empty() || service == of);
                    let mut all = Counts::default();
                    self.read(time, &name, |slot, sums| {
                        let counts = agent_counts(row, sums);
                        all += counts;
                        if let Some(point) = points.get_mut(point(slot)).filter(|_| in_chart) {
                            *point.get_or_insert_default() += counts;
                        }
                    })?;
                    if all != Counts::default() {
                        *uses.entry((group, who)).or_default() += all;
                    }
                }
            }
        }
        let list = |pick: fn(&Counts) -> u64| -> Vec<Option<u64>> {
            points.iter().map(|p| p.as_ref().map(pick)).collect()
        };
        let cost = points.iter().map(|p| p.map(|p| p.cost_nanos as f64 / 1e9));
        let uses = uses.into_iter().map(|((group, who), counts)| {
            let of_one = AgentUse { who, counts };
            of_one.json(group)
        });
        Ok(json!({
            "bytes": bytes.received,
            "repeated": bytes.removed,
            "uses": uses.collect::<Vec<_>>(),
            "chart": {
                "from_ms": u64::from(from * step) * 60_000,
                "to_ms": now_ms,
                "step_ms": u64::from(step) * 60_000,
                "input": list(|c| c.input),
                "output": list(|c| c.output),
                "cost_usd": cost.collect::<Vec<_>>(),
            },
        }))
    }

    /// One day, for the other leaders. A day is the number of days since 1970.
    ///
    /// # Errors
    /// Returns a message if it cannot be read.
    pub fn day_json(&self, day: u32) -> Result<String, String> {
        let slots = MINUTES_PER_DAY / LEVELS[usize::from(SHARED)].0;
        let names = self.series_like("")?;
        let read = self.db.begin_read().map_err(failed)?;
        let rows = read.open_table(ROWS).map_err(failed)?;
        let mut out: BTreeMap<String, Vec<(u32, Row)>> = BTreeMap::new();
        for name in names {
            let mut of_day = Vec::new();
            let range =
                (SHARED, name.as_str(), day * slots)..(SHARED, name.as_str(), (day + 1) * slots);
            for entry in rows.range(range).map_err(failed)? {
                let (key, row) = entry.map_err(failed)?;
                of_day.push((key.value().2, row.value()));
            }
            if !of_day.is_empty() {
                out.insert(name, of_day);
            }
        }
        serde_json::to_string(&out).map_err(|e| e.to_string())
    }

    /// Take over a day that another leader stored.
    ///
    /// # Errors
    /// Returns a message if `raw` is damaged or cannot be stored.
    pub fn add_day(&self, raw: &str) -> Result<(), String> {
        let new: BTreeMap<String, Vec<(u32, Row)>> =
            serde_json::from_str(raw).map_err(|e| format!("damaged history: {e}"))?;
        let per_hour = LEVELS[usize::from(HOURS)].0 / LEVELS[usize::from(SHARED)].0;
        let write = self.db.begin_write().map_err(failed)?;
        {
            let mut rows = write.open_table(ROWS).map_err(failed)?;
            let mut series = write.open_table(SERIES).map_err(failed)?;
            for (name, of_day) in &new {
                let name = name.as_str();
                let mut hours: BTreeMap<u32, Sums> = BTreeMap::new();
                for (slot, row) in of_day {
                    let key = (SHARED, name, *slot);
                    let old = rows
                        .get(key)
                        .map_err(failed)?
                        .map(|old| Sums::of(old.value()));
                    let both = Sums::of(*row).largest(old.unwrap_or_default());
                    rows.insert(key, both.row()).map_err(failed)?;
                    *hours.entry(slot / per_hour).or_default() += both;
                }
                for (hour, sums) in &hours {
                    let key = (HOURS, name, *hour);
                    let old = rows
                        .get(key)
                        .map_err(failed)?
                        .map(|old| Sums::of(old.value()));
                    let both = sums.largest(old.unwrap_or_default());
                    rows.insert(key, both.row()).map_err(failed)?;
                }
                let last = hours.keys().next_back().copied().unwrap_or_default();
                let known = series
                    .get(name)
                    .map_err(failed)?
                    .map_or(0, |last| last.value());
                series.insert(name, last.max(known)).map_err(failed)?;
            }
        }
        write.commit().map_err(failed)
    }
}

/// The day that `now_ms` is in, as days since 1970.
pub fn day_of(now_ms: u64) -> u32 {
    minute_of(now_ms) / MINUTES_PER_DAY
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::control::worker::WorkerDestSnapshot;

    const START_MS: u64 = 1_798_502_400_000;
    const MINUTE: u64 = 60_000;

    fn report(received: u64, sent: u64) -> WorkerHeartbeat {
        WorkerHeartbeat {
            worker_id: "web-1".to_owned(),
            group: "web".to_owned(),
            logs_ingested: received,
            destinations: vec![WorkerDestSnapshot {
                name: "splunk".to_owned(),
                events_sent: sent,
                ..WorkerDestSnapshot::default()
            }],
            ..WorkerHeartbeat::default()
        }
    }

    fn numbers(chart: &Value, name: &str) -> Vec<Option<u64>> {
        serde_json::from_value(chart[name].clone()).unwrap()
    }

    #[test]
    fn counts_growth_also_after_a_restart_and_shows_gaps() {
        let history = History::open(None).unwrap();
        // 100 a minute for 3 minutes. Then the machine starts again. Then nobody listens.
        let reports = [
            report(0, 0),
            report(100, 50),
            report(200, 100),
            report(30, 10),
        ];
        for (i, pair) in (0u64..).zip(reports.windows(2)) {
            let now = START_MS + i * MINUTE;
            history.add(&pair[0], &pair[1], now);
            history.keep(now + MINUTE).unwrap();
        }
        let now = START_MS + 5 * MINUTE;
        let chart = history.chart(&[Of::Group("web")], 6, now).unwrap();
        assert_eq!(chart["step_ms"], MINUTE);
        let all = [None, Some(100), Some(100), Some(30), None, None];
        assert_eq!(numbers(&chart, "received"), all);

        let splunk = Of::Destination("web", "splunk");
        let chart = history.chart(&[splunk], 6, now).unwrap();
        let sent = [None, Some(50), Some(50), Some(10), None, None];
        assert_eq!(numbers(&chart, "sent"), sent);
        assert_eq!(history.groups().unwrap(), ["web"]);

        // The same by 30 minutes and by 2 hours, at once and later.
        for (minutes, later) in [(10_080, 0), (43_200, 0), (10_080, 200), (43_200, 200)] {
            let machine = [Of::Machine("web", "web-1")];
            let now = now + later * MINUTE;
            let chart = history.chart(&machine, minutes, now).unwrap();
            assert_eq!(chart["to_ms"], now);
            let received = numbers(&chart, "received");
            assert_eq!(received.iter().flatten().sum::<u64>(), 230, "{minutes}");
        }
    }

    /// A report with agents that made `calls`.
    fn with(calls: u64, bytes: u64) -> WorkerHeartbeat {
        let used = |service: &str, called, name: &str, counts| AgentUse {
            who: Who {
                service: service.to_owned(),
                called,
                name: name.to_owned(),
            },
            counts,
        };
        let of_model = Counts {
            calls,
            failed: calls / 10,
            input: calls * 100,
            cached: calls * 50,
            output: calls * 7,
            cost_nanos: calls * 1_000_000,
            time_ms: calls * 20,
            loops: 0,
        };
        let of_tool = Counts {
            calls,
            loops: calls / 20,
            ..Counts::default()
        };
        WorkerHeartbeat {
            agents: Some(AgentsReport {
                on: true,
                send_once: true,
                bytes,
                repeated: bytes / 2,
                uses: vec![
                    used("bot", Called::Model, "small", of_model),
                    used("bot", Called::Tool, "search", of_tool),
                    used("old", Called::Model, "small", Counts::default()),
                ],
            }),
            ..report(calls, calls)
        }
    }

    #[test]
    fn what_agents_did_is_kept_by_service_model_and_tool() {
        let history = History::open(None).unwrap();
        let groups = ["web".to_owned()];
        let read = |service: &str, minutes, now| {
            let all = history.agents(&groups, service, minutes, now).unwrap();
            let uses = all["uses"].as_array().unwrap().clone();
            let tokens: Vec<Option<u64>> =
                serde_json::from_value(all["chart"]["input"].clone()).unwrap();
            (all, uses, tokens.iter().flatten().sum::<u64>())
        };
        history.add(&with(0, 0), &with(40, 1_000), START_MS);
        // It can be seen before the minute is over, and once after that.
        for later in [0, MINUTE] {
            let now = START_MS + later;
            history.keep(now).unwrap();
            let (all, uses, tokens) = read("", 60, now);
            assert_eq!(
                (&all["bytes"], &all["repeated"]),
                (&1_000.into(), &500.into())
            );
            let names: Vec<_> = uses.iter().map(|u| (&u["kind"], &u["name"])).collect();
            assert_eq!(
                names,
                [
                    (&"model".into(), &"small".into()),
                    (&"tool".into(), &"search".into())
                ]
            );
            assert_eq!(
                (&uses[0]["cached"], &uses[0]["time_ms"]),
                (&2_000.into(), &800.into())
            );
            assert_eq!(
                (&uses[0]["failed"], &uses[0]["cost_usd"]),
                (&4.into(), &0.04.into())
            );
            assert_eq!(
                (&uses[1]["loops"], &uses[1]["service"]),
                (&2.into(), &"bot".into())
            );
            assert_eq!(tokens, 4_000);
        }
        let later = START_MS + 90 * MINUTE;
        history.keep(later).unwrap();
        history.add(&with(40, 1_000), &with(50, 1_500), later);
        let now = START_MS + 95 * MINUTE;
        history.keep(now).unwrap();
        for (minutes, calls) in [(60, 10), (1_440, 50), (10_080, 50), (43_200, 50)] {
            let (all, uses, tokens) = read("bot", minutes, now);
            assert_eq!((&uses[0]["calls"], tokens), (&calls.into(), calls * 100));
            assert_eq!(all["chart"]["to_ms"], now);
            assert_eq!(read("old", minutes, now).2, 0);
        }
        // A machine that says nothing about agents changes nothing.
        history.add(&report(50, 50), &report(60, 60), now);
        assert_eq!(read("", 1_440, now).1[0]["calls"], 50);
    }

    #[test]
    fn the_leader_knows_prices_that_a_machine_does_not_know() {
        let history = History::open(None).unwrap();
        let cost = || {
            let all = history.agents(&["web".to_owned()], "", 60, START_MS);
            all.unwrap()["uses"][0]["cost_usd"].clone()
        };
        history.set_prices(vec![ModelPrice {
            model: "sm*".to_owned(),
            input: 1.0,
            ..ModelPrice::default()
        }]);
        history.add(&with(0, 0), &with(40, 0), START_MS);
        assert_eq!(cost(), 0.04);
        let without_cost = |calls| {
            let mut report = with(calls, 0);
            for used in &mut report.agents.as_mut().unwrap().uses {
                used.counts.cost_nanos = 0;
            }
            report
        };
        // 1,000 tokens for a dollar a million
        history.add(&without_cost(40), &without_cost(50), START_MS);
        assert_eq!(cost(), 0.041);
    }

    #[test]
    fn another_leader_takes_over_and_old_days_go() {
        let dir = std::env::temp_dir().join(format!("hallow-history-{}", std::process::id()));
        let first = History::open(Some(&dir)).unwrap();
        first.add(&report(0, 0), &report(500, 400), START_MS);
        first.keep(START_MS + MINUTE).unwrap();
        let day = first.day_json(day_of(START_MS)).unwrap();
        drop(first);
        let again = History::open(Some(&dir)).unwrap();
        assert_eq!(again.day_json(day_of(START_MS)).unwrap(), day);

        let second = History::open(None).unwrap();
        second.add_day(&day).unwrap();
        second.add_day(&day).unwrap();
        let later = START_MS + 200 * MINUTE;
        let month = |history: &History, now| {
            let chart = history.chart(&[Of::Group("web")], 43_200, now).unwrap();
            numbers(&chart, "sent").iter().flatten().sum::<u64>()
        };
        assert_eq!(month(&second, later), 400);

        let much_later = START_MS + 40 * 24 * 60 * MINUTE;
        second.add(&report(500, 400), &report(501, 401), much_later);
        second.keep(much_later + 60 * MINUTE).unwrap();
        second.add(
            &report(501, 401),
            &report(502, 402),
            much_later + 60 * MINUTE,
        );
        second.keep(much_later + 120 * MINUTE).unwrap();
        assert_eq!(second.day_json(day_of(START_MS)).unwrap(), "{}");
        assert_eq!(month(&second, much_later + 180 * MINUTE), 2);

        // A file that is no history does not stop the leader.
        drop(again);
        std::fs::write(dir.join("history.redb"), b"nothing of ours").unwrap();
        assert!(
            History::open(Some(&dir))
                .unwrap()
                .groups()
                .unwrap()
                .is_empty()
        );
        assert!(dir.join("history.redb.damaged").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_leader_that_takes_over_shows_the_day_before() {
        let (old, new) = (History::open(None).unwrap(), History::open(None).unwrap());
        for i in 0..90 {
            let now = START_MS + i * MINUTE;
            old.add(&report(i * 10, 0), &report(i * 10 + 10, 0), now);
            old.keep(now + MINUTE).unwrap();
        }
        let now = START_MS + 90 * MINUTE;
        new.add_day(&old.day_json(day_of(now)).unwrap()).unwrap();
        for minutes in [120, 1_440] {
            let sum = |history: &History| {
                let chart = history.chart(&[Of::Group("web")], minutes, now).unwrap();
                numbers(&chart, "received")
                    .into_iter()
                    .flatten()
                    .sum::<u64>()
            };
            assert_eq!((sum(&old), sum(&new)), (900, 900), "{minutes}");
        }

        // The same for what agents did.
        let (old, new) = (History::open(None).unwrap(), History::open(None).unwrap());
        old.add(&with(0, 0), &with(40, 1_000), START_MS);
        old.keep(now).unwrap();
        new.add_day(&old.day_json(day_of(now)).unwrap()).unwrap();
        for minutes in [120, 1_440] {
            let all = new.agents(&["web".to_owned()], "", minutes, now).unwrap();
            assert_eq!(all["bytes"], 1_000, "{minutes}");
            assert_eq!(all["uses"].as_array().unwrap().len(), 2, "{minutes}");
        }
    }
}
