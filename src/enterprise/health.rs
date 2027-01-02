// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! How the machines are doing: what is wrong now, and what the leader remembers about them.

use crate::config::LogLevel;
use crate::control::api::json_resp;
use crate::control::secrets::save_private;
use crate::control::worker::{WorkerDestSnapshot, WorkerHeartbeat};
use crate::control::{ControlBody, json_error, parse_query_params};
use crate::enterprise::alerts::{ALERTS_FILE, Alert, Found, Problem};
use crate::enterprise::auth::{Action, AuthError, Principal};
use crate::enterprise::fleet::{FleetManager, WorkerRecord, auth_err_resp, keep_damaged};
use crate::enterprise::history::{Of, day_of, grown};
use crate::enterprise::prices::{self, PRICES_FILE, PRICES_PATH};
use crate::enterprise::savings::{self, DESTINATION_PRICES_FILE};
use crate::enterprise::upgrades::{self, UPGRADES_FILE};
use crate::enterprise::{MAX_API_BODY_BYTES, read_body_bounded};
use crate::log_types::log_types_json;
use crate::obslog::log_event;
use crate::patterns::patterns_json;
use crate::sources::unix_now_ns;
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Name of the file with all machines, here and in the shared storage.
const MACHINES_FILE: &str = "machines.json";
const MINUTE_MS: u64 = 60_000;
/// Logs that were refused or lost are told for this long after the last one.
const RECENT_MS: u64 = 5 * MINUTE_MS;
/// A machine that someone stopped may stay away this long.
const STOPPED_MS: u64 = 10 * MINUTE_MS;
/// Machines in Kubernetes come back under another name, so the old name goes after a day.
const GONE_MS: u64 = 24 * 60 * MINUTE_MS;
const SHARE_HISTORY_MS: u64 = 10 * MINUTE_MS;
const DAYS_KEPT: u32 = 31;

fn now_ms() -> u64 {
    unix_now_ns() / 1_000_000
}

/// Something that happened several times.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Rise {
    count: u64,
    since_ms: u64,
    last_ms: u64,
}

impl Rise {
    const fn is_recent(self, now_ms: u64) -> bool {
        self.count > 0 && now_ms.saturating_sub(self.last_ms) < RECENT_MS
    }

    const fn and(self, more: u64, now_ms: u64) -> Self {
        if more == 0 {
            return self;
        }
        let goes_on = self.is_recent(now_ms);
        Self {
            count: if goes_on { self.count } else { 0 }.saturating_add(more),
            since_ms: if goes_on { self.since_ms } else { now_ms },
            last_ms: now_ms,
        }
    }
}

/// What went wrong on a machine, from the differences between its reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Trouble {
    /// By destination.
    refused: BTreeMap<String, Rise>,
    lost: BTreeMap<String, Rise>,
    /// Since when nothing gets through, on machines older than v0.29. They do not say so.
    failing: BTreeMap<String, u64>,
    settings_since_ms: u64,
    /// By service: the tool that it called again and again.
    loops: BTreeMap<String, (String, Rise)>,
}

impl Trouble {
    /// Go on from the report `before` to the report `now`.
    pub(super) fn after(
        &self,
        before: &WorkerHeartbeat,
        now: &mut WorkerHeartbeat,
        now_ms: u64,
    ) -> Self {
        let mut next = Self::default();
        if !now.last_reload_error.is_empty() {
            next.settings_since_ms = match self.settings_since_ms {
                0 => now_ms,
                since => since,
            };
        }
        for dest in &mut now.destinations {
            let name = &dest.name;
            let old = before.destinations.iter().find(|old| old.name == *name);
            let more =
                |count: fn(&WorkerDestSnapshot) -> u64| grown(old.map_or(0, count), count(dest));
            let mut refused = more(|d| d.refused);
            let lost = more(|d| d.dropped);
            if now.is_old {
                refused = more(|d| d.dlq_written);
                let sent = more(|d| d.events_sent);
                let fails = more(|d| d.failures) > 0 && sent == 0;
                let since = self.failing.get(name).copied().filter(|_| sent == 0);
                if let Some(since) = since.or_else(|| fails.then_some(now_ms)) {
                    next.failing.insert(name.clone(), since);
                    dest.failing_ms = now_ms.saturating_sub(since).max(1);
                }
            }
            for (list, last, more) in [
                (&mut next.refused, &self.refused, refused),
                (&mut next.lost, &self.lost, lost),
            ] {
                let rise = last
                    .get(name)
                    .copied()
                    .unwrap_or_default()
                    .and(more, now_ms);
                if rise.is_recent(now_ms) {
                    list.insert(name.clone(), rise);
                }
            }
        }
        next.loops = self.loops_after(before, now, now_ms);
        next
    }

    fn loops_after(
        &self,
        before: &WorkerHeartbeat,
        now: &WorkerHeartbeat,
        now_ms: u64,
    ) -> BTreeMap<String, (String, Rise)> {
        let mut loops = self.loops.clone();
        let old = before.agents.iter().flat_map(|agents| &agents.uses);
        let old: BTreeMap<_, _> = old.map(|used| (&used.who, used.counts.loops)).collect();
        for used in now.agents.iter().flat_map(|agents| &agents.uses) {
            let old = old.get(&used.who).copied().unwrap_or(0);
            let more = grown(old, used.counts.loops);
            if more > 0 {
                let (tool, rise) = loops.entry(used.who.service.clone()).or_default();
                tool.clone_from(&used.who.name);
                *rise = rise.and(more, now_ms);
            }
        }
        loops.retain(|_, (_, rise)| rise.is_recent(now_ms));
        loops
    }
}

/// A machine as it is stored.
#[derive(Debug, Serialize, Deserialize)]
struct Known {
    last_seen_ns: u64,
    #[serde(default)]
    trouble: Trouble,
    report: WorkerHeartbeat,
}

/// What this leader has to store, and when it did.
#[derive(Debug)]
pub(super) struct Kept {
    dir: Option<PathBuf>,
    /// Since when machines can report to this leader.
    listens_since_ms: AtomicU64,
    machines_ms: AtomicU64,
    machines_changed: AtomicBool,
    history_ms: AtomicU64,
}

impl Kept {
    pub(super) fn new(dir: Option<&Path>) -> Self {
        Self {
            dir: dir.map(Path::to_path_buf),
            listens_since_ms: AtomicU64::new(now_ms()),
            machines_ms: AtomicU64::default(),
            machines_changed: AtomicBool::default(),
            history_ms: AtomicU64::default(),
        }
    }

    /// The list of machines is not the one that is stored.
    pub(super) fn later(&self) {
        self.machines_changed.store(true, Ordering::Relaxed);
    }
}

/// Whether `every_ms` have passed since `last`, which then starts again.
fn is_due(last: &AtomicU64, every_ms: u64, now_ms: u64) -> bool {
    let due = now_ms.saturating_sub(last.load(Ordering::Relaxed)) >= every_ms;
    if due {
        last.store(now_ms, Ordering::Relaxed);
    }
    due
}

fn read_machines(raw: &[u8]) -> Result<BTreeMap<String, WorkerRecord>, String> {
    let known: Vec<Known> = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let record = |known: Known| {
        let record = WorkerRecord {
            last_seen_ns: known.last_seen_ns,
            target_version: 0,
            canary_assigned: false,
            trouble: known.trouble,
            hb: known.report,
        };
        (record.hb.worker_id.clone(), record)
    };
    Ok(known.into_iter().map(record).collect())
}

/// The machines that reported before this leader started.
pub(super) fn known_machines(dir: &Path) -> BTreeMap<String, WorkerRecord> {
    let Ok(raw) = std::fs::read(dir.join(MACHINES_FILE)) else {
        return BTreeMap::new();
    };
    read_machines(&raw).unwrap_or_else(|error| {
        log_event(
            LogLevel::Warn,
            "machines_not_readable",
            &[("error", &error)],
        );
        BTreeMap::new()
    })
}

impl FleetManager {
    /// How long a machine has been silent, not counting the time before this leader listened.
    pub(super) fn silent_ms(&self, record: &WorkerRecord, now_ms: u64) -> u64 {
        let listens = self.kept.listens_since_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(listens.max(record.last_seen_ns / 1_000_000))
    }

    /// Whether a machine reported lately and did not say that it stops.
    pub(super) fn reports(&self, record: &WorkerRecord, now_ms: u64) -> bool {
        !record.hb.stopping
            && self.silent_ms(record, now_ms) <= self.alerts_cfg.stale_worker_after_ms
    }

    /// `stopped` by someone, or `stale` when it is silent and nobody knows why.
    pub(super) fn state_of(&self, record: &WorkerRecord, now_ms: u64) -> &'static str {
        if self.reports(record, now_ms) {
            "healthy"
        } else if record.hb.stopping {
            "stopped"
        } else {
            "stale"
        }
    }

    fn problems_of(&self, record: &WorkerRecord, now_ms: u64, found: &mut Vec<Found>) {
        let hb = &record.hb;
        let seen_ms = record.last_seen_ns / 1_000_000;
        let mut add = |problem, about: &str, since_ms, why: &str, count| {
            found.push(Found {
                problem,
                group: hb.group.clone(),
                about: about.to_owned(),
                machine: hb.worker_id.clone(),
                since_ms,
                why: why.to_owned(),
                count,
            });
        };
        let (allowed_ms, why) = if hb.stopping {
            (STOPPED_MS, "It was stopped and did not start again")
        } else {
            (self.alerts_cfg.stale_worker_after_ms, "")
        };
        if self.silent_ms(record, now_ms) > allowed_ms {
            add(Problem::Machine, "", seen_ms, why, 0);
        }
        if !hb.last_reload_error.is_empty() {
            let since = record.trouble.settings_since_ms;
            add(Problem::Settings, "", since, &hb.last_reload_error, 0);
        }
        for (service, (tool, rise)) in &record.trouble.loops {
            if rise.is_recent(now_ms) {
                let why = format!("It called {tool} again and again with the same input");
                add(Problem::Loop, service, rise.since_ms, &why, 0);
            }
        }
        for dest in &hb.destinations {
            let (name, why) = (dest.name.as_str(), dest.problem.as_str());
            if dest.failing_ms > 0 && self.alerts_cfg.failure_alert_threshold > 0 {
                let since = seen_ms.saturating_sub(dest.failing_ms);
                add(Problem::Destination, name, since, why, 0);
            }
            let threshold = self.alerts_cfg.dlq_alert_threshold;
            for (problem, list, at_least) in [
                (Problem::Refused, &record.trouble.refused, threshold),
                (Problem::Lost, &record.trouble.lost, threshold.min(1)),
            ] {
                if let Some(rise) = list.get(name)
                    && rise.is_recent(now_ms)
                    && at_least > 0
                    && rise.count >= at_least
                {
                    add(problem, name, rise.since_ms, why, rise.count);
                }
            }
        }
    }

    /// Whether the machine or destination of an alert is still part of the fleet.
    fn still_has(&self, alert: &Alert) -> bool {
        self.inner.read().is_ok_and(|fleet| {
            fleet.workers.values().any(|record| {
                let hb = &record.hb;
                hb.group == alert.group
                    && if alert.about.is_empty() || alert.problem == Some(Problem::Loop) {
                        alert.machines.contains(&hb.worker_id)
                    } else {
                        hb.destinations.iter().any(|dest| dest.name == alert.about)
                    }
            })
        })
    }

    /// Find out what is wrong now and tell people. Returns how many problems are open.
    pub async fn evaluate_alerts(&self) -> usize {
        // Machines report to the active leader only.
        if self.ha.as_ref().is_some_and(|ha| !ha.is_active()) {
            return self.alerts.count(None);
        }
        let now = now_ms();
        let mut found = Vec::new();
        if let Ok(mut fleet) = self.inner.write() {
            let before = fleet.workers.len();
            fleet
                .workers
                .retain(|_, w| !w.hb.in_kubernetes || self.silent_ms(w, now) < GONE_MS);
            if fleet.workers.len() != before {
                self.kept.later();
            }
            for record in fleet.workers.values() {
                self.problems_of(record, now, &mut found);
            }
            self.upgrades.watch(&fleet, now, &mut found);
        }
        let (tell, changed) = self
            .alerts
            .update(now, found, |alert| self.still_has(alert));
        self.alerts.tell(tell);
        if changed {
            self.share_alerts().await;
        }
        self.alerts.count(None)
    }

    async fn share_alerts(&self) {
        let Some(ref ha) = self.ha else { return };
        let shared = match self.alerts.to_json() {
            Ok(json) => ha.save_state(ALERTS_FILE, json).await,
            Err(e) => Err(e),
        };
        if let Err(error) = shared {
            log_event(LogLevel::Warn, "alerts_not_shared", &[("error", &error)]);
        }
    }

    /// Store the machines and the history, so nothing is forgotten when this leader stops.
    pub(super) async fn keep_health(&self) {
        let now = now_ms();
        let history = Arc::clone(&self.history);
        let kept = tokio::task::spawn_blocking(move || history.keep(now)).await;
        if let Ok(Err(error)) = kept {
            log_event(LogLevel::Warn, "history_not_saved", &[("error", &error)]);
        }
        if self.ha.as_ref().is_some_and(|ha| !ha.is_active()) {
            return;
        }
        self.keep_upgrades().await;
        let changed = self.kept.machines_changed.swap(false, Ordering::Relaxed);
        if changed || is_due(&self.kept.machines_ms, MINUTE_MS, now) {
            self.kept.machines_ms.store(now, Ordering::Relaxed);
            if let Err(error) = self.save_machines().await {
                log_event(LogLevel::Warn, "machines_not_saved", &[("error", &error)]);
            }
        }
        if let Some(ref ha) = self.ha
            && is_due(&self.kept.history_ms, SHARE_HISTORY_MS, now)
        {
            // Just after midnight the last minutes of the day before are missing there.
            for day in [day_of(now.saturating_sub(SHARE_HISTORY_MS)), day_of(now)] {
                let shared = match self.history.day_json(day) {
                    Ok(json) => ha.save_state(&format!("history/{day}.json"), json).await,
                    Err(e) => Err(e),
                };
                if let Err(error) = shared {
                    log_event(LogLevel::Warn, "history_not_shared", &[("error", &error)]);
                }
            }
        }
    }

    async fn save_machines(&self) -> Result<(), String> {
        let known: Vec<Known> = self.inner.read().map_or_else(
            |_| Vec::new(),
            |fleet| {
                let known = |record: &WorkerRecord| Known {
                    last_seen_ns: record.last_seen_ns,
                    trouble: record.trouble.clone(),
                    report: record.hb.clone(),
                };
                fleet.workers.values().map(known).collect()
            },
        );
        let json = serde_json::to_string(&known).map_err(|e| e.to_string())?;
        if let Some(ref dir) = self.kept.dir {
            save_private(&dir.join(MACHINES_FILE), json.as_bytes())?;
        }
        match self.ha {
            Some(ref ha) => ha.save_state(MACHINES_FILE, json).await,
            None => Ok(()),
        }
    }

    fn take_machines(&self, machines: BTreeMap<String, WorkerRecord>) {
        let Ok(mut fleet) = self.inner.write() else {
            return;
        };
        for (id, record) in machines {
            let known = fleet.workers.get(&id).map_or(0, |known| known.last_seen_ns);
            if record.last_seen_ns > known {
                fleet.workers.insert(id, record);
            }
        }
    }

    /// Take over what the active leader knew.
    pub(super) async fn health_from_ha(&self) -> Result<(), String> {
        let Some(ref ha) = self.ha else {
            return Ok(());
        };
        self.kept
            .listens_since_ms
            .store(now_ms(), Ordering::Relaxed);
        if let Some(alerts) = ha.load_state(ALERTS_FILE).await? {
            keep_damaged(ha, ALERTS_FILE, self.alerts.replace(&alerts)).await?;
        }
        if let Some(upgrades) = ha.load_state(UPGRADES_FILE).await? {
            keep_damaged(ha, UPGRADES_FILE, self.upgrades.take_over(&upgrades)).await?;
        }
        if let Some(prices) = ha.load_state(PRICES_FILE).await? {
            let prices = prices::read_prices(prices.as_bytes());
            let taken = prices.map(|prices| self.history.set_prices(prices));
            keep_damaged(ha, PRICES_FILE, taken).await?;
        }
        if let Some(prices) = ha.load_state(DESTINATION_PRICES_FILE).await? {
            let taken = self.destination_prices.replace(prices.as_bytes());
            keep_damaged(ha, DESTINATION_PRICES_FILE, taken).await?;
        }
        if let Some(machines) = ha.load_state(MACHINES_FILE).await? {
            let machines = read_machines(machines.as_bytes());
            let taken = machines.map(|machines| self.take_machines(machines));
            keep_damaged(ha, MACHINES_FILE, taken).await?;
        }
        // The last two days get more here, so they are needed before this one saves them. The
        // days before only take time.
        let today = day_of(now_ms());
        let yesterday = today.saturating_sub(1);
        for day in yesterday..=today {
            let name = format!("history/{day}.json");
            if let Some(raw) = ha.load_state(&name).await? {
                keep_damaged(ha, &name, self.history.add_day(&raw)).await?;
            }
        }
        let (ha, history) = (Arc::clone(ha), Arc::clone(&self.history));
        tokio::spawn(async move {
            for day in today.saturating_sub(DAYS_KEPT)..yesterday {
                let loaded = ha.load_state(&format!("history/{day}.json")).await;
                let added = loaded.and_then(|raw| raw.map_or(Ok(()), |raw| history.add_day(&raw)));
                if let Err(error) = added {
                    log_event(LogLevel::Warn, "history_not_shared", &[("error", &error)]);
                }
            }
        });
        Ok(())
    }

    /// Forget a machine that is gone for good. Returns its group.
    async fn forget_machine(&self, id: &str, now_ms: u64) -> Result<String, String> {
        let group = {
            let mut fleet = self.inner.write().map_err(|_| "fleet lock poisoned")?;
            let record = fleet.workers.get(id).ok_or("there is no such machine")?;
            if self.reports(record, now_ms) {
                return Err(format!("{id} still reports. Stop Hallow there first"));
            }
            let group = record.hb.group.clone();
            fleet.workers.remove(id);
            group
        };
        self.save_machines().await?;
        self.evaluate_alerts().await;
        Ok(group)
    }

    /// What agents did, and how many machines count it.
    fn agents(&self, who: &Principal, asked: &BTreeMap<String, String>) -> Result<String, String> {
        let minutes = minutes_of(asked)?;
        let asked = |name: &str| asked.get(name).map_or("", String::as_str);
        let shown = |name: &str| {
            let group = asked("group");
            who.sees(name) && (group.is_empty() || name == group)
        };
        let mut groups = self.history.groups()?;
        groups.retain(|name| shown(name));
        let mut all = self
            .history
            .agents(&groups, asked("service"), minutes, now_ms())?;
        let (mut machines, mut on, mut send_once) = (0u32, 0u32, false);
        if let Ok(fleet) = self.inner.read() {
            for record in fleet.workers.values().filter(|w| shown(&w.hb.group)) {
                machines += 1;
                if let Some(agents) = record.hb.agents.as_ref().filter(|agents| agents.on) {
                    on += 1;
                    send_once |= agents.send_once;
                }
            }
        }
        all["machines"] = machines.into();
        all["machines_on"] = on.into();
        all["send_once"] = send_once.into();
        Ok(all.to_string())
    }

    /// A part of the last report of each machine that `who` sees, in one group or in all.
    fn reported<T: Default>(
        &self,
        who: &Principal,
        group: &str,
        part: impl Fn(&WorkerHeartbeat) -> Option<T>,
    ) -> Vec<T> {
        let Ok(fleet) = self.inner.read() else {
            return Vec::new();
        };
        let shown = |name: &str| who.sees(name) && (group.is_empty() || name == group);
        let machines = fleet.workers.values().filter(|w| shown(&w.hb.group));
        let parts = machines.map(|w| part(&w.hb).unwrap_or_default());
        parts.collect()
    }

    fn chart(&self, who: &Principal, asked: &BTreeMap<String, String>) -> Result<String, String> {
        let minutes = minutes_of(asked)?;
        let asked = |name: &str| asked.get(name).map_or("", String::as_str);
        let (group, machine, dest) = (asked("group"), asked("worker"), asked("destination"));
        let mut groups = self.history.groups()?;
        groups.retain(|name| who.sees(name) && (group.is_empty() || name == group));
        let of: Vec<Of<'_>> = groups
            .iter()
            .map(|group| match (machine, dest) {
                ("", "") => Of::Group(group),
                ("", dest) => Of::Destination(group, dest),
                (machine, _) => Of::Machine(group, machine),
            })
            .collect();
        Ok(self.history.chart(&of, minutes, now_ms())?.to_string())
    }
}

/// How far back a chart goes.
fn minutes_of(asked: &BTreeMap<String, String>) -> Result<u32, String> {
    match asked.get("range").map_or("", String::as_str) {
        "1h" => Ok(60),
        "" | "24h" => Ok(1_440),
        "7d" => Ok(10_080),
        "30d" => Ok(43_200),
        _ => Err("range is 1h, 24h, 7d or 30d".to_owned()),
    }
}

/// Whether `path` is answered here.
pub(super) fn is_ours(method: &Method, path: &str) -> bool {
    upgrades::is_ours(path)
        || savings::is_ours(path)
        || path == "/api/v1/alerts"
        || path.starts_with("/api/v1/alerts/")
        || path == "/api/v1/history"
        || path == "/api/v1/agents"
        || path == "/api/v1/patterns"
        || path == "/api/v1/log-types"
        || path.starts_with(PRICES_PATH)
        || (method == Method::DELETE && path == "/api/v1/workers")
}

#[derive(Debug, Deserialize)]
struct MuteRequest {
    id: String,
    /// `0` = speak again.
    minutes: u64,
}

/// Why a request was not done.
pub(super) enum Refusal {
    Auth(AuthError),
    Said(String),
}

impl From<String> for Refusal {
    fn from(said: String) -> Self {
        Self::Said(said)
    }
}

impl From<AuthError> for Refusal {
    fn from(e: AuthError) -> Self {
        Self::Auth(e)
    }
}

/// Alerts, their channels, the charts, the list of machines and their upgrades.
pub(super) async fn handle(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
) -> Response<ControlBody> {
    let answered = if upgrades::is_ours(req.uri().path()) {
        upgrades::answer(req, fleet, peer_cert).await
    } else {
        let body = if req.uri().path().starts_with(PRICES_PATH) {
            prices::answer(req, fleet, peer_cert).await
        } else if savings::is_ours(req.uri().path()) {
            savings::answer(req, fleet, peer_cert).await
        } else {
            answer(req, fleet, peer_cert).await
        };
        body.map(|body| body.map(|body| json_resp(StatusCode::OK, body)))
    };
    match answered {
        Ok(Some(answer)) => answer,
        Ok(None) => json_resp(StatusCode::NOT_FOUND, json_error("not found")),
        Err(Refusal::Auth(e)) => auth_err_resp(&e),
        Err(Refusal::Said(msg)) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
    }
}

async fn answer(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
) -> Result<Option<String>, Refusal> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let asked = parse_query_params(req.uri().query());
    let id = asked.get("id").map_or("", String::as_str);
    let headers = req.headers().clone();
    let may = |action, group: Option<&str>| {
        fleet
            .auth
            .authorize_with_peer_cert(&headers, peer_cert, action, group)
    };
    let done = Ok(Some("{\"ok\":true}".to_owned()));
    match (method.as_str(), path.trim_start_matches("/api/v1/")) {
        ("GET", "alerts") => {
            let who = may(Action::Read, None)?;
            let past = asked.contains_key("past");
            Ok(Some(fleet.alerts.json(&who, past).to_string()))
        }
        ("POST", "alerts/evaluate") => {
            let who = may(Action::Operate, None)?;
            let open = format!("open={}", fleet.evaluate_alerts().await);
            fleet
                .audit
                .record(&who, "alerts.evaluate", "fleet", "ok", &open);
            Ok(Some(fleet.alerts.json(&who, false).to_string()))
        }
        ("POST", "alerts/mute") => {
            may(Action::Operate, None)?;
            let body = read_body(req).await?;
            let mute: MuteRequest = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            let group = fleet.alerts.group_of(&mute.id);
            let group = group.ok_or_else(|| "this problem is not there any more".to_owned())?;
            let who = may(Action::Operate, Some(&group))?;
            fleet
                .alerts
                .mute(&mute.id, mute.minutes, &who.subject, now_ms())?;
            let detail = format!("minutes={}", mute.minutes);
            fleet
                .audit
                .record(&who, "alerts.mute", &mute.id, "ok", &detail);
            fleet.share_alerts().await;
            done
        }
        ("GET", "alerts/channels") => {
            may(Action::Read, None)?;
            Ok(Some(fleet.alerts.channels_json().to_string()))
        }
        ("POST", "alerts/channels") => {
            let who = may(Action::Admin, None)?;
            let name = fleet.alerts.set_channel(&read_body(req).await?)?;
            fleet
                .audit
                .record(&who, "alerts.channel.save", &name, "ok", "");
            fleet.share_alerts().await;
            done
        }
        ("DELETE", "alerts/channels") => {
            let who = may(Action::Admin, None)?;
            let name = fleet.alerts.remove_channel(id)?;
            fleet
                .audit
                .record(&who, "alerts.channel.remove", &name, "ok", "");
            fleet.share_alerts().await;
            done
        }
        ("POST", "alerts/channels/test") => {
            let who = may(Action::Admin, None)?;
            let sent = fleet.alerts.try_out(&read_body(req).await?, now_ms()).await;
            let detail = sent.as_ref().err().map_or("ok", String::as_str);
            fleet
                .audit
                .record(&who, "alerts.channel.test", "channel", "ok", detail);
            sent?;
            done
        }
        ("GET", "history") => Ok(Some(fleet.chart(&may(Action::Read, None)?, &asked)?)),
        ("GET", "agents") => Ok(Some(fleet.agents(&may(Action::Read, None)?, &asked)?)),
        ("GET", what @ ("patterns" | "log-types")) => {
            let who = may(Action::Read, None)?;
            let group = asked.get("group").map_or("", String::as_str);
            Ok(Some(if what == "patterns" {
                patterns_json(&fleet.reported(&who, group, |hb| hb.patterns.clone()))
            } else {
                log_types_json(&fleet.reported(&who, group, |hb| hb.log_types.clone()))
            }))
        }
        ("DELETE", "workers") => {
            let group = fleet.group_of(id);
            let who = may(Action::Edit, Some(group.as_deref().unwrap_or_default()))?;
            let group = fleet.forget_machine(id, now_ms()).await?;
            fleet.audit.record(&who, "machine.remove", id, "ok", &group);
            done
        }
        _ => {
            may(Action::Read, None)?;
            Ok(None)
        }
    }
}

pub(super) async fn read_body(req: Request<Incoming>) -> Result<bytes::Bytes, String> {
    read_body_bounded(req.into_body(), MAX_API_BODY_BYTES)
        .await
        .map_err(|()| "the request is too large".to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::agents::{AgentUse, AgentsReport, Called, Counts, Who};
    use crate::enterprise::fleet::LeaderConfig;
    use crate::enterprise::ha::LeaderHaConfig;

    fn report(id: &str, dest: WorkerDestSnapshot) -> WorkerHeartbeat {
        WorkerHeartbeat {
            worker_id: id.to_owned(),
            group: "web".to_owned(),
            destinations: vec![WorkerDestSnapshot {
                name: "splunk".to_owned(),
                ..dest
            }],
            ..WorkerHeartbeat::default()
        }
    }

    #[test]
    fn counts_what_was_refused_lately() {
        let refused = |refused| {
            let dest = WorkerDestSnapshot {
                refused,
                ..WorkerDestSnapshot::default()
            };
            report("web-1", dest)
        };
        // What happened before the first report is old news.
        let mut trouble = Trouble::default().after(&refused(7), &mut refused(7), MINUTE_MS);
        assert_eq!(trouble, Trouble::default());
        trouble = trouble.after(&refused(7), &mut refused(9), 2 * MINUTE_MS);
        trouble = trouble.after(&refused(9), &mut refused(12), 3 * MINUTE_MS);
        let rise = trouble.refused["splunk"];
        assert_eq!((rise.count, rise.since_ms), (5, 2 * MINUTE_MS));
        // The machine started again, and then nothing more happened.
        trouble = trouble.after(&refused(12), &mut refused(1), 4 * MINUTE_MS);
        assert_eq!(trouble.refused["splunk"].count, 6);
        trouble = trouble.after(&refused(1), &mut refused(1), 10 * MINUTE_MS);
        assert_eq!(trouble, Trouble::default());
    }

    #[test]
    fn older_machines_do_not_say_what_is_wrong() {
        let old = |events_sent, failures| {
            let dest = WorkerDestSnapshot {
                events_sent,
                failures,
                ..WorkerDestSnapshot::default()
            };
            WorkerHeartbeat {
                is_old: true,
                ..report("web-1", dest)
            }
        };
        let mut trouble = Trouble::default();
        let mut failing = |before: &WorkerHeartbeat, now: &WorkerHeartbeat, now_ms| {
            let mut now = now.clone();
            trouble = trouble.after(before, &mut now, now_ms);
            now.destinations[0].failing_ms
        };
        assert_eq!(failing(&old(5, 0), &old(9, 1), 1_000), 0);
        assert_eq!(failing(&old(9, 1), &old(9, 2), 2_000), 1);
        assert_eq!(failing(&old(9, 2), &old(9, 2), 9_000), 7_000);
        assert_eq!(failing(&old(9, 2), &old(10, 3), 10_000), 0);
    }

    #[tokio::test]
    async fn an_agent_that_repeats_the_same_call_is_a_problem() {
        let with = |loops| {
            let used = |service: &str, loops| AgentUse {
                who: Who {
                    service: service.to_owned(),
                    called: Called::Tool,
                    name: "search".to_owned(),
                },
                counts: Counts {
                    loops,
                    ..Counts::default()
                },
            };
            let report = report("web-1", WorkerDestSnapshot::default());
            WorkerHeartbeat {
                agents: Some(AgentsReport {
                    on: true,
                    uses: vec![used("bot", loops), used("other", 3)],
                    ..AgentsReport::default()
                }),
                ..report
            }
        };
        let mut cfg = LeaderConfig::default();
        cfg.alerts.alert_after_ms = 0;
        let fleet = FleetManager::open(&cfg).unwrap();
        // Loops from before the first report are old news.
        for (loops, problems) in [(2, 0), (2, 0), (3, 1)] {
            fleet.record_heartbeat(with(loops));
            assert_eq!(fleet.evaluate_alerts().await, problems);
        }
        let alerts = fleet.alerts.json(&Principal::local_admin(), false);
        let alerts = alerts.to_string();
        for known in [
            "bot repeats the same call",
            "It called search again and again",
        ] {
            assert!(alerts.contains(known), "{known}: {alerts}");
        }
        assert!(!alerts.contains("other"), "{alerts}");
    }

    #[tokio::test]
    async fn the_next_leader_knows_the_same() {
        let dir = std::env::temp_dir().join(format!("hallow-next-{}", unix_now_ns()));
        let open = |name: &str| {
            let cfg = LeaderConfig {
                ha: LeaderHaConfig {
                    enabled: true,
                    store_uri: format!("file://{}", dir.join("shared").display()),
                    node_id: name.to_owned(),
                    ..LeaderHaConfig::default()
                },
                ..LeaderConfig::default()
            };
            let mut cfg = cfg;
            cfg.alerts.alert_after_ms = 0;
            FleetManager::open(&cfg).unwrap()
        };
        std::fs::create_dir_all(dir.join("shared")).unwrap();
        let first = open("first");
        first.ha.as_ref().unwrap().step_election().await;
        let dest = |failing_ms| WorkerDestSnapshot {
            failing_ms,
            ..WorkerDestSnapshot::default()
        };
        first.record_heartbeat(report("web-1", dest(0)));
        first.record_heartbeat(report("web-1", dest(5_000)));
        assert_eq!(first.evaluate_alerts().await, 1);
        first.keep_health().await;

        let second = open("second");
        // It is not the active one, so it does not judge.
        assert_eq!(second.evaluate_alerts().await, 0);
        second.health_from_ha().await.unwrap();
        assert_eq!(second.group_of("web-1").as_deref(), Some("web"));
        assert_eq!(second.alerts.count(None), 1);

        // What is damaged is kept aside, and does not take the rest away.
        let shared = first.ha.as_ref().unwrap();
        for name in [ALERTS_FILE, "saved_queries.json", "cold_alerts.json"] {
            shared.save_state(name, "[{".to_owned()).await.unwrap();
        }
        second.reload_from_ha().await.unwrap();
        assert_eq!(second.alerts.count(None), 1);
        let mut kept = Vec::new();
        for at in std::fs::read_dir(dir.join("shared/state/damaged")).unwrap() {
            let files = std::fs::read_dir(at.unwrap().path()).unwrap();
            kept.extend(files.map(|file| file.unwrap().file_name()));
        }
        kept.sort();
        assert_eq!(
            kept,
            [ALERTS_FILE, "cold_alerts.json", "saved_queries.json"]
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
