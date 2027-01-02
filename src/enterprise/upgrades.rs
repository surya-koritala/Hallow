// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Machines change to the version of the leader: one of a group first, then a quarter at a time.
//! It stops by itself when one of them does not work with it.

use crate::VERSION;
use crate::config::LogLevel;
use crate::control::api::json_resp;
use crate::control::secrets::save_private;
use crate::control::upgrade::{SIGNATURE_FILE, archive_file, check_signature, is_newer};
use crate::control::{ControlBody, parse_query_params};
use crate::enterprise::alerts::{Found, Problem};
use crate::enterprise::auth::{Action, Principal};
use crate::enterprise::fleet::{FleetInner, FleetManager, WorkerRecord};
use crate::enterprise::health::{Refusal, read_body as read_request};
use crate::obslog::log_event;
use crate::sources::unix_now_ns;
use crate::tls::{HallowHttpClient, read_body};
use bytes::Bytes;
use http::header::{LOCATION, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub(super) const UPGRADES_FILE: &str = "upgrades.json";
/// The first machine has to work for this long before others follow.
const FIRST_MS: u64 = 60_000;
/// A machine goes back by itself after five minutes, so after this one it will not come back.
const LOST_MS: u64 = 10 * 60_000;
/// One in so many machines of a group changes at the same time.
const ONE_IN: usize = 4;
const MAX_RELEASE_BYTES: usize = 256 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const ANSWER: Duration = Duration::from_secs(30);
const DOWNLOAD: Duration = Duration::from_mins(10);

/// `[upgrades]`: where the leader gets the releases for its machines.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpgradesConfig {
    /// Folder with a folder for each version, such as a copy of the releases in your own network.
    pub source: String,
}

impl Default for UpgradesConfig {
    fn default() -> Self {
        Self {
            source: "https://github.com/surya-koritala/Hallow/releases/download".to_owned(),
        }
    }
}

/// The upgrade of a group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Rollout {
    version: String,
    by: String,
    started_ms: u64,
    /// When the first machine that was told came back with the new version.
    first_done_ms: u64,
    stopped_ms: u64,
    /// Why it stopped, or who stopped it.
    why: String,
    /// The machine that did not work.
    machine: String,
    /// Machines whose destinations failed before it started.
    failed_before: BTreeSet<String>,
}

impl Rollout {
    fn goes_on(&self) -> bool {
        self.stopped_ms == 0 && self.version == VERSION
    }

    fn stop(&mut self, now_ms: u64, machine: &str, why: String) {
        log_event(
            LogLevel::Error,
            "upgrade_stopped",
            &[("machine", machine), ("error", &why)],
        );
        self.stopped_ms = now_ms.max(1);
        self.why = why;
        machine.clone_into(&mut self.machine);
    }
}

/// Where a machine is with the version of the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stand {
    Done,
    Busy,
    Waiting,
    /// It cannot change by itself, and why.
    Blocked(String),
    Failed(String),
}

impl Stand {
    fn of(record: &WorkerRecord, since_ms: u64) -> Self {
        let (version, report) = (&record.hb.hallow_version, &record.hb.upgrade);
        let failed_ms = (record.last_seen_ns / 1_000_000).saturating_sub(report.failed_ago_ms);
        if !report.to.is_empty() {
            Self::Busy
        } else if !is_newer(VERSION, version) {
            Self::Done
        } else if record.hb.is_old {
            Self::Blocked(format!(
                "v{version} cannot do this yet. Install v{VERSION} there once."
            ))
        } else if !report.blocked.is_empty() {
            Self::Blocked(report.blocked.clone())
        } else if report.failed == VERSION && failed_ms >= since_ms {
            Self::Failed(report.why.clone())
        } else {
            Self::Waiting
        }
    }

    fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Done => ("done", ""),
            Self::Busy => ("busy", ""),
            Self::Waiting => ("waiting", ""),
            Self::Blocked(why) => ("blocked", why),
            Self::Failed(why) => ("failed", why),
        }
    }
}

type Check = fn(&[u8], &[u8], &str) -> Result<(), String>;

/// The releases for the machines, and the upgrades of the groups.
#[derive(Debug)]
pub(super) struct Upgrades {
    dir: Option<PathBuf>,
    source: String,
    client: HallowHttpClient,
    check: Check,
    rollouts: Mutex<BTreeMap<String, Rollout>>,
    changed: AtomicBool,
    /// By platform: the archive and the signature.
    releases: tokio::sync::Mutex<BTreeMap<String, (Bytes, Bytes)>>,
}

fn now_ms() -> u64 {
    unix_now_ns() / 1_000_000
}

/// Get a file. An error says only why.
pub(super) async fn download(
    client: &HallowHttpClient,
    from: &str,
    max_bytes: usize,
) -> Result<Bytes, String> {
    let mut url = from.to_owned();
    for _ in 0..MAX_REDIRECTS {
        let request = Request::get(&url)
            .header(USER_AGENT, "hallow")
            .body(Full::default())
            .map_err(|e| e.to_string())?;
        let answer = tokio::time::timeout(ANSWER, client.request(request))
            .await
            .map_err(|_| "no answer")?
            .map_err(|e| e.to_string())?;
        let status = answer.status();
        if status.is_success() {
            return read_body(answer, max_bytes, DOWNLOAD)
                .await
                .ok_or_else(|| "the connection broke or it is too large".to_owned());
        }
        let next = answer.headers().get(LOCATION);
        match next.and_then(|to| to.to_str().ok()) {
            Some(to) if status.is_redirection() => {
                if from.starts_with("https://") && !to.starts_with("https://") {
                    return Err("it leads to an address without https".to_owned());
                }
                to.clone_into(&mut url);
            }
            _ => return Err(format!("it answered {status}")),
        }
    }
    Err("it leads from one address to another".to_owned())
}

impl Upgrades {
    pub(super) fn open(
        dir: Option<&Path>,
        cfg: &UpgradesConfig,
        client: HallowHttpClient,
    ) -> Result<Self, String> {
        let rollouts = match dir.map(|dir| std::fs::read(dir.join(UPGRADES_FILE))) {
            Some(Ok(raw)) => {
                serde_json::from_slice(&raw).map_err(|e| format!("{UPGRADES_FILE}: {e}"))?
            }
            _ => BTreeMap::new(),
        };
        Ok(Self {
            dir: dir.map(|dir| dir.join("releases").join(format!("v{VERSION}"))),
            source: cfg.source.trim_end_matches('/').to_owned(),
            client,
            check: check_signature,
            rollouts: Mutex::new(rollouts),
            changed: AtomicBool::default(),
            releases: tokio::sync::Mutex::default(),
        })
    }

    fn rollouts(&self) -> MutexGuard<'_, BTreeMap<String, Rollout>> {
        self.rollouts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The archive for a platform and its signature.
    async fn release(&self, platform: &str) -> Result<(Bytes, Bytes), String> {
        // (kept locked, so that many machines at once lead to one download)
        let mut releases = self.releases.lock().await;
        if let Some(release) = releases.get(platform) {
            return Ok(release.clone());
        }
        let archive_name = archive_file(platform);
        let archive = self.file(&archive_name).await?;
        let signature = self.file(SIGNATURE_FILE).await?;
        let (check, files) = (self.check, (archive.clone(), signature.clone()));
        tokio::task::spawn_blocking(move || check(&files.0, &files.1, VERSION))
            .await
            .map_err(|e| e.to_string())??;
        if let Some(ref dir) = self.dir {
            for (name, content) in [
                (archive_name.as_str(), &archive),
                (SIGNATURE_FILE, &signature),
            ] {
                let path = dir.join(name);
                if !path.exists() {
                    std::fs::create_dir_all(dir)
                        .map_err(|e| format!("{} is not writable: {e}", dir.display()))?;
                    save_private(&path, content)?;
                }
            }
        }
        let release = (archive, signature);
        releases.insert(platform.to_owned(), release.clone());
        Ok(release)
    }

    /// A file of the release, from the data folder or from the source.
    async fn file(&self, name: &str) -> Result<Bytes, String> {
        if let Some(ref dir) = self.dir
            && let Ok(content) = std::fs::read(dir.join(name))
        {
            return Ok(content.into());
        }
        let first = format!("{}/v{VERSION}/{name}", self.source);
        let failed = |why: String| {
            let or = self.dir.as_ref().map_or_else(String::new, |dir| {
                format!(". Without internet, put the file into {}", dir.display())
            });
            format!("{first} did not come: {why}{or}")
        };
        download(&self.client, &first, MAX_RELEASE_BYTES)
            .await
            .map_err(failed)
    }

    /// The version that the machine `id` has to change to now, or nothing. `was_busy` tells
    /// whether it was changing in its last report.
    pub(super) fn next_for(
        &self,
        fleet: &mut FleetInner,
        id: &str,
        was_busy: bool,
        now_ms: u64,
    ) -> String {
        let nothing = String::new();
        let Some(me) = fleet.workers.get(id) else {
            return nothing;
        };
        let group = me.hb.group.clone();
        let mut rollouts = self.rollouts();
        let Some(rollout) = rollouts.get_mut(&group).filter(|r| r.goes_on()) else {
            return nothing;
        };
        match Stand::of(me, rollout.started_ms) {
            Stand::Done if was_busy && rollout.first_done_ms == 0 => {
                rollout.first_done_ms = now_ms;
                self.changed.store(true, Ordering::Relaxed);
            }
            Stand::Failed(why) => {
                rollout.stop(now_ms, id, why);
                self.changed.store(true, Ordering::Relaxed);
            }
            Stand::Waiting => {
                let peers = || fleet.workers.values().filter(|w| w.hb.group == group);
                if let Some((machine, why)) = broken_since(rollout, me, peers()) {
                    rollout.stop(now_ms, &machine, why);
                    self.changed.store(true, Ordering::Relaxed);
                    return nothing;
                }
                let stands = peers().map(|w| Stand::of(w, rollout.started_ms));
                let (mut able, mut busy) = (0, 0);
                for stand in stands {
                    able += usize::from(!matches!(stand, Stand::Blocked(_)));
                    busy += usize::from(stand == Stand::Busy);
                }
                let at_once = match rollout.first_done_ms {
                    0 => 1,
                    first if now_ms.saturating_sub(first) < FIRST_MS => 0,
                    _ => able.div_ceil(ONE_IN),
                };
                if busy < at_once
                    && let Some(me) = fleet.workers.get_mut(id)
                {
                    VERSION.clone_into(&mut me.hb.upgrade.to);
                    return VERSION.to_owned();
                }
            }
            _ => {}
        }
        nothing
    }

    /// Stop upgrades with a machine that never came back, and tell what stopped.
    pub(super) fn watch(&self, fleet: &FleetInner, now_ms: u64, found: &mut Vec<Found>) {
        for (group, rollout) in &mut *self.rollouts() {
            let lost = fleet.workers.values().find(|w| {
                let silent = now_ms.saturating_sub(w.last_seen_ns / 1_000_000);
                w.hb.group == *group
                    && silent > LOST_MS
                    && Stand::of(w, rollout.started_ms) == Stand::Busy
            });
            if rollout.goes_on()
                && let Some(lost) = lost
            {
                let why = "It did not come back".to_owned();
                rollout.stop(now_ms, &lost.hb.worker_id, why);
                self.changed.store(true, Ordering::Relaxed);
            }
            if rollout.stopped_ms > 0 && !rollout.machine.is_empty() {
                found.push(Found {
                    problem: Problem::Upgrade,
                    group: group.clone(),
                    about: String::new(),
                    machine: rollout.machine.clone(),
                    since_ms: rollout.stopped_ms,
                    why: rollout.why.clone(),
                    count: 0,
                });
            }
        }
    }

    /// Where a machine is, and why, for the list of machines.
    pub(super) fn stand(&self, record: &WorkerRecord) -> Value {
        let since = self.rollouts().get(&record.hb.group).map(|r| r.started_ms);
        let stand = Stand::of(record, since.unwrap_or_default());
        let (state, why) = stand.parts();
        json!({"state": state, "why": why})
    }

    pub(super) fn take_over(&self, raw: &str) -> Result<(), String> {
        *self.rollouts() = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// A machine with the new version and one of its destinations that fails only there.
fn broken_since<'a>(
    rollout: &Rollout,
    me: &WorkerRecord,
    mut peers: impl Iterator<Item = &'a WorkerRecord>,
) -> Option<(String, String)> {
    let works_here = |name: &str| {
        let mine = me.hb.destinations.iter().find(|dest| dest.name == name);
        mine.is_some_and(|dest| dest.failing_ms == 0)
    };
    peers.find_map(|peer| {
        let hb = &peer.hb;
        if Stand::of(peer, rollout.started_ms) != Stand::Done
            || rollout.failed_before.contains(&hb.worker_id)
        {
            return None;
        }
        let mut dests = hb.destinations.iter();
        let bad = dests.find(|dest| dest.failing_ms > 0 && works_here(&dest.name))?;
        let why = format!(
            "Nothing gets through to {} there since the upgrade: {}",
            bad.name, bad.problem
        );
        Some((hb.worker_id.clone(), why))
    })
}

impl FleetManager {
    /// Begin to change the machines of a group to the version of this leader.
    pub(super) async fn start_upgrade(&self, group: &str, who: &Principal) -> Result<(), String> {
        let now = now_ms();
        let (mut platforms, mut failed_before) = (BTreeSet::new(), BTreeSet::new());
        if let Ok(fleet) = self.inner.read() {
            for record in fleet.workers.values().filter(|w| w.hb.group == group) {
                let hb = &record.hb;
                if Stand::of(record, now) == Stand::Waiting {
                    platforms.insert(hb.upgrade.platform.clone());
                }
                if hb.destinations.iter().any(|dest| dest.failing_ms > 0) {
                    failed_before.insert(hb.worker_id.clone());
                }
            }
        }
        if platforms.is_empty() {
            return Err(format!(
                "no machine of {group} can change to v{VERSION} now"
            ));
        }
        for platform in platforms {
            self.upgrades.release(&platform).await?;
        }
        let rollout = Rollout {
            version: VERSION.to_owned(),
            by: who.subject.clone(),
            started_ms: now,
            failed_before,
            ..Rollout::default()
        };
        self.upgrades.rollouts().insert(group.to_owned(), rollout);
        self.save_upgrades().await
    }

    /// Let the machines that did not change yet stay as they are.
    pub(super) async fn stop_upgrade(&self, group: &str, who: &Principal) -> Result<(), String> {
        {
            let mut rollouts = self.upgrades.rollouts();
            let rollout = rollouts.get_mut(group);
            let rollout = rollout.ok_or_else(|| format!("there is no upgrade of {group}"))?;
            rollout.stopped_ms = now_ms();
            rollout.why = format!("{} stopped it", who.subject);
            rollout.machine.clear();
        }
        self.save_upgrades().await
    }

    async fn save_upgrades(&self) -> Result<(), String> {
        let json = serde_json::to_string(&*self.upgrades.rollouts()).map_err(|e| e.to_string())?;
        if let Some(ref dir) = self.data_dir {
            save_private(&dir.join(UPGRADES_FILE), json.as_bytes())?;
        }
        match self.ha {
            Some(ref ha) => ha.save_state(UPGRADES_FILE, json).await,
            None => Ok(()),
        }
    }

    /// Save what happened by itself.
    pub(super) async fn keep_upgrades(&self) {
        if self.upgrades.changed.swap(false, Ordering::Relaxed)
            && let Err(error) = self.save_upgrades().await
        {
            log_event(LogLevel::Warn, "upgrades_not_saved", &[("error", &error)]);
        }
    }

    /// A file of the release for a machine.
    pub(super) async fn release_file(&self, path: &str) -> Result<Option<Bytes>, String> {
        let known = |platform: &&str| path == format!("{VERSION}/{}", archive_file(platform));
        let platforms = ["linux-amd64", "linux-arm64", "darwin-arm64"];
        if let Some(platform) = platforms.iter().copied().find(|p| known(p)) {
            return Ok(Some(self.upgrades.release(platform).await?.0));
        }
        if path == format!("{VERSION}/{SIGNATURE_FILE}") {
            return Ok(Some(self.upgrades.file(SIGNATURE_FILE).await?));
        }
        Ok(None)
    }

    /// The upgrades of all groups that `who` sees.
    pub(super) fn upgrades_json(&self, who: &Principal) -> Value {
        let rollouts = self.upgrades.rollouts().clone();
        let mut groups: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
        let Ok(fleet) = self.inner.read() else {
            return json!({"version": VERSION, "groups": []});
        };
        for record in fleet.workers.values().filter(|w| who.sees(&w.hb.group)) {
            let since = rollouts.get(&record.hb.group).map(|r| r.started_ms);
            let stand = Stand::of(record, since.unwrap_or_default());
            let counts = groups.entry(&record.hb.group).or_default();
            *counts.entry(stand.parts().0).or_default() += 1;
        }
        let groups = groups.into_iter().map(|(group, counts)| {
            let count = |stand: &str| counts.get(stand).copied().unwrap_or_default();
            let rollout = rollouts.get(group).filter(|r| r.version == VERSION);
            let left = count("waiting") + count("busy");
            let state = match rollout {
                _ if left + count("failed") == 0 => "done",
                None => "none",
                Some(rollout) if rollout.stopped_ms > 0 => "stopped",
                Some(_) => "running",
            };
            let rollout = rollout.cloned().unwrap_or_default();
            json!({
                "group": group,
                "state": state,
                "done": count("done"),
                "busy": count("busy"),
                "waiting": count("waiting"),
                "blocked": count("blocked"),
                "failed": count("failed"),
                "by": rollout.by,
                "started_ms": rollout.started_ms,
                "stopped_ms": rollout.stopped_ms,
                "machine": rollout.machine,
                "why": rollout.why,
            })
        });
        json!({"version": VERSION, "groups": groups.collect::<Vec<_>>()})
    }
}

/// Whether `path` is answered here.
pub(super) fn is_ours(path: &str) -> bool {
    path == "/api/v1/upgrades" || path.starts_with("/api/v1/releases/")
}

#[derive(Debug, Deserialize)]
struct Start {
    group: String,
}

/// The upgrades, and the releases for the machines.
pub(super) async fn answer(
    req: Request<Incoming>,
    fleet: &FleetManager,
    peer_cert: Option<&[u8]>,
) -> Result<Option<Response<ControlBody>>, Refusal> {
    let headers: HeaderMap = req.headers().clone();
    let may = |action, group: Option<&str>| {
        let auth = &fleet.auth;
        auth.authorize_with_peer_cert(&headers, peer_cert, action, group)
    };
    if let Some(file) = req.uri().path().strip_prefix("/api/v1/releases/") {
        may(Action::Work, None)?;
        let content = fleet.release_file(file).await?;
        return Ok(content.map(|content| Response::new(ControlBody::full(content))));
    }
    let who = match *req.method() {
        Method::GET => may(Action::Read, None)?,
        Method::POST => {
            let start: Start =
                serde_json::from_slice(&read_request(req).await?).map_err(|e| e.to_string())?;
            let who = may(Action::Edit, Some(&start.group))?;
            let started = fleet.start_upgrade(&start.group, &who).await;
            let (result, detail) = match started {
                Ok(()) => ("ok", format!("v{VERSION}")),
                Err(ref why) => ("failed", why.clone()),
            };
            fleet
                .audit
                .record(&who, "upgrade.start", &start.group, result, &detail);
            started?;
            who
        }
        Method::DELETE => {
            let asked = parse_query_params(req.uri().query());
            let group = asked.get("group").map_or("", String::as_str);
            let who = may(Action::Operate, Some(group))?;
            fleet.stop_upgrade(group, &who).await?;
            fleet
                .audit
                .record(&who, "upgrade.stop", group, "ok", &format!("v{VERSION}"));
            who
        }
        _ => return Ok(None),
    };
    let upgrades = fleet.upgrades_json(&who).to_string();
    Ok(Some(json_resp(StatusCode::OK, upgrades)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::control::upgrade::UpgradeReport;
    use crate::control::worker::{WorkerDestSnapshot, WorkerHeartbeat};
    use crate::enterprise::auth::Role;
    use crate::enterprise::fleet::LeaderConfig;

    fn leader(name: &str) -> (PathBuf, FleetManager) {
        let dir = std::env::temp_dir().join(format!("hallow-{name}-{}", unix_now_ns()));
        let mut cfg = LeaderConfig {
            data_dir: Some(dir.clone()),
            ..LeaderConfig::default()
        };
        "http://127.0.0.1:1".clone_into(&mut cfg.upgrades.source);
        cfg.alerts.alert_after_ms = 0;
        let mut fleet = FleetManager::open(&cfg).unwrap();
        fleet.upgrades.check = |_, _, _| Ok(());
        (dir, fleet)
    }

    fn someone() -> Principal {
        Principal {
            subject: "eva".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "test".to_owned(),
        }
    }

    fn report(id: &str, version: &str) -> WorkerHeartbeat {
        WorkerHeartbeat {
            worker_id: id.to_owned(),
            group: "web".to_owned(),
            hallow_version: version.to_owned(),
            upgrade: UpgradeReport {
                platform: "linux-amd64".to_owned(),
                ..UpgradeReport::default()
            },
            destinations: vec![WorkerDestSnapshot {
                name: "splunk".to_owned(),
                ..WorkerDestSnapshot::default()
            }],
            ..WorkerHeartbeat::default()
        }
    }

    /// Four machines with an old version, and an upgrade that has begun.
    async fn begun(name: &str) -> (PathBuf, FleetManager) {
        let (dir, fleet) = leader(name);
        for id in ["web-1", "web-2", "web-3", "web-4"] {
            fleet.record_heartbeat(report(id, "0.0.1"));
        }
        let files = dir.join("releases").join(format!("v{VERSION}"));
        std::fs::create_dir_all(&files).unwrap();
        for name in ["hallow-linux-amd64.tar.gz", SIGNATURE_FILE] {
            std::fs::write(files.join(name), name).unwrap();
        }
        fleet.start_upgrade("web", &someone()).await.unwrap();
        (dir, fleet)
    }

    fn told(fleet: &FleetManager, id: &str) -> bool {
        !fleet
            .record_heartbeat(report(id, "0.0.1"))
            .upgrade_to
            .is_empty()
    }

    fn state(fleet: &FleetManager) -> Value {
        fleet.upgrades_json(&someone())["groups"][0].clone()
    }

    #[tokio::test]
    async fn one_machine_first_and_then_the_others() {
        let (dir, fleet) = begun("one-first").await;
        assert!(told(&fleet, "web-1"));
        assert!(!told(&fleet, "web-2"), "the first one is not back yet");
        fleet.record_heartbeat(report("web-1", VERSION));
        assert!(!told(&fleet, "web-2"), "it only just came back");
        let mut rollouts = fleet.upgrades.rollouts();
        rollouts.get_mut("web").unwrap().first_done_ms -= FIRST_MS;
        drop(rollouts);
        assert!(told(&fleet, "web-2"));
        assert!(!told(&fleet, "web-3"), "one of four at a time");
        fleet.record_heartbeat(report("web-2", VERSION));
        assert!(told(&fleet, "web-3"));
        let now = state(&fleet);
        assert_eq!(now["state"], "running");
        assert_eq!((&now["done"], &now["busy"]), (&json!(2), &json!(1)));
        for id in ["web-3", "web-4"] {
            fleet.record_heartbeat(report(id, VERSION));
        }
        assert_eq!(state(&fleet)["state"], "done");
        // A machine that was away follows by itself.
        assert!(told(&fleet, "web-5"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn it_stops_when_a_machine_fails() {
        let (dir, fleet) = begun("one-fails").await;
        assert!(told(&fleet, "web-1"));
        let mut failed = report("web-1", "0.0.1");
        VERSION.clone_into(&mut failed.upgrade.failed);
        "it does not start".clone_into(&mut failed.upgrade.why);
        fleet.record_heartbeat(failed.clone());
        assert!(!told(&fleet, "web-2"));
        let now = state(&fleet);
        assert_eq!(
            (&now["state"], &now["machine"]),
            (&json!("stopped"), &json!("web-1"))
        );
        assert_eq!(now["why"], "it does not start");
        assert_eq!(fleet.evaluate_alerts().await, 1);
        fleet.keep_upgrades().await;

        // Another try forgets what was before.
        failed.upgrade.failed_ago_ms = 5_000;
        fleet.start_upgrade("web", &someone()).await.unwrap();
        assert!(!fleet.record_heartbeat(failed).upgrade_to.is_empty());
        fleet.stop_upgrade("web", &someone()).await.unwrap();
        assert_eq!(state(&fleet)["why"], "eva stopped it");
        assert_eq!(fleet.evaluate_alerts().await, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn it_stops_when_a_destination_fails_with_the_new_version() {
        let (dir, fleet) = begun("dest-fails").await;
        assert!(told(&fleet, "web-1"));
        let mut broken = report("web-1", VERSION);
        for dest in &mut broken.destinations {
            dest.failing_ms = 9_000;
            "HTTP 400".clone_into(&mut dest.problem);
        }
        fleet.record_heartbeat(broken);
        assert!(!told(&fleet, "web-2"));
        let why = "Nothing gets through to splunk there since the upgrade: HTTP 400";
        assert_eq!(state(&fleet)["why"], why);
        // Someone looked at it and goes on.
        fleet.start_upgrade("web", &someone()).await.unwrap();
        assert!(told(&fleet, "web-2"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn what_was_broken_before_does_not_stop_it() {
        let (dir, fleet) = leader("broken-before");
        let broken = |id: &str, version: &str| {
            let mut report = report(id, version);
            report.destinations[0].failing_ms = 9_000;
            report
        };
        fleet.record_heartbeat(broken("web-1", "0.0.1"));
        fleet.record_heartbeat(report("web-2", "0.0.1"));
        let files = dir.join("releases").join(format!("v{VERSION}"));
        std::fs::create_dir_all(&files).unwrap();
        for name in ["hallow-linux-amd64.tar.gz", SIGNATURE_FILE] {
            std::fs::write(files.join(name), name).unwrap();
        }
        fleet.start_upgrade("web", &someone()).await.unwrap();
        let first = broken("web-1", "0.0.1");
        assert!(!fleet.record_heartbeat(first).upgrade_to.is_empty());
        fleet.record_heartbeat(broken("web-1", VERSION));
        assert!(!told(&fleet, "web-2"));
        assert_eq!(state(&fleet)["state"], "running");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn it_stops_when_a_machine_does_not_come_back() {
        let (dir, fleet) = begun("lost").await;
        assert!(told(&fleet, "web-1"));
        let later = now_ms() + LOST_MS + 1_000;
        let mut found = Vec::new();
        fleet
            .upgrades
            .watch(&fleet.inner.read().unwrap(), later, &mut found);
        assert_eq!(found.first().unwrap().machine, "web-1");
        assert_eq!(state(&fleet)["why"], "It did not come back");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn says_which_machines_cannot_change() {
        let (dir, fleet) = leader("blocked");
        let mut old = report("web-1", "0.28.3");
        old.is_old = true;
        fleet.record_heartbeat(old);
        let mut container = report("web-2", "0.0.1");
        "It runs in a container.".clone_into(&mut container.upgrade.blocked);
        fleet.record_heartbeat(container);
        assert_eq!(state(&fleet)["blocked"], 2);
        assert!(fleet.start_upgrade("web", &someone()).await.is_err());
        // Without the files and without internet there is a reason too.
        fleet.record_heartbeat(report("web-3", "0.0.1"));
        let error = fleet.start_upgrade("web", &someone()).await.unwrap_err();
        assert!(error.contains("put the file into"), "{error}");
        assert_eq!(state(&fleet)["state"], "none");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
