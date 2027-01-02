// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! What is wrong in the fleet, and who hears about it.
//!
//! It works as Prometheus Alertmanager does: a problem is told after it lasted for a while, one
//! message covers all machines that have it, it is told again after some hours, and once more when
//! it is fixed.

use crate::config::LogLevel;
use crate::control::secrets::save_private;
use crate::destinations::http_sinks::format_iso8601_utc_ms;
use crate::enterprise::auth::Principal;
use crate::obslog::log_event;
use crate::tls::HallowHttpClient;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use http_body_util::{BodyExt as _, Full, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Name of the file with alerts and channels, here and in the shared storage.
pub(super) const ALERTS_FILE: &str = "alerts.json";
/// Next to it: how the last message of each channel went.
const MESSAGES_FILE: &str = "alert_messages.json";
const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;
/// A problem has to stay away this long before it counts as fixed, or as long as it had to last
/// when that is shorter.
const FIXED_AFTER_MS: u64 = 30_000;
/// More machines with the same problem are told together, at most this often.
const UPDATE_AFTER_MS: u64 = 5 * MINUTE_MS;
const KEEP_PAST_MS: u64 = 30 * DAY_MS;
const MAX_PAST: usize = 1_000;
const MAX_CHANNELS: usize = 100;
/// Waits between the tries to deliver a message.
const TRY_AGAIN: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const PAGERDUTY: &str = "https://events.pagerduty.com/v2/enqueue";

/// What can be wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// Machines do not report.
    Machine,
    /// Nothing gets through to a destination.
    Destination,
    /// A destination refuses some logs.
    Refused,
    /// Logs were lost on the way to a destination.
    Lost,
    /// Machines did not take their new settings.
    Settings,
    /// An upgrade stopped, because it did not work on a machine.
    Upgrade,
    /// An agent calls a tool with the same input again and again.
    Loop,
}

impl Problem {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Destination => "destination",
            Self::Refused => "refused",
            Self::Lost => "lost",
            Self::Settings => "settings",
            Self::Upgrade => "upgrade",
            Self::Loop => "loop",
        }
    }

    const fn severity(self) -> &'static str {
        match self {
            Self::Machine | Self::Destination | Self::Lost => "critical",
            Self::Refused | Self::Settings | Self::Upgrade | Self::Loop => "warning",
        }
    }
}

/// One machine that has a problem now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub problem: Problem,
    pub group: String,
    /// The destination or agent, or nothing.
    pub about: String,
    pub machine: String,
    pub since_ms: u64,
    pub why: String,
    /// Logs and spans refused or lost.
    pub count: u64,
}

impl Found {
    fn id(&self) -> String {
        format!("{}/{}/{}", self.problem.as_str(), self.group, self.about)
    }
}

/// A problem with all machines that have it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    pub id: String,
    pub problem: Option<Problem>,
    pub group: String,
    pub about: String,
    /// Those that have it now, or that had it when it is over.
    pub machines: Vec<String>,
    ever: BTreeSet<String>,
    pub why: String,
    pub count: u64,
    pub since_ms: u64,
    /// When it was fixed. `0` while it is not.
    pub ended_ms: u64,
    /// It ended because the machine or destination was removed.
    pub removed: bool,
    /// Not seen any more since then.
    quiet_since_ms: u64,
    /// When people were told last, and about how many machines.
    told_ms: u64,
    told_machines: usize,
}

impl Alert {
    fn severity(&self) -> &'static str {
        self.problem.map_or("warning", Problem::severity)
    }

    fn who(&self) -> String {
        match self.machines.as_slice() {
            [one] => one.clone(),
            many => format!("{} machines of {}", many.len(), self.group),
        }
    }

    /// One line that says what is wrong, or that it is over.
    pub fn title(&self) -> String {
        let (who, about) = (self.who(), &self.about);
        let one = self.machines.len() == 1;
        if self.ended_ms > 0 {
            return match self.problem {
                _ if self.removed && about.is_empty() => format!("{who} removed from the list"),
                _ if self.removed => format!("{about} was removed"),
                Some(Problem::Machine) if one => format!("{who} reports again"),
                Some(Problem::Machine) => format!("{who} report again"),
                Some(Problem::Destination) => format!("{about} works again"),
                Some(Problem::Refused) => format!("{about} takes all logs again"),
                Some(Problem::Lost) => format!("No more logs for {about} get lost"),
                Some(Problem::Upgrade) => format!("The upgrade of {} goes on", self.group),
                Some(Problem::Loop) => format!("{about} no longer repeats the same call"),
                Some(Problem::Settings) | None => format!("{who} took the settings"),
            };
        }
        match self.problem {
            Some(Problem::Machine) if one => format!("{who} does not report"),
            Some(Problem::Machine) => format!("{who} do not report"),
            Some(Problem::Destination) => format!("Nothing gets through to {about}"),
            Some(Problem::Refused) => format!("{about} refuses some logs"),
            Some(Problem::Lost) => format!("Logs for {about} got lost"),
            Some(Problem::Upgrade) => format!("The upgrade stopped at {who}"),
            Some(Problem::Loop) => format!("{about} repeats the same call"),
            Some(Problem::Settings) | None => format!("{who} did not take the new settings"),
        }
    }

    /// The reason, how much, and where.
    pub fn detail(&self) -> String {
        const NAMED: usize = 5;
        let mut out = String::new();
        if self.count > 0 {
            let what = if self.count == 1 { "log" } else { "logs" };
            out = format!("{} {what} so far. ", self.count);
        }
        let mut why = self.why.trim_end_matches('.').chars();
        if let Some(first) = why.next() {
            out.extend(first.to_uppercase());
            out.push_str(why.as_str());
            out.push_str(". ");
        }
        // The title has the name of a machine already.
        if self.about.is_empty() && self.machines.len() == 1 {
            let _ = write!(out, "In group {}.", self.group);
            return out;
        }
        let named: Vec<&str> = self
            .machines
            .iter()
            .take(NAMED)
            .map(String::as_str)
            .collect();
        out.push_str("On ");
        out.push_str(&named.join(", "));
        if self.machines.len() > NAMED {
            let _ = write!(out, " and {} more", self.machines.len() - NAMED);
        }
        let _ = write!(out, " in group {}.", self.group);
        out
    }

    fn json(&self, muted: Option<&Mute>) -> Value {
        json!({
            "id": self.id,
            "problem": self.problem,
            "severity": self.severity(),
            "status": if self.ended_ms > 0 { "fixed" } else { "open" },
            "group": self.group,
            "destination": self.about,
            "machines": self.machines,
            "title": self.title(),
            "detail": self.detail(),
            "since_ms": self.since_ms,
            "ended_ms": self.ended_ms,
            "muted_until_ms": muted.map(|mute| mute.until_ms),
            "muted_by": muted.map(|mute| &mute.by),
            // Names of these from before v0.29.
            "key": self.id,
            "worker_id": self.machines.first(),
            "message": self.title(),
            "fired_ns": self.since_ms.saturating_mul(1_000_000),
        })
    }
}

/// Someone asked for silence about a problem.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mute {
    until_ms: u64,
    by: String,
}

/// The program that gets the messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelKind {
    Slack,
    Teams,
    PagerDuty,
    Alertmanager,
    #[default]
    Webhook,
}

/// Where messages go.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Channel {
    pub id: String,
    pub name: String,
    pub kind: ChannelKind,
    pub url: String,
    /// Routing key of `PagerDuty`, or a token to send along.
    pub key: String,
    /// Only problems of these groups. Empty = all.
    pub groups: Vec<String>,
    /// It is in the settings file, so the console cannot change it.
    #[serde(skip)]
    pub from_file: bool,
}

fn slack_message(alert: &Alert, title: &str, detail: &str, when: &str, link: &str) -> Value {
    let safe = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut below = format!("{when} · {}", alert.severity());
    if !link.is_empty() {
        below = format!("{below} · <{link}|Open Hallow>");
    }
    let main = format!("*{}*\n{}", safe(title), safe(detail));
    json!({
        "text": safe(title),
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": main}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": below}]},
        ],
    })
}

fn teams_message(fixed: bool, title: &str, detail: &str, when: &str, link: &str) -> Value {
    let color = if fixed { "Good" } else { "Attention" };
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium",
             "color": color, "wrap": true},
            {"type": "TextBlock", "text": detail, "wrap": true},
            {"type": "TextBlock", "text": when, "isSubtle": true, "wrap": true},
        ],
    });
    if let Some(card) = card.as_object_mut()
        && !link.is_empty()
    {
        let open = json!([{"type": "Action.OpenUrl", "title": "Open Hallow", "url": link}]);
        card.insert("actions".to_owned(), open);
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": card,
        }],
    })
}

impl Channel {
    fn wants(&self, alert: &Alert) -> bool {
        self.groups.is_empty() || self.groups.contains(&alert.group)
    }

    fn check(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > 100 {
            return Err("give it a name of at most 100 letters".to_owned());
        }
        if self.kind == ChannelKind::PagerDuty && self.key.is_empty() {
            return Err("PagerDuty needs the routing key of a service".to_owned());
        }
        let address: http::Uri = self.url.parse().map_err(|_| "this is not an address")?;
        if !matches!(address.scheme_str(), Some("http" | "https")) || address.host().is_none() {
            return Err("the address has to start with https:// or http://".to_owned());
        }
        Ok(())
    }

    /// The address without its secret part.
    fn shown_address(&self) -> String {
        self.url.parse::<http::Uri>().map_or_else(
            |_| String::new(),
            |url| {
                let port = url
                    .port()
                    .map_or_else(String::new, |port| format!(":{port}"));
                let (scheme, host) = (url.scheme_str(), url.host());
                format!("{}://{}{port}", scheme.unwrap_or(""), host.unwrap_or(""))
            },
        )
    }

    /// The request that tells this program about `alert`.
    fn message(&self, alert: &Alert, link: &str, repeat_ms: u64) -> (String, Value) {
        let fixed = alert.ended_ms > 0;
        let (title, detail) = (alert.title(), alert.detail());
        let time = |ms: u64| format_iso8601_utc_ms(ms.saturating_mul(1_000_000));
        let lasted = lasted(alert.ended_ms.saturating_sub(alert.since_ms));
        let when = if fixed {
            format!("Fixed after {lasted}")
        } else {
            format!(
                "Since {} UTC",
                time(alert.since_ms).get(11..16).unwrap_or_default()
            )
        };
        let mut url = self.url.clone();
        let body = match self.kind {
            ChannelKind::Slack => slack_message(alert, &title, &detail, &when, link),
            ChannelKind::Teams => teams_message(fixed, &title, &detail, &when, link),
            ChannelKind::PagerDuty => json!({
                "routing_key": self.key,
                "event_action": if fixed { "resolve" } else { "trigger" },
                "dedup_key": alert.id,
                "payload": {
                    "summary": title,
                    "source": alert.machines.first().map_or("hallow", String::as_str),
                    "severity": alert.severity(),
                    "component": alert.about,
                    "group": alert.group,
                    "timestamp": time(alert.since_ms),
                    "custom_details": {"detail": detail, "machines": alert.machines},
                },
                "links": if link.is_empty() { json!([]) } else {
                    json!([{"href": link, "text": "Open Hallow"}])
                },
            }),
            ChannelKind::Alertmanager => {
                url = format!("{}/api/v2/alerts", url.trim_end_matches('/'));
                // It counts as fixed there when nobody repeats it.
                let ends = if fixed {
                    alert.ended_ms
                } else {
                    let lasts_ms = match repeat_ms {
                        // (nobody repeats it, and it ends when it is fixed)
                        0 => 30 * 86_400_000,
                        repeat_ms => repeat_ms.saturating_mul(2),
                    };
                    alert.told_ms.saturating_add(lasts_ms)
                };
                json!([{
                    "labels": {
                        "alertname": format!("Hallow {}", alert.problem.map_or("test", Problem::as_str)),
                        "group": alert.group,
                        "destination": alert.about,
                        "severity": alert.severity(),
                    },
                    "annotations": {"summary": title, "description": detail},
                    "startsAt": time(alert.since_ms),
                    "endsAt": time(ends),
                    "generatorURL": link,
                }])
            }
            ChannelKind::Webhook => {
                let mut body = alert.json(None);
                if let Some(body) = body.as_object_mut() {
                    body.insert("link".to_owned(), link.into());
                }
                body
            }
        };
        (url, body)
    }

    /// Send it once.
    async fn send(&self, client: &HallowHttpClient, url: &str, body: &Value) -> Result<(), String> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(url)
            .header(CONTENT_TYPE, "application/json");
        if !self.key.is_empty() && self.kind != ChannelKind::PagerDuty {
            request = request.header(AUTHORIZATION, format!("Bearer {}", self.key));
        }
        let request = request
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|e| e.to_string())?;
        let answer = async {
            let answer = client
                .request(request)
                .await
                .map_err(|_| format!("{} does not answer", self.shown_address()))?;
            let status = answer.status();
            if status.is_success() {
                return Ok(());
            }
            let body = Limited::new(answer.into_body(), 4096).collect().await;
            let body = body
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let said: String = String::from_utf8_lossy(&body).chars().take(200).collect();
            Err(format!("it answered {status} {}", said.trim())
                .trim_end()
                .to_owned())
        };
        tokio::time::timeout(SEND_TIMEOUT, answer)
            .await
            .unwrap_or_else(|_| Err(format!("{} does not answer", self.shown_address())))
    }
}

fn lasted(ms: u64) -> String {
    let minutes = ms / MINUTE_MS;
    match minutes {
        0 => "less than a minute".to_owned(),
        1 => "1 minute".to_owned(),
        2..120 => format!("{minutes} minutes"),
        120..2_880 => format!("{} hours", minutes / 60),
        _ => format!("{} days", minutes / 1_440),
    }
}

/// When people hear about a problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// A problem has to last this long.
    pub after_ms: u64,
    /// It is told again after this. `0` = never.
    pub repeat_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    open: BTreeMap<String, Alert>,
    /// Newest first.
    past: VecDeque<Alert>,
    muted: BTreeMap<String, Mute>,
    channels: Vec<Channel>,
}

/// How the last message of a channel went.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Sent {
    ms: u64,
    error: String,
}

/// The last message of each channel, by its id.
#[derive(Debug, Default)]
struct Messages {
    path: Option<PathBuf>,
    last: Mutex<BTreeMap<String, Sent>>,
}

impl Messages {
    /// Go on with what is known in the file `path`.
    fn open(path: Option<PathBuf>) -> Self {
        let raw = path.as_ref().and_then(|path| std::fs::read(path).ok());
        let last = raw.and_then(|raw| serde_json::from_slice(&raw).ok());
        Self {
            path,
            last: Mutex::new(last.unwrap_or_default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Sent>> {
        self.last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note(&self, channel: &Channel, error: Option<String>) {
        if let Some(ref error) = error {
            let fields = [
                ("channel", channel.name.as_str()),
                ("error", error.as_str()),
            ];
            log_event(LogLevel::Warn, "alert_not_sent", &fields);
        }
        let sent = Sent {
            ms: crate::sources::unix_now_ns() / 1_000_000,
            error: error.unwrap_or_default(),
        };
        let mut last = self.lock();
        last.insert(channel.id.clone(), sent);
        self.save(&last);
    }

    /// Forget a channel that is gone.
    fn forget(&self, id: &str) {
        let mut last = self.lock();
        if last.remove(id).is_some() {
            self.save(&last);
        }
    }

    fn save(&self, last: &BTreeMap<String, Sent>) {
        let Some(ref path) = self.path else {
            return;
        };
        let raw = serde_json::to_vec(last).map_err(|e| e.to_string());
        if let Err(error) = raw.and_then(|raw| save_private(path, &raw)) {
            let error = ("error", error.as_str());
            log_event(LogLevel::Warn, "alerts_not_saved", &[error]);
        }
    }
}

/// All problems and channels.
#[derive(Debug)]
pub struct Alerts {
    path: Option<PathBuf>,
    saved: Mutex<Saved>,
    from_file: Vec<Channel>,
    timing: Timing,
    /// Address of the page with the alerts, or nothing.
    link: String,
    client: HallowHttpClient,
    sent: Arc<Messages>,
}

impl Alerts {
    /// # Errors
    /// Returns a message if the saved alerts cannot be read.
    pub fn open(
        path: Option<PathBuf>,
        from_file: Vec<Channel>,
        timing: Timing,
        public_url: &str,
        client: HallowHttpClient,
    ) -> Result<Self, String> {
        let raw = path.as_ref().and_then(|path| std::fs::read(path).ok());
        let saved = match (raw, &path) {
            (Some(raw), Some(path)) => serde_json::from_slice(&raw)
                .map_err(|e| format!("{} is damaged: {e}", path.display()))?,
            _ => Saved::default(),
        };
        let public_url = public_url.trim().trim_end_matches('/');
        let link = if public_url.is_empty() {
            String::new()
        } else {
            format!("{public_url}/#/alerts")
        };
        let sent = path.as_ref().map(|path| path.with_file_name(MESSAGES_FILE));
        Ok(Self {
            path,
            saved: Mutex::new(saved),
            from_file,
            timing,
            link,
            client,
            sent: Arc::new(Messages::open(sent)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Saved> {
        self.saved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn save(&self, saved: &Saved) -> Result<(), String> {
        let raw = serde_json::to_vec(saved).map_err(|e| e.to_string())?;
        self.path
            .as_ref()
            .map_or(Ok(()), |path| save_private(path, &raw))
    }

    /// Everything as text, for the other leaders.
    ///
    /// # Errors
    /// Returns a message if it cannot be written as text.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(&*self.lock()).map_err(|e| e.to_string())
    }

    /// Take over what another leader saved.
    ///
    /// # Errors
    /// Returns a message if `raw` is damaged or cannot be saved here.
    pub fn replace(&self, raw: &str) -> Result<(), String> {
        let new: Saved = serde_json::from_str(raw).map_err(|e| format!("damaged alerts: {e}"))?;
        self.save(&new)?;
        *self.lock() = new;
        Ok(())
    }

    /// Compare with what is wrong now. `exists` says whether what an alert is about is still there.
    /// Returns the messages to send, and whether something changed that has to be saved.
    pub fn update(
        &self,
        now_ms: u64,
        found: Vec<Found>,
        exists: impl Fn(&Alert) -> bool,
    ) -> (Vec<Alert>, bool) {
        let mut now_wrong: BTreeMap<String, Vec<Found>> = BTreeMap::new();
        for found in found {
            now_wrong.entry(found.id()).or_default().push(found);
        }
        let mut guard = self.lock();
        let saved = &mut *guard;
        let mut changed = false;
        let mut tell = Vec::new();

        for (id, found) in &now_wrong {
            let since_ms = found.iter().map(|f| f.since_ms).min().unwrap_or(now_ms);
            let is_open = saved.open.contains_key(id);
            if !is_open && now_ms.saturating_sub(since_ms) < self.timing.after_ms {
                continue;
            }
            changed |= !is_open;
            let alert = saved.open.entry(id.clone()).or_insert_with(|| Alert {
                id: id.clone(),
                problem: found.first().map(|f| f.problem),
                group: found.first().map(|f| f.group.clone()).unwrap_or_default(),
                about: found.first().map(|f| f.about.clone()).unwrap_or_default(),
                since_ms,
                ..Alert::default()
            });
            let machines: BTreeSet<&str> = found.iter().map(|f| f.machine.as_str()).collect();
            alert.machines = machines.into_iter().map(str::to_owned).collect();
            alert.ever.extend(alert.machines.iter().cloned());
            alert.count = found.iter().map(|f| f.count).sum::<u64>().max(alert.count);
            if let Some(reason) = found.iter().find(|f| !f.why.is_empty()) {
                alert.why.clone_from(&reason.why);
            }
            alert.quiet_since_ms = 0;
        }

        saved.muted.retain(|_, mute| mute.until_ms > now_ms);
        let fixed_after_ms = FIXED_AFTER_MS.min(self.timing.after_ms);
        let mut ended = Vec::new();
        for (id, alert) in &mut saved.open {
            let is_muted = saved.muted.contains_key(id);
            if now_wrong.contains_key(id) {
                let told_ago = now_ms.saturating_sub(alert.told_ms);
                let is_due = alert.told_ms == 0
                    || (self.timing.repeat_ms > 0 && told_ago >= self.timing.repeat_ms)
                    || (alert.machines.len() > alert.told_machines && told_ago >= UPDATE_AFTER_MS);
                if is_due && !is_muted {
                    alert.told_ms = now_ms;
                    alert.told_machines = alert.machines.len();
                    tell.push(alert.clone());
                    changed = true;
                }
                continue;
            }
            if alert.quiet_since_ms == 0 {
                alert.quiet_since_ms = now_ms;
            }
            if now_ms.saturating_sub(alert.quiet_since_ms) >= fixed_after_ms || !exists(alert) {
                alert.ended_ms = alert.quiet_since_ms;
                alert.removed = !exists(alert);
                alert.machines = alert.ever.iter().cloned().collect();
                if alert.told_ms > 0 && !is_muted {
                    tell.push(alert.clone());
                }
                ended.push(id.clone());
                changed = true;
            }
        }
        for id in ended {
            saved.past.extend(saved.open.remove(&id));
        }
        saved
            .past
            .make_contiguous()
            .sort_by_key(|alert| std::cmp::Reverse(alert.ended_ms));
        saved.past.truncate(MAX_PAST);
        while saved
            .past
            .back()
            .is_some_and(|old| old.ended_ms.saturating_add(KEEP_PAST_MS) < now_ms)
        {
            saved.past.pop_back();
        }
        if changed && let Err(error) = self.save(saved) {
            let error = ("error", error.as_str());
            log_event(LogLevel::Warn, "alerts_not_saved", &[error]);
        }
        (tell, changed)
    }

    /// Send these to everyone who wants them, in the background.
    pub fn tell(&self, alerts: Vec<Alert>) {
        let channels = self.channels();
        for alert in alerts {
            for channel in channels.iter().filter(|channel| channel.wants(&alert)) {
                let (url, body) = channel.message(&alert, &self.link, self.timing.repeat_ms);
                let (channel, client) = (channel.clone(), self.client.clone());
                let sent = Arc::clone(&self.sent);
                tokio::spawn(async move {
                    let mut result = channel.send(&client, &url, &body).await;
                    for wait in TRY_AGAIN {
                        if result.is_ok() {
                            break;
                        }
                        tokio::time::sleep(wait).await;
                        result = channel.send(&client, &url, &body).await;
                    }
                    sent.note(&channel, result.err());
                });
            }
        }
    }

    /// Send an example to a channel that is saved, or to one that is not saved yet.
    ///
    /// # Errors
    /// Returns what the other side said.
    pub async fn try_out(&self, raw: &[u8], now_ms: u64) -> Result<(), String> {
        let channel = self.filled_in(raw)?;
        let example = Alert {
            id: "test".to_owned(),
            problem: Some(Problem::Destination),
            group: "example".to_owned(),
            about: "an example destination".to_owned(),
            machines: vec!["example-1".to_owned()],
            why: "This is only a test".to_owned(),
            since_ms: now_ms,
            told_ms: now_ms,
            ..Alert::default()
        };
        let (url, body) = channel.message(&example, &self.link, 60_000);
        let mut result = channel.send(&self.client, &url, &body).await;
        // So that nobody gets woken up by it.
        if result.is_ok() && matches!(channel.kind, ChannelKind::PagerDuty) {
            let over = Alert {
                ended_ms: now_ms,
                ..example
            };
            let (url, body) = channel.message(&over, &self.link, 0);
            result = channel.send(&self.client, &url, &body).await;
        }
        if !channel.id.is_empty() {
            self.sent.note(&channel, result.clone().err());
        }
        result
    }

    /// Those of the settings file and those of the console.
    fn channels(&self) -> Vec<Channel> {
        let mut all = self.from_file.clone();
        all.extend(self.lock().channels.iter().cloned());
        all
    }

    /// A channel from the console. Secrets that are left out stay as they are.
    fn filled_in(&self, raw: &[u8]) -> Result<Channel, String> {
        let mut new: Channel = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        if !new.id.is_empty() {
            let all = self.channels();
            let old = all.into_iter().find(|old| old.id == new.id);
            let old = old.ok_or("there is no such channel any more")?;
            if new.name.is_empty() || old.from_file {
                new = old;
            } else {
                // The old secrets go only where they went before.
                if new.url.is_empty() && new.kind == old.kind {
                    new.url = old.url;
                    if new.key.is_empty() {
                        new.key = old.key;
                    }
                }
            }
        }
        if new.kind == ChannelKind::PagerDuty && new.url.is_empty() {
            PAGERDUTY.clone_into(&mut new.url);
        }
        for text in [&mut new.name, &mut new.url, &mut new.key] {
            *text = text.trim().to_owned();
        }
        new.check()?;
        Ok(new)
    }

    /// Add or change a channel. Returns its name.
    ///
    /// # Errors
    /// Returns a message if something is missing or it cannot be saved.
    pub fn set_channel(&self, raw: &[u8]) -> Result<String, String> {
        let mut new = self.filled_in(raw)?;
        if new.from_file {
            return Err("this one is in the settings file of the leader".to_owned());
        }
        let mut saved = self.lock();
        let name = new.name.clone();
        if let Some(old) = saved.channels.iter_mut().find(|old| old.id == new.id) {
            *old = new;
        } else {
            if saved.channels.len() >= MAX_CHANNELS {
                return Err(format!("there are {MAX_CHANNELS} already"));
            }
            new.id = crate::enterprise::accounts::random_id()?;
            saved.channels.push(new);
        }
        self.save(&saved)?;
        Ok(name)
    }

    /// Remove a channel. Returns its name.
    ///
    /// # Errors
    /// Returns a message if there is no such channel or it cannot be saved.
    pub fn remove_channel(&self, id: &str) -> Result<String, String> {
        let mut saved = self.lock();
        let at = saved.channels.iter().position(|channel| channel.id == id);
        let old = saved.channels.remove(at.ok_or("there is no such channel")?);
        self.save(&saved)?;
        self.sent.forget(id);
        Ok(old.name)
    }

    /// Channels for the console, without their secrets.
    pub fn channels_json(&self) -> Value {
        let sent = self.sent.lock().clone();
        let list = self.channels().into_iter().map(|channel| {
            let sent = sent.get(&channel.id).cloned().unwrap_or_default();
            json!({
                "id": channel.id,
                "name": channel.name,
                "kind": channel.kind,
                "address": channel.shown_address(),
                "groups": channel.groups,
                "from_file": channel.from_file,
                "sent_ms": sent.ms,
                "error": sent.error,
            })
        });
        json!({ "channels": list.collect::<Vec<_>>() })
    }

    /// Say nothing about a problem for some time. `0` minutes = speak again.
    ///
    /// # Errors
    /// Returns a message if there is no such problem or it cannot be saved.
    pub fn mute(&self, id: &str, minutes: u64, by: &str, now_ms: u64) -> Result<(), String> {
        let mut saved = self.lock();
        if minutes == 0 {
            saved.muted.remove(id);
        } else {
            let until_ms = now_ms.saturating_add(minutes.min(30 * 1_440) * MINUTE_MS);
            let mute = Mute {
                until_ms,
                by: by.to_owned(),
            };
            saved.muted.insert(id.to_owned(), mute);
        }
        self.save(&saved)
    }

    /// The group that an open problem is in.
    pub fn group_of(&self, id: &str) -> Option<String> {
        self.lock().open.get(id).map(|alert| alert.group.clone())
    }

    /// How many problems `who` may see. Everyone's without `who`.
    pub fn count(&self, who: Option<&Principal>) -> usize {
        let saved = self.lock();
        let seen = |alert: &&Alert| who.is_none_or(|who| who.sees(&alert.group));
        saved.open.values().filter(seen).count()
    }

    /// Open problems that `who` may see, and with `past` also those that are over.
    pub fn json(&self, who: &Principal, past: bool) -> Value {
        let saved = self.lock();
        let mut open: Vec<&Alert> = saved.open.values().filter(|a| who.sees(&a.group)).collect();
        open.sort_by_key(|alert| std::cmp::Reverse(alert.since_ms));
        let over = saved.past.iter().filter(|a| past && who.sees(&a.group));
        json!({
            "alerts": open
                .into_iter()
                .map(|alert| alert.json(saved.muted.get(&alert.id)))
                .collect::<Vec<_>>(),
            "past": over.map(|alert| alert.json(None)).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::config::ClientTlsConfig;
    use crate::tls::build_http_client;

    const START: u64 = 1_798_502_400_000;
    const HOUR: u64 = 60 * MINUTE_MS;

    fn alerts() -> Alerts {
        let timing = Timing {
            after_ms: MINUTE_MS,
            repeat_ms: 4 * HOUR,
        };
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        Alerts::open(
            None,
            Vec::new(),
            timing,
            "https://hallow.example.com/",
            client,
        )
        .unwrap()
    }

    fn down(machines: &[&str], since_ms: u64) -> Vec<Found> {
        let found = |machine: &&str| Found {
            problem: Problem::Destination,
            group: "web".to_owned(),
            about: "splunk".to_owned(),
            machine: (*machine).to_owned(),
            since_ms,
            why: "HTTP 503".to_owned(),
            count: 0,
        };
        machines.iter().map(found).collect()
    }

    fn titles(told: &[Alert]) -> Vec<String> {
        told.iter().map(Alert::title).collect()
    }

    #[test]
    fn tells_once_for_all_machines_and_again_when_it_is_fixed() {
        let alerts = alerts();
        let at = |seconds: u64, found| alerts.update(START + seconds * 1_000, found, |_| true).0;
        // Too short to tell anyone.
        assert!(at(10, down(&["web-1"], START)).is_empty());
        assert!(at(20, Vec::new()).is_empty());
        assert_eq!(alerts.count(None), 0);

        let told = at(100, down(&["web-1", "web-2"], START + 30_000));
        assert_eq!(titles(&told), ["Nothing gets through to splunk"]);
        assert_eq!(told[0].detail(), "HTTP 503. On web-1, web-2 in group web.");
        assert!(at(105, down(&["web-1", "web-2"], START + 30_000)).is_empty());
        // More machines are told after 5 minutes, and the whole again after 4 hours.
        let three = || down(&["web-1", "web-2", "web-3"], START + 30_000);
        assert!(at(110, three()).is_empty());
        assert_eq!(at(400, three()).len(), 1);
        assert!(at(800, three()).is_empty());
        assert_eq!(at(400 + 4 * 3_600, three()).len(), 1);

        // It works for a moment only, and then for good.
        let end = 401 + 4 * 3_600;
        assert!(at(end, Vec::new()).is_empty());
        assert!(at(end + 10, down(&["web-3"], START + 30_000)).is_empty());
        assert!(at(end + 20, Vec::new()).is_empty());
        let told = at(end + 60, Vec::new());
        assert_eq!(titles(&told), ["splunk works again"]);
        assert_eq!(told[0].machines.len(), 3);
        assert_eq!(told[0].ended_ms, START + (end + 20) * 1_000);
        assert_eq!(alerts.count(None), 0);
        assert_eq!(
            alerts.json(&Principal::local_admin(), true)["past"][0]["status"],
            "fixed"
        );
    }

    #[test]
    fn stays_silent_while_muted_and_says_when_something_was_removed() {
        let alerts = alerts();
        let now = START + 2 * MINUTE_MS;
        assert_eq!(
            alerts
                .update(now, down(&["web-1"], START), |_| true)
                .0
                .len(),
            1
        );
        let id = "destination/web/splunk";
        assert_eq!(alerts.group_of(id).as_deref(), Some("web"));
        alerts.mute(id, 60 * 8, "ana", now).unwrap();
        let later = now + 5 * HOUR;
        assert!(
            alerts
                .update(later, down(&["web-1"], START), |_| true)
                .0
                .is_empty()
        );
        let shown = alerts.json(&Principal::local_admin(), true);
        assert_eq!(shown["alerts"][0]["muted_by"], "ana");
        // Another leader goes on with all of this.
        let other = super::tests::alerts();
        other.replace(&alerts.to_json().unwrap()).unwrap();
        assert!(
            other
                .update(later, down(&["web-1"], START), |_| true)
                .0
                .is_empty()
        );
        other.mute(id, 0, "ana", later).unwrap();
        assert_eq!(
            other
                .update(later, down(&["web-1"], START), |_| true)
                .0
                .len(),
            1
        );

        let told = other.update(later + 5_000, Vec::new(), |_| false).0;
        assert_eq!(titles(&told), ["splunk was removed"]);
    }

    #[test]
    fn every_program_gets_its_own_kind_of_message() {
        let mut alert = Alert {
            id: "destination/web/splunk".to_owned(),
            problem: Some(Problem::Destination),
            group: "web".to_owned(),
            about: "splunk".to_owned(),
            machines: vec!["web-1".to_owned()],
            why: "HTTP 403 <no token>".to_owned(),
            since_ms: START,
            told_ms: START,
            ..Alert::default()
        };
        let link = "https://hallow.example.com/#/alerts";
        let message = |kind, alert: &Alert| {
            let channel = Channel {
                kind,
                url: "https://example.com/x".to_owned(),
                key: "secret".to_owned(),
                ..Channel::default()
            };
            channel.message(alert, link, HOUR)
        };
        let slack = message(ChannelKind::Slack, &alert).1;
        let text = slack["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(text.contains("HTTP 403 &lt;no token&gt;"), "{text}");
        let teams = message(ChannelKind::Teams, &alert).1;
        let card = &teams["attachments"][0]["content"];
        assert_eq!(card["actions"][0]["url"], link);
        let (url, manager) = message(ChannelKind::Alertmanager, &alert);
        assert_eq!(url, "https://example.com/x/api/v2/alerts");
        assert_eq!(manager[0]["startsAt"], "2026-12-29T00:00:00.000Z");
        assert_eq!(manager[0]["endsAt"], "2026-12-29T02:00:00.000Z");
        // Nobody repeats this one, so it does not end by itself soon.
        let channel = Channel {
            kind: ChannelKind::Alertmanager,
            ..Channel::default()
        };
        let (_, once) = channel.message(&alert, "", 0);
        assert_eq!(once[0]["endsAt"], "2027-01-28T00:00:00.000Z");
        assert_eq!(
            message(ChannelKind::PagerDuty, &alert).1["event_action"],
            "trigger"
        );

        alert.ended_ms = START + 90 * MINUTE_MS;
        let pagerduty = message(ChannelKind::PagerDuty, &alert).1;
        assert_eq!(pagerduty["event_action"], "resolve");
        assert_eq!(pagerduty["dedup_key"], "destination/web/splunk");
        let slack = message(ChannelKind::Slack, &alert).1;
        let below = slack["blocks"][1]["elements"][0]["text"].as_str().unwrap();
        assert!(below.starts_with("Fixed after 90 minutes"), "{below}");
        let webhook = message(ChannelKind::Webhook, &alert).1;
        assert_eq!(webhook["status"], "fixed");
        assert_eq!(webhook["worker_id"], "web-1");
    }

    #[test]
    fn a_channel_knows_its_last_message_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("hallow-messages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = Some(dir.join(MESSAGES_FILE));
        let channel = Channel {
            id: "c1".to_owned(),
            ..Channel::default()
        };
        let messages = Messages::open(path.clone());
        messages.note(&channel, Some("it answered 403".to_owned()));
        let last = messages.lock().clone();
        assert_eq!(last["c1"].error, "it answered 403");
        assert_eq!(*Messages::open(path.clone()).lock(), last);
        messages.forget("c1");
        assert!(Messages::open(path).lock().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn channels_keep_their_secrets_to_themselves() {
        let alerts = alerts();
        let set = |raw: Value| alerts.set_channel(raw.to_string().as_bytes());
        let url = "https://hooks.slack.com/services/T0/B0/secret";
        set(json!({"name": "On call", "kind": "slack", "url": url})).unwrap();
        let shown = alerts.channels_json().to_string();
        assert!(!shown.contains("secret") && shown.contains("https://hooks.slack.com\""));
        let id = alerts.channels()[0].id.clone();
        // Only the name changes. With another address or kind, the old secrets do not go there.
        set(json!({"id": id, "name": "Night", "kind": "slack", "groups": ["web"]})).unwrap();
        let now = alerts.channels();
        assert_eq!((now[0].name.as_str(), now[0].url.as_str()), ("Night", url));
        for wrong in [
            json!({"id": id, "name": "Night", "kind": "teams"}),
            json!({"id": "nobody", "name": "Night", "kind": "slack", "url": url}),
            json!({"name": "", "kind": "slack", "url": url}),
            json!({"name": "x", "kind": "slack", "url": "file:///etc/passwd"}),
            json!({"name": "x", "kind": "pagerduty"}),
            json!({"name": "x", "kind": "fax", "url": url}),
        ] {
            assert!(set(wrong.clone()).is_err(), "{wrong}");
        }
        assert_eq!(alerts.remove_channel(&id).unwrap(), "Night");
        assert!(alerts.remove_channel(&id).is_err());
    }
}
