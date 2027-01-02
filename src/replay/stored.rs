//! Sends logs from the archive of this machine to one of its own destinations, for example when an
//! alert fires. A destination that only gets new logs gets the others this way when they matter.

use super::{
    CompiledFilter, ReplayReport, ReplayRequest, extract_parquet_log_batches,
    list_candidate_objects, written_ns,
};
use crate::cold::{Arrived, build_object_store};
use crate::config::{ColdTapConfig, HumanDuration};
use crate::destinations::DestinationRouter;
use crate::destinations::router::Gets;
use crate::expr::percent_encode;
use crate::logs::{EmittedLog, LogBatchFramer};
use crate::patterns::AlwaysSent;
use crate::wire::{LogRecordView, scan_export_logs_request};
use bytes::Bytes;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

const BATCH: usize = 1_000;
/// How long a destination may have no room before the rest is not sent.
const MAX_WAIT: Duration = Duration::from_mins(1);

/// What to send. Many tools with alerts can only call an address, so all of it is in the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendStored {
    pub destination: String,
    /// Only logs that are not older than this.
    pub last: Duration,
    pub service: String,
    pub min_severity: u8,
    /// Only logs with a match of this expression.
    pub text: String,
    /// Not more logs than this, and the newest first.
    pub limit: u64,
    /// Also logs that the destination got already.
    pub all: bool,
}

impl SendStored {
    /// # Errors
    /// When a setting is missing, not known or not valid.
    pub fn parse(params: BTreeMap<String, String>) -> Result<Self, String> {
        let mut out = Self {
            destination: String::new(),
            last: Duration::from_mins(15),
            service: String::new(),
            min_severity: 0,
            text: String::new(),
            limit: 100_000,
            all: false,
        };
        for (name, value) in params {
            let wrong = |what: &str| format!("'{name}' has to be {what}, not '{value}'");
            match name.as_str() {
                "destination" => value.trim().clone_into(&mut out.destination),
                "last" => out.last = HumanDuration::parse(&value)?.as_duration(),
                "service" => out.service = value,
                "min_severity" => {
                    out.min_severity = value.parse().map_err(|_| wrong("0 to 24"))?;
                }
                "text" => out.text = value,
                "limit" => out.limit = value.parse().map_err(|_| wrong("a number"))?,
                "all" => out.all = value.parse().map_err(|_| wrong("true or false"))?,
                _ => return Err(format!("there is no setting '{name}'")),
            }
        }
        if out.destination.is_empty() {
            return Err("say who gets the logs: ?destination=NAME".to_owned());
        }
        Ok(out)
    }

    /// The query that asks for this.
    pub fn query(&self) -> String {
        format!(
            "destination={}&last={}ms&service={}&min_severity={}&text={}&limit={}&all={}",
            percent_encode(&self.destination),
            self.last.as_millis(),
            percent_encode(&self.service),
            self.min_severity,
            percent_encode(&self.text),
            self.limit,
            self.all
        )
    }

    /// The same for all requests that want the same logs, whenever that is.
    fn subject(&self) -> String {
        let of = (&self.destination, &self.service, self.min_severity);
        format!("{of:?} {:?}", self.text)
    }
}

/// What became of the logs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredReport {
    pub sent: u64,
    /// The destination got them before, so it does not get them again.
    pub already_sent: u64,
    /// The destination had no room for them.
    pub failed: u64,
    /// Files that could not be read.
    pub unreadable: u64,
    /// There are more logs, but not more than this were wanted.
    pub limit_reached: bool,
}

impl StoredReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"sent\":{},\"already_sent\":{},\"failed\":{},\"unreadable\":{},\"limit_reached\":{}}}",
            self.sent, self.already_sent, self.failed, self.unreadable, self.limit_reached
        )
    }
}

/// Logs as the rules of now make them.
pub(crate) struct RuledLogs {
    pub logs: Bytes,
    /// The outputs of the rules that they are for.
    pub outputs: Arc<[Arc<str>]>,
}

/// Sends for one request after the other. It remembers the files that it sent, so an alert that fires
/// again gets what is new since then and nothing twice.
#[derive(Debug, Default)]
pub struct StoredSender {
    subjects: tokio::sync::Mutex<BTreeMap<String, Subject>>,
}

/// What was sent for requests that want the same logs.
#[derive(Debug, Default)]
struct Subject {
    /// The longest time that somebody asked for. Files of it are remembered.
    longest_ns: u64,
    sent: BTreeMap<ObjPath, Sent>,
}

/// What was sent of a file.
#[derive(Debug, Clone, Copy)]
struct Sent {
    /// All logs since this time.
    all_from_ns: u64,
    /// The older ones, where an earlier time had to stop.
    part: Option<Part>,
}

/// Some of the logs of a file, from one time to another.
#[derive(Debug, Clone, Copy)]
struct Part {
    from_ns: u64,
    before_ns: u64,
    /// How many of them are done.
    done: usize,
}

impl Sent {
    const NOTHING: Self = Self {
        all_from_ns: u64::MAX,
        part: None,
    };

    /// What to send next to somebody who wants the logs since `from_ns`.
    fn next(self, from_ns: u64) -> Option<Part> {
        let older = (from_ns < self.all_from_ns).then_some(Part {
            from_ns,
            before_ns: self.all_from_ns,
            done: 0,
        });
        self.part.or(older)
    }

    /// Whether everything in `other` is in this too.
    fn has(self, other: Self) -> bool {
        let others = other.part.map_or(other.all_from_ns, |part| part.from_ns);
        self.part.is_none() && self.all_from_ns <= others
    }
}

impl StoredSender {
    const MAX_SUBJECTS: usize = 256;
    const MAX_FILES: usize = 100_000;

    /// Send what `ask` wants from the archive `tap`, after `rules` made of it what they make of new
    /// logs. Logs with the severity or filter in `logs` were never held back.
    pub(crate) async fn send(
        &self,
        ask: &SendStored,
        tap: &ColdTapConfig,
        router: &DestinationRouter,
        logs: &crate::config::LogsConfig,
        mut rules: impl FnMut(&Bytes) -> Vec<RuledLogs>,
    ) -> Result<StoredReport, String> {
        let name = &ask.destination;
        let to = router
            .dest_index(name)
            .ok_or_else(|| format!("there is no destination '{name}' here"))?;
        if !router.takes_logs(to) {
            return Err(format!("the destination '{name}' does not take logs"));
        }
        let now_ns = crate::sources::unix_now_ns();
        let last_ns = u64::try_from(ask.last.as_nanos()).unwrap_or(u64::MAX);
        let from_ns = now_ns.saturating_sub(last_ns);
        let wanted = |from_ns: u64, before_ns: u64| {
            let has_end = before_ns != u64::MAX;
            CompiledFilter::from_req(&ReplayRequest {
                from_ns: Some(from_ns),
                to_ns: has_end.then(|| before_ns.saturating_sub(1).max(from_ns)),
                service: ask.service.clone(),
                min_severity: ask.min_severity,
                body_regex: ask.text.clone(),
                ..ReplayRequest::default()
            })
        };
        let filter = wanted(from_ns, u64::MAX)?;
        let (store, prefix) = build_object_store(tap).map_err(|e| e.to_string())?;

        let mut subjects = self.subjects.lock().await;
        if subjects.len() >= Self::MAX_SUBJECTS {
            subjects.clear();
        }
        let Subject { longest_ns, sent } = subjects.entry(ask.subject()).or_default();
        *longest_ns = last_ns.max(*longest_ns);
        let mut scan = ReplayReport::default();
        let mut files = list_candidate_objects(&store, &prefix, &filter, &mut scan).await;
        files.retain(|file| {
            let is_recent = written_ns(file.as_ref()).is_some_and(|written| written >= from_ns);
            is_recent && file.filename().is_some_and(|name| tap.wrote(name))
        });
        files.sort_by_cached_key(|file| Reverse((written_ns(file.as_ref()), file.clone())));
        let first_ns = now_ns.saturating_sub(*longest_ns);
        forget(sent, first_ns, from_ns, Self::MAX_FILES);

        let mut sending = Sending {
            router,
            to,
            ask,
            always: AlwaysSent::new(logs),
            arrived: None,
            done: 0,
            at: 0,
            report: StoredReport::default(),
        };
        'files: for file in files {
            let known = sent.get(&file).copied();
            let mut now = known.filter(|_| !ask.all).unwrap_or(Sent::NOTHING);
            if now.next(from_ns).is_none() {
                continue;
            }
            if sending.report.sent >= ask.limit {
                sending.report.limit_reached = true;
                break;
            }
            let Some(raw) = read(&store, &file).await else {
                scan.failures += 1;
                continue;
            };
            sending.arrived = Arrived::read(&raw);
            // What an earlier time left, and then what is older than it wanted.
            while let Some(part) = now.next(from_ns) {
                let filter = wanted(part.from_ns, part.before_ns)?;
                let batches = extract_parquet_log_batches(raw.clone(), &filter, BATCH, &mut scan);
                (sending.done, sending.at) = (part.done, 0);
                let mut is_all = true;
                'part: for (logs, _) in batches {
                    for made in rules(&logs) {
                        if !sending.send(&made).await {
                            is_all = false;
                            break 'part;
                        }
                    }
                }
                if is_all {
                    (now.all_from_ns, now.part) = (part.from_ns, None);
                } else {
                    // (the next time goes on where this one had to stop)
                    let done = sending.done;
                    now.part = Some(Part { done, ..part });
                }
                if !ask.all || known.is_none_or(|known| now.has(known)) {
                    sent.insert(file.clone(), now);
                }
                if !is_all {
                    break 'files;
                }
            }
        }
        sending.report.unreadable = scan.failures;
        Ok(sending.report)
    }
}

/// Forget the files from before `first_ns`, and the oldest when there are more than `most`. Those
/// since `from_ns` stay, because they are looked at now.
fn forget(sent: &mut BTreeMap<ObjPath, Sent>, first_ns: u64, from_ns: u64, most: usize) {
    let written = |file: &ObjPath| written_ns(file.as_ref()).unwrap_or(0);
    sent.retain(|file, _| written(file) >= first_ns);
    let too_many = sent.len().saturating_sub(most);
    if too_many > 0 && most > 0 {
        let mut times: Vec<u64> = sent.keys().map(written).collect();
        let (_, first, _) = times.select_nth_unstable(too_many);
        let first = from_ns.min(*first);
        sent.retain(|file, _| written(file) >= first);
    }
}

async fn read(store: &Arc<dyn ObjectStore>, file: &ObjPath) -> Option<Bytes> {
    store.get(file).await.ok()?.bytes().await.ok()
}

struct Sending<'a> {
    router: &'a DestinationRouter,
    to: usize,
    ask: &'a SendStored,
    always: AlwaysSent,
    /// Where the logs of this file went, if it says so.
    arrived: Option<Arrived>,
    /// How many logs of this file need nothing more, and how many were looked at.
    done: usize,
    at: usize,
    report: StoredReport,
}

impl Sending<'_> {
    /// What the destination got of the logs of a service when they came in.
    fn got(&self, service: &str, outputs: &[Arc<str>]) -> Gets {
        let name = self.ask.destination.as_str();
        let gets = self.router.gets(self.to, service, outputs);
        match &self.arrived {
            _ if self.ask.all || gets == Gets::Nothing => Gets::Nothing,
            None => gets,
            Some(arrived) if !arrived.to.contains(name) => Gets::Nothing,
            Some(arrived) if !arrived.only_new.contains(name) => Gets::All,
            // (another route may give it all logs of this service)
            Some(_) if self.router.has_only_new(self.to) => gets,
            Some(_) => Gets::New,
        }
    }

    /// Send those of the logs that the destination did not get yet. Returns whether it has room for
    /// more.
    async fn send(&mut self, made: &RuledLogs) -> bool {
        for (service, part) in self.router.parts(&made.logs) {
            let got = self.got(service, &made.outputs);
            let room = self.ask.limit.saturating_sub(self.report.sent);
            let (mut count, mut framer) = (0, LogBatchFramer::new(usize::MAX));
            let _ = scan_export_logs_request(&part, |log: LogRecordView<'_>| {
                if self.report.limit_reached {
                    return;
                }
                self.at += 1;
                if self.at <= self.done {
                    // (an earlier time sent it, or saw that it need not)
                } else if got == Gets::All || (got == Gets::New && self.always.has(&log)) {
                    self.report.already_sent += 1;
                } else if count >= room {
                    self.report.limit_reached = true;
                    self.at -= 1;
                } else {
                    count += 1;
                    framer.push(&EmittedLog {
                        raw_resource: log.raw_resource,
                        raw_scope: log.raw_scope,
                        raw_log_record: log.raw_log_record,
                        again: None,
                    });
                }
            });
            if let Some((logs, _)) = framer.take_batch() {
                let sent = self.router.send_logs_to(self.to, &logs);
                if !matches!(tokio::time::timeout(MAX_WAIT, sent).await, Ok(true)) {
                    self.report.failed += count;
                    return false;
                }
                self.report.sent += count;
            }
            self.done = self.done.max(self.at);
            if self.report.limit_reached {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_sent_is_remembered_for_as_long_as_somebody_asks_for_but_not_without_end() {
        let file = |ms: u64| ObjPath::from(format!("logs/hour={}/logs-{ms}-1.parquet", ms % 3));
        let all = || (1..=9).map(|ms| (file(ms), Sent::NOTHING)).collect();
        let left = |first_ms: u64, from_ms: u64, most| {
            let mut sent: BTreeMap<ObjPath, Sent> = all();
            forget(&mut sent, first_ms * 1_000_000, from_ms * 1_000_000, most);
            let left = (1..=9).filter(|ms| sent.contains_key(&file(*ms)));
            left.collect::<Vec<u64>>()
        };
        assert_eq!(left(0, 9, 9).len(), 9);
        assert_eq!(left(7, 9, 9), [7, 8, 9]);
        assert_eq!(left(0, 9, 2), [8, 9]);
        // Those that are asked for now would be sent again.
        assert_eq!(left(0, 6, 2), [6, 7, 8, 9]);
    }
}
