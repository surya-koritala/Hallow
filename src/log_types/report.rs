//! What machines say about the types of their logs.

use super::{LogTypeRegistry, NewKinds, NewReport, ParsedLogEvent, builtin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{OnceLock, PoisonError};

/// The log types that a machine tells its leader about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogTypesReport {
    /// They are turned on.
    pub on: bool,
    /// The types that were found, and how many logs of each there were.
    pub types: BTreeMap<String, u64>,
    /// Logs of no known type.
    pub unknown: u64,
    /// Logs that fit more than one type.
    pub unclear: u64,
    /// Logs that look like a type, which nobody confirmed.
    pub asked: Vec<AskedReport>,
    /// Logs of no known type that the user may give a name.
    pub new: Vec<NewReport>,
}

/// How many questions a machine asks at once.
const MAX_ASKED: usize = 50;

/// Logs of one service that look like a type. They get none until somebody says that it is right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AskedReport {
    pub service: String,
    pub looks_like: String,
    pub logs: u64,
    pub bytes: u64,
    /// The start of one of them, with personal data hidden.
    pub sample: String,
    /// The texts in it that logs of other types do not have.
    pub texts: Vec<String>,
    /// The fields that it would get as one of this type.
    pub fields: BTreeMap<String, String>,
}

impl LogTypeRegistry {
    pub fn report(&self) -> LogTypesReport {
        let counts = self.stats_snapshot();
        LogTypesReport {
            on: self.is_enabled(),
            types: self
                .seen()
                .map(|(name, logs)| (name.to_owned(), logs))
                .collect(),
            unknown: counts.unknown_total,
            unclear: counts.ambiguous_total,
            asked: self.asked_report(),
            new: self
                .new
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .report(),
        }
    }
}

impl LogTypeRegistry {
    fn asked_report(&self) -> Vec<AskedReport> {
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let mut asked: Vec<_> = asked
            .iter()
            .map(|a| AskedReport {
                fields: self.fields_of(a.number, &a.sample),
                service: a.service.clone(),
                looks_like: self.types[a.number].id.clone(),
                logs: a.logs,
                bytes: a.bytes,
                sample: a.sample.clone(),
                texts: a
                    .texts
                    .iter()
                    .filter_map(|text| self.detector.text(*text as usize))
                    .map(str::to_owned)
                    .collect(),
            })
            .collect();
        asked.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        asked.truncate(MAX_ASKED);
        asked
    }
}

impl LogTypeRegistry {
    /// What the steps of a type make of a log.
    fn fields_of(&self, number: usize, text: &str) -> BTreeMap<String, String> {
        let mut event = ParsedLogEvent::new(text);
        let mut fields = BTreeMap::new();
        if self.types[number].run(&mut event, None, 0).is_some() {
            for (name, value) in &event.custom {
                add_fields_of(name.clone(), value, &mut fields);
            }
            fields.extend(event.status.map(|status| ("status".to_owned(), status)));
        }
        fields
    }
}

fn add_fields_of(name: String, value: &Value, fields: &mut BTreeMap<String, String>) {
    match value {
        Value::Object(inner) => {
            for (key, value) in inner {
                add_fields_of(format!("{name}.{key}"), value, fields);
            }
        }
        Value::Null => {}
        Value::String(text) => {
            fields.insert(name, text.clone());
        }
        other => {
            fields.insert(name, other.to_string());
        }
    }
}

/// Names that the definitions write in another way than the makers of the products do.
const MAKERS_NAMES: [(&str, &str); 38] = [
    ("bind9", "BIND 9"),
    ("bottomline", "Bottomline"),
    (
        "checkpoint_harmony_endpoint",
        "Check Point Harmony Endpoint",
    ),
    ("contrast-security-adr", "Contrast ADR"),
    ("couchdb", "CouchDB"),
    ("datazoom", "Datazoom"),
    (
        "f5-distributed-cloud-services",
        "F5 Distributed Cloud Services",
    ),
    ("fluxcd", "Flux CD"),
    ("gigamon", "Gigamon"),
    ("gitlab", "GitLab"),
    ("gitlab-runner", "GitLab Runner"),
    ("haproxy", "HAProxy"),
    ("hbase", "HBase"),
    ("ibm_spectrum_lsf", "IBM Spectrum LSF"),
    ("ibm_was", "IBM WebSphere"),
    ("keda", "KEDA"),
    ("kyverno", "Kyverno"),
    ("lambdatest", "TestMu AI"),
    ("loadrunner_professional", "LoadRunner Professional"),
    ("mapreduce", "MapReduce"),
    ("mongodb", "MongoDB"),
    ("n8n", "n8n"),
    ("nvidia_triton", "NVIDIA Triton"),
    ("oke", "Oracle Kubernetes Engine"),
    ("openldap", "OpenLDAP"),
    ("openstack", "OpenStack"),
    ("pgbouncer", "PgBouncer"),
    ("postgresql", "PostgreSQL"),
    ("powerdns", "PowerDNS Recursor"),
    ("reflectiz", "Reflectiz"),
    ("sonicwall-firewall", "SonicWall Firewall"),
    ("sshd", "SSH server"),
    ("statsd", "StatsD"),
    ("tailscale", "Tailscale"),
    ("teamcity", "TeamCity"),
    ("traefik", "Traefik"),
    ("twistlock", "Twistlock"),
    ("zookeeper", "ZooKeeper"),
];

/// The types that come with Hallow, with their names for people.
fn titles() -> &'static [Value] {
    static TITLES: OnceLock<Vec<Value>> = OnceLock::new();
    TITLES.get_or_init(|| {
        let title = |(id, json): &(&str, &str)| {
            let all: Value = serde_json::from_str(json).unwrap_or_default();
            let known = MAKERS_NAMES.iter().find(|(other, _)| other == id);
            let name = known
                .map(|(_, name)| *name)
                .or_else(|| all["name"].as_str())
                .unwrap_or(id);
            serde_json::json!({ "id": id, "name": name })
        };
        builtin::BUILTIN.iter().map(title).collect()
    })
}

/// The same question from more than one machine becomes one.
fn all_asked(reports: &[LogTypesReport]) -> Vec<AskedReport> {
    let mut all: BTreeMap<(&str, &str), AskedReport> = BTreeMap::new();
    for asked in reports.iter().flat_map(|report| &report.asked) {
        let sum = all
            .entry((&asked.service, &asked.looks_like))
            .or_insert_with(|| AskedReport {
                logs: 0,
                bytes: 0,
                ..asked.clone()
            });
        sum.logs += asked.logs;
        sum.bytes += asked.bytes;
    }
    let mut all: Vec<_> = all.into_values().collect();
    all.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    all
}

/// What some machines say about their log types, for the console. Those with the most logs come
/// first.
pub(crate) fn log_types_json(reports: &[LogTypesReport]) -> String {
    let mut all: BTreeMap<&str, (u64, u32)> = BTreeMap::new();
    for (name, logs) in reports.iter().flat_map(|report| &report.types) {
        let (sum, machines) = all.entry(name).or_default();
        *sum += logs;
        *machines += 1;
    }
    let mut all: Vec<_> = all.into_iter().collect();
    all.sort_by_key(|(_, (logs, _))| std::cmp::Reverse(*logs));
    let mut new = NewKinds::default();
    for found in reports.iter().flat_map(|report| &report.new) {
        new.add_all(found);
    }
    let types = all.into_iter().map(|(name, (logs, machines))| {
        serde_json::json!({ "name": name, "logs": logs, "machines": machines })
    });
    serde_json::json!({
        "types": types.collect::<Vec<_>>(),
        "asked": all_asked(reports),
        "new": new.report(),
        "names": titles(),
        "unknown": reports.iter().map(|report| report.unknown).sum::<u64>(),
        "unclear": reports.iter().map(|report| report.unclear).sum::<u64>(),
        "known_types": builtin::BUILTIN.len(),
        "machines": reports.len(),
        "machines_on": reports.iter().filter(|report| report.on).count(),
    })
    .to_string()
}
