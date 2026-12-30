//! What machines say about the types of their logs.

use super::{LogTypeRegistry, builtin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
        }
    }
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
    let types = all.into_iter().map(|(name, (logs, machines))| {
        serde_json::json!({ "name": name, "logs": logs, "machines": machines })
    });
    serde_json::json!({
        "types": types.collect::<Vec<_>>(),
        "unknown": reports.iter().map(|report| report.unknown).sum::<u64>(),
        "unclear": reports.iter().map(|report| report.unclear).sum::<u64>(),
        "known_types": builtin::BUILTIN.len(),
        "machines": reports.len(),
        "machines_on": reports.iter().filter(|report| report.on).count(),
    })
    .to_string()
}
