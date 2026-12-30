//! Which destinations got the logs of an archive file, so that they do not get them twice when someone
//! asks for stored logs.

use bytes::Bytes;
use parquet::file::metadata::{KeyValue, ParquetMetaDataReader};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const ARRIVED_META_KEY: &str = "hallow.arrived.v1";

/// The destinations that logs went to when they came in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Arrived {
    /// They got the logs that their routes ask for.
    pub to: BTreeSet<String>,
    /// Those of them that only got new logs.
    pub only_new: BTreeSet<String>,
}

impl Arrived {
    /// What a file says about its logs. Files from before 0.29, and those with logs that a crash left
    /// behind, say nothing.
    pub(crate) fn read(parquet: &Bytes) -> Option<Self> {
        let meta = ParquetMetaDataReader::new()
            .parse_and_finish(parquet)
            .ok()?;
        let all = meta.file_metadata().key_value_metadata()?;
        let mine = all.iter().find(|kv| kv.key == ARRIVED_META_KEY)?;
        serde_json::from_str(mine.value.as_deref()?).ok()
    }

    pub(super) fn to_meta(&self) -> Option<KeyValue> {
        let text = serde_json::to_string(self).ok()?;
        Some(KeyValue::new(ARRIVED_META_KEY.to_owned(), text))
    }

    /// What is sure for logs of which some came at another time.
    fn and(&self, other: &Self) -> Self {
        Self {
            to: self.to.intersection(&other.to).cloned().collect(),
            only_new: self.only_new.union(&other.only_new).cloned().collect(),
        }
    }
}

/// Follows the settings from file to file.
#[derive(Debug, Default)]
pub(super) struct Arrivals {
    now: Arrived,
    /// Since the last file, and in the time of that one: a log can be in the next file only.
    files: Option<[Arrived; 2]>,
}

impl Arrivals {
    fn seen(&self, holds_back: bool) -> Arrived {
        let mut seen = self.now.clone();
        if !holds_back {
            seen.only_new.clear();
        }
        seen
    }

    /// From now on logs go there.
    pub(super) fn set(&mut self, now: Arrived, holds_back: bool) {
        self.now = now;
        self.note(holds_back);
    }

    /// Say whether logs are held back now.
    pub(super) fn note(&mut self, holds_back: bool) {
        let seen = self.seen(holds_back);
        match &mut self.files {
            Some([since, _]) => *since = since.and(&seen),
            None if self.now == Arrived::default() => {}
            None => self.files = Some([seen.clone(), seen]),
        }
    }

    /// What a file with the logs until now can say.
    pub(super) fn next_file(&mut self, holds_back: bool) -> Option<Arrived> {
        self.note(holds_back);
        let next = self.seen(holds_back);
        let [since, before] = self.files.as_mut()?;
        let of_file = since.and(before);
        *before = std::mem::replace(since, next);
        Some(of_file)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn arrived(to: &[&str], only_new: &[&str]) -> Arrived {
        let set = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        Arrived {
            to: set(to),
            only_new: set(only_new),
        }
    }

    #[test]
    fn a_file_knows_who_did_not_get_all_logs() {
        let mut all = Arrivals::default();
        assert_eq!(all.next_file(true), None);

        // Nothing is held back until the archive works.
        all.set(arrived(&["a", "b"], &["a"]), false);
        assert_eq!(all.next_file(false).unwrap(), arrived(&["a", "b"], &[]));
        all.note(true);
        assert_eq!(all.next_file(true).unwrap(), arrived(&["a", "b"], &["a"]));

        // A new destination has none of the logs from before.
        all.set(arrived(&["a", "b", "c"], &["b"]), true);
        assert_eq!(
            all.next_file(true).unwrap(),
            arrived(&["a", "b"], &["a", "b"])
        );
        assert_eq!(
            all.next_file(true).unwrap(),
            arrived(&["a", "b"], &["a", "b"])
        );
        assert_eq!(
            all.next_file(true).unwrap(),
            arrived(&["a", "b", "c"], &["b"])
        );

        // The archive stopped for a moment.
        assert_eq!(
            all.next_file(false).unwrap(),
            arrived(&["a", "b", "c"], &["b"])
        );
        assert_eq!(
            all.next_file(false).unwrap(),
            arrived(&["a", "b", "c"], &["b"])
        );
        assert_eq!(
            all.next_file(false).unwrap(),
            arrived(&["a", "b", "c"], &[])
        );
    }
}
