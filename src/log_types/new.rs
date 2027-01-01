//! Logs of no known type, by how they are written, so that the user can give them a name.

use serde::{Deserialize, Serialize};

/// How many kinds are remembered, and how many of them are shown.
const MAX_KINDS: usize = 100;
const MAX_SHOWN: usize = 12;
/// How many logs of each kind are kept to show them.
const MAX_SAMPLES: usize = 4;
/// Longer logs are not proposed.
const MAX_WORDS: usize = 48;
const MAX_BYTES: usize = 600;

/// Logs of one service that are written alike, and are of no known type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NewReport {
    pub service: String,
    pub logs: u64,
    pub bytes: u64,
    /// Some of them, with personal data hidden.
    pub samples: Vec<String>,
}

#[derive(Debug, Default)]
pub(super) struct NewKinds(Vec<NewKind>);

#[derive(Debug)]
struct NewKind {
    /// The words that were the same in all of its logs.
    words: Vec<Option<String>>,
    found: NewReport,
}

impl NewKind {
    fn is_like(&self, words: &[Option<&str>]) -> bool {
        let both = self.words.iter().zip(words);
        let same = both.filter(|(known, word)| known.is_some() && known.as_deref() == **word);
        let (same, known) = (same.count(), self.words.iter().flatten().count());
        self.words.len() == words.len() && same >= 2 && same * 4 >= known * 3
    }
}

/// The words of a log, without those that have a number. `None` when the log has names for its
/// values already, or too little text to tell it from others.
fn words_of(log: &str) -> Option<Vec<Option<&str>>> {
    if log.len() > MAX_BYTES || log.contains(char::is_control) || log.trim_start().starts_with('{')
    {
        return None;
    }
    let words: Vec<&str> = log.split(' ').filter(|word| !word.is_empty()).collect();
    let pairs = words.iter().filter(|word| word.contains('=')).count();
    if words.len() > MAX_WORDS || pairs * 2 >= words.len() {
        return None;
    }
    let is_fixed = |word: &&str| !word.contains(|c: char| c.is_ascii_digit());
    let with_letters = |word: &&&str| is_fixed(word) && word.contains(char::is_alphabetic);
    let enough = words.iter().filter(with_letters).count() >= 2;
    enough.then(|| {
        words
            .into_iter()
            .map(|w| Some(w).filter(is_fixed))
            .collect()
    })
}

impl NewKinds {
    /// Add `logs` logs that are written like this one.
    pub(super) fn add(&mut self, service: &str, log: &str, logs: u64, bytes: u64) {
        let Some(words) = words_of(log) else {
            return;
        };
        let same = |kind: &NewKind| kind.found.service == service && kind.is_like(&words);
        let place = if let Some(place) = self.0.iter().position(same) {
            place
        } else {
            if self.0.len() >= MAX_KINDS {
                let least = (0..self.0.len()).min_by_key(|at| self.0[*at].found.bytes);
                self.0.swap_remove(least.unwrap_or_default());
            }
            self.0.push(NewKind {
                words: words.iter().map(|word| word.map(str::to_owned)).collect(),
                found: NewReport {
                    service: service.to_owned(),
                    ..NewReport::default()
                },
            });
            self.0.len() - 1
        };
        let NewKind {
            words: known,
            found,
        } = &mut self.0[place];
        let mut is_news = found.samples.len() < 2;
        for (known, word) in known.iter_mut().zip(&words) {
            if known.is_some() && known.as_deref() != *word {
                (*known, is_news) = (None, true);
            }
        }
        if is_news && found.samples.len() < MAX_SAMPLES && !found.samples.iter().any(|s| s == log) {
            found.samples.push(log.to_owned());
        }
        found.logs += logs;
        found.bytes += bytes;
    }

    /// Add what another machine or worker found.
    pub(super) fn add_all(&mut self, found: &NewReport) {
        for (at, log) in found.samples.iter().enumerate() {
            let (logs, bytes) = if at == 0 {
                (found.logs, found.bytes)
            } else {
                (0, 0)
            };
            self.add(&found.service, log, logs, bytes);
        }
    }

    /// Those with the most text first.
    pub(super) fn report(&self) -> Vec<NewReport> {
        let mut all: Vec<&NewReport> = self.0.iter().map(|kind| &kind.found).collect();
        all.sort_by_key(|found| std::cmp::Reverse(found.bytes));
        all.into_iter().take(MAX_SHOWN).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_that_are_written_alike_are_one_kind() {
        let mut kinds = NewKinds::default();
        for (at, user) in ["ann", "bob", "eve", "joe", "kim", "lea"]
            .iter()
            .enumerate()
        {
            let paid =
                format!("18:04:1{at} charge failed for {user} after {at}12 ms, card declined");
            kinds.add("billing", &paid, 1, 50);
            kinds.add("billing", &format!("worker {at} started"), 1, 10);
        }
        kinds.add(
            "other",
            "18:04:11 charge failed for ann after 12 ms, card declined",
            1,
            5,
        );
        let found = kinds.report();
        let of = |r: &NewReport| (r.service.clone(), r.logs, r.bytes, r.samples.len());
        assert_eq!(
            found.iter().map(of).collect::<Vec<_>>(),
            [
                ("billing".to_owned(), 6, 300, 2),
                ("billing".to_owned(), 6, 60, 2),
                ("other".to_owned(), 1, 5, 1)
            ]
        );

        let mut all = NewKinds::default();
        for _ in 0..2 {
            for found in &found {
                all.add_all(found);
            }
        }
        let twice = all.report();
        assert_eq!((twice.len(), twice[0].logs, twice[0].bytes), (3, 12, 600));
        assert_eq!(twice[0].samples, found[0].samples);
    }

    #[test]
    fn logs_with_named_values_need_no_name() {
        for log in [
            r#"{"msg":"charge failed for ann"}"#,
            "level=info user=ann took=12",
            "12 13 14",
            "two\nlines of text",
            &"long ".repeat(200),
        ] {
            assert_eq!(words_of(log), None, "{log}");
        }
    }

    #[test]
    fn only_so_many_kinds_are_remembered() {
        let mut kinds = NewKinds::default();
        for at in 0..300u64 {
            let service = format!("service-{at}");
            kinds.add(&service, "the job is done", 1, at);
        }
        assert_eq!(kinds.0.len(), MAX_KINDS);
        assert_eq!(kinds.report().len(), MAX_SHOWN);
        assert_eq!(kinds.report()[0].bytes, 299);
    }
}
