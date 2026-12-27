//! Folds repeated logs on the direct path. The folders and their windows are those of the standard
//! path ([`crate::logs`]). A session only locks one for the first log of each kind since its counts
//! were taken. It counts the others by itself and hands that number over at the end.

use crate::config::LogsConfig;
use crate::logs::{DrainLogFolder, HeldLog, LogKey, LogSample, PrefixKey, WILDCARD_HASH};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// The log folders of all shards.
#[derive(Debug)]
pub struct LogFolders {
    shards: Vec<Mutex<DrainLogFolder>>,
    origin: Instant,
    /// Tables of sessions that have no logs now.
    idle: Mutex<Vec<Table>>,
}

impl LogFolders {
    const MAX_IDLE: usize = 16;

    /// `cfg` is that of one shard.
    pub fn new(cfg: &LogsConfig, shards: usize) -> Self {
        Self {
            shards: (0..shards.max(1))
                .map(|_| Mutex::new(DrainLogFolder::new(cfg)))
                .collect(),
            origin: Instant::now(),
            idle: Mutex::default(),
        }
    }

    pub fn shard(&self, index: usize) -> &Mutex<DrainLogFolder> {
        &self.shards[index]
    }

    pub fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// The folder for logs with this [`LogKey::hash`].
    #[allow(clippy::cast_possible_truncation)]
    fn shard_of(&self, hash: u64) -> &Mutex<DrainLogFolder> {
        &self.shards[(hash % self.shards.len() as u64) as usize]
    }
}

/// Lock a folder.
pub(crate) fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

const NONE: usize = usize::MAX;

/// What a session knows about a template of the folders.
#[derive(Debug)]
struct Entry {
    prefix: PrefixKey,
    /// See [`DrainLogFolder::templates`].
    words: Vec<u64>,
    slot: u32,
    template_id: u64,
    /// The template lost its slot.
    is_gone: bool,
    /// The first log of this kind since the session began, and how many came after it.
    held: Option<HeldLog>,
    more: u64,
    hash: u64,
    /// The next entry with the same place in `Table::first`.
    next: usize,
}

impl Entry {
    #[inline]
    fn takes(&self, key: &LogKey) -> bool {
        let other =
            |(template, word): &(&u64, &u64)| template != word && **template != WILDCARD_HASH;
        !self.is_gone
            && self.prefix == *key.prefix()
            && self.words.iter().zip(key.words()).filter(other).count() == 0
    }
}

/// The templates that a session knows, so that it does not have to lock the folders for each log.
#[derive(Debug, Default)]
struct Table {
    entries: Vec<Entry>,
    /// The first entry for some of the bits of a hash.
    first: Vec<usize>,
    /// The entries with a held log.
    held: Vec<usize>,
    key: LogKey,
}

impl Table {
    /// With more entries than this, it starts again. (Only so many logs can be held.)
    const MOST: usize = 4096;

    #[allow(clippy::cast_possible_truncation)]
    const fn place(&self, hash: u64) -> usize {
        (hash >> 32) as usize & (self.first.len() - 1)
    }

    /// The entries for a hash, in the order in which the folder tries them.
    #[inline]
    fn chain(&self, hash: u64) -> impl Iterator<Item = usize> {
        let entry = |at: usize| (at != NONE).then_some(at);
        let first = entry(self.first[self.place(hash)]);
        std::iter::successors(first, move |&at| entry(self.entries[at].next))
    }

    /// Take over what `folder` has for the prefix of `self.key`.
    fn learn(&mut self, hash: u64, folder: &DrainLogFolder) {
        for (slot, template_id, words) in folder.templates(self.key.prefix()) {
            let mut last = NONE;
            let known = self.chain(hash).find(|&at| {
                last = at;
                self.entries[at].template_id == template_id
            });
            if let Some(at) = known {
                self.entries[at].words.copy_from_slice(words);
                continue;
            }
            let at = self.entries.len();
            self.entries.push(Entry {
                prefix: *self.key.prefix(),
                words: words.to_vec(),
                slot,
                template_id,
                is_gone: false,
                held: None,
                more: 0,
                hash,
                next: NONE,
            });
            if last == NONE {
                let place = self.place(hash);
                self.first[place] = at;
            } else {
                self.entries[last].next = at;
            }
        }
    }

    /// Get ready for a session. No log is held now.
    fn make_room(&mut self) {
        if self.first.is_empty() || self.entries.len() > Self::MOST {
            self.entries.clear();
            self.first.clear();
            self.first.resize(Self::MOST, NONE);
        }
    }
}

/// What to do with a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    Send,
    /// It is counted with others like it.
    Fold,
    /// It has to be sent, and the folders do not know of it.
    SendUncounted,
}

/// The logs that a session folded since its counts were taken. Dropping this settles them.
#[derive(Debug)]
pub(crate) struct SessionFolds {
    folders: Arc<LogFolders>,
    now_ns: u64,
    table: Table,
    /// The request may still be refused, and then nothing of it counts.
    pub refusable: bool,
}

impl SessionFolds {
    pub(crate) fn new(folders: &Arc<LogFolders>, refusable: bool) -> Self {
        let mut table = lock(&folders.idle).pop().unwrap_or_default();
        table.make_room();
        Self {
            folders: Arc::clone(folders),
            now_ns: folders.now_ns(),
            table,
            refusable,
        }
    }

    /// Decide what happens to a log. `write` makes a sample of it.
    #[inline]
    pub(crate) fn fold(
        &mut self,
        (service, severity, body): (&[u8], u8, &[u8]),
        write: impl FnOnce(&mut LogSample),
    ) -> Fate {
        let table = &mut self.table;
        table.key.read(service, severity, body);
        let hash = table.key.hash();
        let known = table
            .chain(hash)
            .find(|&at| table.entries[at].takes(&table.key));
        if let Some(at) = known
            && table.entries[at].held.is_some()
        {
            table.entries[at].more += 1;
            return Fate::Fold;
        }
        self.hold(hash, known, write)
    }

    /// Fold a log that is the first of its kind in this session.
    #[inline(never)]
    fn hold(
        &mut self,
        hash: u64,
        known: Option<usize>,
        write: impl FnOnce(&mut LogSample),
    ) -> Fate {
        let table = &mut self.table;
        let mut folder = lock(self.folders.shard_of(hash));
        let known = known.filter(|&at| {
            let entry = &mut table.entries[at];
            entry.is_gone = !folder.has_template(entry.slot, entry.template_id);
            !entry.is_gone
        });
        let at = if let Some(at) = known {
            at
        } else {
            let Some(id) = folder.find_template(&table.key) else {
                return Fate::SendUncounted;
            };
            table.learn(hash, &folder);
            let mut chain = table.chain(hash);
            let Some(at) = chain.find(|&at| table.entries[at].template_id == id) else {
                return Fate::SendUncounted;
            };
            at
        };
        let entry = &mut table.entries[at];
        if entry.held.is_some() {
            entry.more += 1;
            return Fate::Fold;
        }
        let held = folder.hold(entry.slot, self.now_ns, write);
        (entry.held, entry.more) = (Some(held), 0);
        table.held.push(at);
        if held.is_sent { Fate::Send } else { Fate::Fold }
    }
}

impl Drop for SessionFolds {
    fn drop(&mut self) {
        let mut table = std::mem::take(&mut self.table);
        for at in table.held.drain(..) {
            let entry = &mut table.entries[at];
            let Some(held) = entry.held.take() else {
                continue;
            };
            let mut folder = lock(self.folders.shard_of(entry.hash));
            if self.refusable {
                folder.undo(held);
            } else {
                folder.settle(held, entry.more, self.now_ns);
            }
        }
        let mut idle = lock(&self.folders.idle);
        if idle.len() < LogFolders::MAX_IDLE {
            idle.push(table);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::{EmittedLog, encode_synthetic_logs_batch};
    use crate::wire::{LogRecordView, scan_export_logs_request};
    use proptest::prelude::*;

    fn folding() -> LogsConfig {
        LogsConfig {
            enabled: true,
            ..Default::default()
        }
    }

    const WORDS: [&str; 37] = [
        "\"msg\":\"at 5 pm\"",
        "\"level\":\"info\"",
        "\"Message\":\"user\"",
        "user",
        "GET",
        "42",
        "7",
        "req-1",
        "req-2",
        "HTTP/1.1",
        "HTTP/2",
        "/users/17",
        "/users/18",
        "id=5",
        "id=x5",
        "id=x6",
        "took:12ms",
        "10.0.0.1",
        "10.0.0.1:80",
        "-3.5",
        "(9)",
        "[a1]",
        "\"n\":1",
        "\"n\":\"k2\"",
        "\"m\":\"at 5 pm\"",
        "}",
        "{",
        ",",
        "\"",
        "é4",
        "ab:cd:ef",
        "2026-04-12T10:00:00Z",
        "550e8400-e29b-41d4-a716-446655440000",
        "deadbeef1",
        "\r",
        "=",
        ":",
    ];

    fn log_text() -> impl Strategy<Value = String> {
        let word = (
            0..WORDS.len(),
            prop_oneof![6 => Just(" "), 1 => Just("  "), 2 => Just(","),
            1 => Just("\t"), 1 => Just(""), 1 => Just("\n")],
        );
        let long = prop_oneof![9 => Just(0usize), 1 => 50..70usize, 1 => 1000..1500usize];
        (any::<bool>(), prop::collection::vec(word, 0..9), long).prop_map(|(json, words, long)| {
            let mut text = if json { "{".to_owned() } else { String::new() };
            for (word, gap) in words {
                text.push_str(WORDS[word]);
                text.push_str(gap);
            }
            for i in 0..long {
                text.push_str(["a1 ", "b, ", "c"][i % 3]);
            }
            text
        })
    }

    /// What was sent: the text, and how many logs that stands for.
    type Sent = Vec<(Vec<u8>, u64)>;

    fn record(out: &mut Sent, log: &EmittedLog<'_>) {
        out.push((
            log.raw_log_record.to_vec(),
            log.folded_summary.map_or(0, |(_, n)| n),
        ));
    }

    /// Fold `logs` as the direct path does. After each one, `settle` tells whether the session
    /// takes its counts.
    fn fold_all(
        folders: &Arc<LogFolders>,
        logs: &[LogRecordView<'_>],
        mut settle: impl FnMut() -> bool,
    ) -> Sent {
        let (mut folds, mut out) = (None, Vec::new());
        for log in logs {
            let folds_now = folds.get_or_insert_with(|| SessionFolds::new(folders, false));
            let of = (log.service_name, log.severity_number, log.body);
            let write = |sample: &mut LogSample| {
                sample.record.extend_from_slice(log.raw_log_record);
            };
            if folds_now.fold(of, write) != Fate::Fold {
                out.push((log.raw_log_record.to_vec(), 0));
            }
            if settle() {
                folds = None;
            }
        }
        out
    }

    fn check(texts: &[String], services: &[bool], settles: &[bool]) {
        let mut wires = Vec::new();
        for (text, &service) in texts.iter().zip(services.iter().cycle()) {
            let service: &[u8] = if service { b"a" } else { b"b1" };
            wires.push(encode_synthetic_logs_batch(
                service,
                9,
                b"INFO",
                &[text.as_bytes()],
            ));
        }
        let mut logs = Vec::new();
        for wire in &wires {
            scan_export_logs_request(wire, |log| logs.push(log)).unwrap();
        }
        let cfg = folding();

        let mut standard = DrainLogFolder::new(&cfg);
        let mut expected = Sent::new();
        for log in &logs {
            standard.ingest_log(log, 1, &mut |sent| record(&mut expected, &sent));
        }
        let folders = Arc::new(LogFolders::new(&cfg, 1));
        let mut settles = settles.iter().copied().cycle();
        let mut sent = fold_all(&folders, &logs, || settles.next().unwrap());
        assert_eq!(sent, expected);
        let (mut rest, mut expected_rest) = (Sent::new(), Sent::new());
        standard.drain_all(&mut |log| record(&mut expected_rest, &log));
        let mut folder = lock(folders.shard(0));
        folder.drain_all(&mut |log| record(&mut rest, &log));
        assert_eq!(rest, expected_rest);
        assert_eq!(folder.stats(), standard.stats());
        sent.extend(rest);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(600))]
        #[test]
        fn folds_like_the_standard_path(
            texts in prop::collection::vec(log_text(), 1..5),
            order in prop::collection::vec((0..5usize, 0..60usize), 1..60),
            services in prop::collection::vec(any::<bool>(), 1..4),
            settles in prop::collection::vec(prop::bool::weighted(0.2), 1..9),
        ) {
            // The same texts again and again, some of them with other digits.
            let logs: Vec<String> = order
                .into_iter()
                .map(|(at, digit)| {
                    let text = &texts[at % texts.len()];
                    match u8::try_from(digit) {
                        Ok(digit) if digit < 10 => {
                            text.replace('1', &char::from(b'0' + digit).to_string())
                        }
                        _ => text.clone(),
                    }
                })
                .collect();
            check(&logs, &services, &settles);
        }
    }

    #[test]
    fn many_kinds_of_logs_fold_too() {
        let word = |i: usize| -> String {
            [i / 26 / 26, i / 26, i]
                .iter()
                .map(|c| (b'a' + u8::try_from(c % 26).unwrap()) as char)
                .collect()
        };
        let texts: Vec<String> = (0..6000)
            .map(|i| format!("{} started with id {i}", word(i * 7 % 900)))
            .collect();
        check(&texts, &[true], &[false]);
        check(
            &texts,
            &[true, false],
            &[false, false, false, false, false, true],
        );
    }

    fn logs(wire: &[u8]) -> Vec<LogRecordView<'_>> {
        let mut logs = Vec::new();
        scan_export_logs_request(wire, |log| logs.push(log)).unwrap();
        logs
    }

    #[test]
    fn refused_logs_do_not_count() {
        let wire = encode_synthetic_logs_batch(b"s", 9, b"", &[b"disk 1 full", b"disk 2 full"]);
        let logs = logs(&wire);
        let folders = Arc::new(LogFolders::new(&folding(), 4));
        let push = |folds: &mut SessionFolds, log: &LogRecordView<'_>| {
            let of = (log.service_name, log.severity_number, log.body);
            folds.fold(of, |sample| {
                sample.record.extend_from_slice(log.raw_log_record);
            })
        };
        let drain = || {
            let mut out = Sent::new();
            for shard in 0..4 {
                lock(folders.shard(shard)).drain_all(&mut |log| record(&mut out, &log));
            }
            out
        };

        // Nothing is left of a request that is refused, so the next one is sent.
        for _ in 0..3 {
            let mut refused = SessionFolds::new(&folders, true);
            assert_eq!(push(&mut refused, &logs[0]), Fate::Send);
            assert_eq!(push(&mut refused, &logs[1]), Fate::Fold);
        }
        assert_eq!(drain(), []);

        // Another session relied on the log of the refused request.
        let mut refused = SessionFolds::new(&folders, true);
        assert_eq!(push(&mut refused, &logs[0]), Fate::Send);
        let mut other = SessionFolds::new(&folders, false);
        assert_eq!(push(&mut other, &logs[1]), Fate::Fold);
        drop(refused);
        drop(other);
        assert_eq!(drain(), [(logs[0].raw_log_record.to_vec(), 0)]);

        // The next log is sent instead, and all are counted.
        let mut refused = SessionFolds::new(&folders, true);
        assert_eq!(push(&mut refused, &logs[0]), Fate::Send);
        let mut other = SessionFolds::new(&folders, false);
        assert_eq!(push(&mut other, &logs[1]), Fate::Fold);
        drop(refused);
        drop(other);
        let mut next = SessionFolds::new(&folders, false);
        assert_eq!(push(&mut next, &logs[1]), Fate::Send);
        assert_eq!(push(&mut next, &logs[1]), Fate::Fold);
        drop(next);
        assert_eq!(drain(), [(logs[0].raw_log_record.to_vec(), 3)]);
        let stats: Vec<_> = (0..4).map(|i| lock(folders.shard(i)).stats()).collect();
        let sum = |f: fn(&crate::logs::LogFolderStats) -> u64| stats.iter().map(f).sum::<u64>();
        assert_eq!(sum(|s| s.logs_ingested), 4);
        assert_eq!(sum(|s| s.logs_emitted_immediate), 1);
    }

    #[test]
    fn a_window_that_ends_while_logs_are_held_loses_none() {
        let wire = encode_synthetic_logs_batch(b"s", 9, b"", &[&b"disk 1 full"[..]; 6]);
        let logs = logs(&wire);
        let folders = Arc::new(LogFolders::new(&folding(), 1));
        let mut settled = [false, false, false, true].into_iter();
        assert_eq!(fold_all(&folders, &logs[..2], || false).len(), 1);
        let mut out = Sent::new();
        let far = u64::MAX;
        lock(folders.shard(0)).tick(far, &mut |log| record(&mut out, &log));
        assert_eq!(out.pop().unwrap().1, 2);
        // Four are held while the window ends.
        let mut folds = SessionFolds::new(&folders, false);
        let of = (logs[0].service_name, 9, logs[0].body);
        assert_eq!(folds.fold(of, |_| {}), Fate::Send);
        lock(folders.shard(0)).tick(far, &mut |log| record(&mut out, &log));
        assert!(out.is_empty());
        while !settled.next().unwrap() {
            assert_eq!(folds.fold(of, |_| {}), Fate::Fold);
        }
        drop(folds);
        // The first log after that is sent at once again.
        let mut folds = SessionFolds::new(&folders, false);
        assert_eq!(folds.fold(of, |_| {}), Fate::Send);
        drop(folds);
        lock(folders.shard(0)).tick(far, &mut |log| record(&mut out, &log));
        assert_eq!(out.pop().unwrap().1, 4);
    }

    #[test]
    fn held_templates_keep_their_place() {
        let cfg = LogsConfig {
            max_templates: 2,
            ..folding()
        };
        let folders = Arc::new(LogFolders::new(&cfg, 1));
        let of = |text: &'static [u8]| (&b"s"[..], 9, text);
        let push = |folds: &mut SessionFolds, text: &'static [u8]| folds.fold(of(text), |_| {});
        let mut folds = SessionFolds::new(&folders, false);
        assert_eq!(push(&mut folds, b"one"), Fate::Send);
        assert_eq!(push(&mut folds, b"two"), Fate::Send);
        assert_eq!(push(&mut folds, b"three"), Fate::SendUncounted);
        assert_eq!(push(&mut folds, b"one"), Fate::Fold);
        drop(folds);
        let mut folds = SessionFolds::new(&folders, false);
        assert_eq!(push(&mut folds, b"three"), Fate::Send);
        assert_eq!(push(&mut folds, b"one"), Fate::Fold);
        drop(folds);
        let mut out = Sent::new();
        lock(folders.shard(0)).drain_all(&mut |log| record(&mut out, &log));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1, 3);
    }
}
