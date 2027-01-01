//! Finds fast which of the texts that tell types apart a log has. Most logs have none or few.
//!
//! Each text is looked for by five bytes in a row that logs seldom have. These windows are in 32 groups,
//! and on some processors a few instructions tell for 64 places of a log at once whether one of any group
//! may start there. Others look at the hash of each five bytes. Such a place goes on when a table has the hash of its next eight bytes, or of five for short
//! texts, and then the text is compared.

use hwide::{Groups, MOST_TEXT, Places, WINDOW};
use std::sync::{Arc, Mutex, PoisonError};

/// The shortest text that can be looked for.
pub(super) const MIN_TEXT: usize = WINDOW;
/// Texts with so many bytes have them all from the start of their window on.
const LONG: usize = 8;
const HASH_BITS: u32 = 17;
const WORDS: usize = 1 << (HASH_BITS - 5);
/// How many lists the texts are in, as a power of two.
const LIST_BITS: u32 = 13;
/// How many sets of texts are kept for the next time settings are read.
const KEPT: usize = 4;

/// How often logs have a byte, of 65,536.
#[rustfmt::skip]
const USE: [u16; 128] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 45, 186, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 3486, 1, 3090, 5,
    3, 6, 3, 31, 39, 39, 10, 13, 981, 1136, 1234, 305,
    2192, 2364, 1756, 1114, 1209, 1093, 1021, 990, 1045, 914, 1442, 55,
    23, 1306, 26, 3, 16, 111, 30, 103, 113, 97, 77, 50,
    28, 97, 14, 10, 45, 52, 92, 62, 77, 10, 79, 154,
    255, 61, 28, 27, 7, 7, 89, 84, 18, 85, 1, 817,
    3, 3777, 922, 1893, 1899, 4481, 926, 812, 890, 2183, 246, 455,
    1358, 1015, 1746, 2013, 1155, 92, 2364, 1966, 2726, 994, 462, 340,
    118, 450, 29, 67, 29, 67, 94, 1,
];

#[derive(Debug)]
pub(super) struct Gate {
    texts: Vec<Box<[u8]>>,
    groups: Groups,
    /// One bit for each hash of eight bytes of a long text, and of five bytes of a short one.
    eight: Box<[u32; WORDS]>,
    five: Box<[u32; WORDS]>,
    /// Sorted by the hash of their first five bytes.
    parts: Vec<Part>,
    /// Where each list of `parts` starts.
    lists: Vec<u16>,
}

/// The window of a text.
#[derive(Debug, Clone, Copy)]
struct Part {
    /// Eight bytes from the start of the window, and how many bits of them the text does not have.
    next: u64,
    missing: u8,
    text: u16,
    /// Where the window starts in the text.
    at: u16,
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn hash_of_eight(bytes: u64) -> usize {
    (bytes.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (u64::BITS - HASH_BITS)) as usize
}

#[inline]
const fn hash_of_five(bytes: u64) -> usize {
    hash_of_eight(bytes << 24)
}

const fn list_of(hash_of_five: usize) -> usize {
    hash_of_five >> (HASH_BITS - LIST_BITS)
}

/// Eight bytes from `at` on, with zeros for those that `text` does not have.
#[inline]
fn eight_at(text: &[u8], at: usize) -> u64 {
    match text.get(at..).and_then(|rest| rest.first_chunk()) {
        Some(bytes) => u64::from_le_bytes(*bytes),
        None => last_at(text, at),
    }
}

/// The same near the end of `text`.
#[cold]
#[inline(never)]
fn last_at(text: &[u8], at: usize) -> u64 {
    let rest = text.get(at..).unwrap_or_default();
    let mut bytes = [0; 8];
    bytes[..rest.len()].copy_from_slice(rest);
    u64::from_le_bytes(bytes)
}

fn use_of(byte: u8) -> f64 {
    f64::from(USE.get(usize::from(byte)).copied().unwrap_or(2)) / 65536.0
}

/// The bytes that the windows of a group have at each place, each with how many have it.
#[derive(Clone)]
struct Bytes {
    counts: [[u16; 256]; WINDOW],
    /// How often a byte of a log is one of them.
    often: [f64; WINDOW],
}

impl Bytes {
    /// How much more often the group is found with this window.
    fn cost_of(&self, window: &[u8]) -> f64 {
        let (mut before, mut after) = (1.0, 1.0);
        for ((byte, counts), often) in window.iter().zip(&self.counts).zip(&self.often) {
            let is_new = counts[usize::from(*byte)] == 0;
            before *= often;
            after *= often + if is_new { use_of(*byte) } else { 0.0 };
        }
        after - before
    }

    fn add(&mut self, window: &[u8]) {
        for ((byte, counts), often) in window.iter().zip(&mut self.counts).zip(&mut self.often) {
            let count = &mut counts[usize::from(*byte)];
            if *count == 0 {
                *often += use_of(*byte);
            }
            *count += 1;
        }
    }

    fn remove(&mut self, window: &[u8]) {
        for ((byte, counts), often) in window.iter().zip(&mut self.counts).zip(&mut self.often) {
            let count = &mut counts[usize::from(*byte)];
            *count -= 1;
            if *count == 0 {
                *often -= use_of(*byte);
            }
        }
    }
}

/// Chooses a window and a group for each text, so that few places in logs look like one.
fn choose(texts: &[Box<[u8]>]) -> Vec<(usize, usize)> {
    let windows_of = |text: &[u8]| {
        let last = text.len() - if text.len() >= LONG { LONG } else { WINDOW };
        0..=last
    };
    let none = Bytes {
        counts: [[0; 256]; WINDOW],
        often: [0.0; WINDOW],
    };
    let mut groups = vec![none; Groups::COUNT];
    let mut chosen: Vec<(usize, usize)> = vec![(0, 0); texts.len()];
    // (the first ones are chosen again when the others are known)
    for round in 0..3 {
        for (text, chosen) in texts.iter().zip(&mut chosen) {
            let window = |at: usize| &text[at..at + WINDOW];
            if round > 0 {
                groups[chosen.1].remove(window(chosen.0));
            }
            let mut least = f64::MAX;
            for at in windows_of(text) {
                for (number, group) in groups.iter().enumerate() {
                    let cost = group.cost_of(window(at));
                    if cost < least {
                        (least, *chosen) = (cost, (at, number));
                    }
                }
            }
            groups[chosen.1].add(window(chosen.0));
        }
    }
    chosen
}

impl Gate {
    /// `None` when a text is too short to be looked for in this way.
    pub(super) fn new<'a>(texts: impl Iterator<Item = &'a str>) -> Option<Arc<Self>> {
        static MADE: Mutex<Vec<Arc<Gate>>> = Mutex::new(Vec::new());
        let texts: Vec<Box<[u8]>> = texts.map(|text| text.as_bytes().into()).collect();
        if texts.iter().any(|text| text.len() < MIN_TEXT) {
            return None;
        }
        let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(place) = made.iter().position(|gate| gate.texts == texts) {
            made[..=place].rotate_right(1);
            return made.first().cloned();
        }
        let gate = Arc::new(Self::make(texts)?);
        made.insert(0, Arc::clone(&gate));
        made.truncate(KEPT);
        Some(gate)
    }

    fn make(texts: Vec<Box<[u8]>>) -> Option<Self> {
        let mut groups = Groups::default();
        let (mut eight, mut five) = (Box::new([0; _]), Box::new([0; _]));
        let mut parts = Vec::with_capacity(texts.len());
        for (number, (text, (at, group))) in texts.iter().zip(choose(&texts)).enumerate() {
            groups.add(group, *text[at..].first_chunk()?);
            let next = eight_at(text, at);
            let (table, hash) = if text.len() - at >= LONG {
                (&mut eight, hash_of_eight(next))
            } else {
                (&mut five, hash_of_five(next))
            };
            table[hash / 32] |= 1 << (hash % 32);
            let part = Part {
                next,
                missing: u8::try_from(64 - 8 * (text.len() - at).min(8)).ok()?,
                text: u16::try_from(number).ok()?,
                at: u16::try_from(at).ok()?,
            };
            parts.push((hash_of_five(next), part));
        }
        parts.sort_by_key(|(hash, _)| *hash);
        let lists = (0..=1_usize << LIST_BITS)
            .map(|list| parts.partition_point(|(hash, _)| list_of(*hash) < list))
            .map(|start| u16::try_from(start).ok())
            .collect::<Option<_>>()?;
        Some(Self {
            groups,
            eight,
            five,
            parts: parts.into_iter().map(|(_, part)| part).collect(),
            lists,
            texts,
        })
    }

    /// Calls `is_enough` with the number of each text that `log` has, until it says so. A text that
    /// is there more than once is told more than once.
    pub(super) fn finds(
        &self,
        log: &[u8],
        places: &mut Places,
        mut is_enough: impl FnMut(usize) -> bool,
    ) -> bool {
        for base in (0..log.len()).step_by(MOST_TEXT) {
            let rest = &log[base..];
            let count = self.groups.find(rest, rest.len().min(MOST_TEXT), places);
            // No jump for each place, because those are hard to foresee.
            let mut known = 0;
            for n in 0..count.min(places.len()) {
                let place = places[n];
                let next = eight_at(rest, usize::from(place));
                let bit = |table: &[u32; WORDS], hash: usize| table[hash / 32] >> (hash % 32);
                let is_known =
                    bit(&self.eight, hash_of_eight(next)) | bit(&self.five, hash_of_five(next));
                places[known] = place;
                known += (is_known & 1) as usize;
            }
            let mut places = places[..known].iter();
            if places.any(|place| self.has_text(log, base + usize::from(*place), &mut is_enough)) {
                return true;
            }
        }
        false
    }

    #[inline(never)]
    fn has_text(&self, log: &[u8], at: usize, is_enough: &mut impl FnMut(usize) -> bool) -> bool {
        let next = eight_at(log, at);
        let list = list_of(hash_of_five(next));
        let range = usize::from(self.lists[list])..usize::from(self.lists[list + 1]);
        self.parts[range].iter().any(|part| {
            (part.next ^ next) << part.missing == 0 && {
                let text = &*self.texts[usize::from(part.text)];
                let start = at.checked_sub(usize::from(part.at));
                start.is_some_and(|start| log[start..].starts_with(text))
                    && is_enough(usize::from(part.text))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    const TEXTS: [&str; 10] = [
        "ms = ",
        "nginx[",
        "\"auth\"",
        "] from",
        "bytes)",
        "a = bcd",
        "\"kernel.name\":",
        "Zażółć gęślą",
        "session closed",
        "żółćż a",
    ];

    /// Whether a log has one of the texts, after a look that it finds all it has.
    fn has_one(gate: &Gate, log: &[u8]) -> bool {
        let is_in = |text: &[u8]| log.windows(text.len()).any(|part| part == text);
        let all = gate.texts.iter().enumerate();
        let has: BTreeSet<usize> = all.filter(|(_, t)| is_in(t)).map(|(n, _)| n).collect();
        let (mut found, mut places) = (BTreeSet::new(), [0; _]);
        let is_enough = gate.finds(log, &mut places, |number| {
            found.insert(number);
            false
        });
        assert!(!is_enough);
        assert_eq!(found, has, "{}", String::from_utf8_lossy(log));
        assert_eq!(gate.finds(log, &mut places, |_| true), !has.is_empty());
        !has.is_empty()
    }

    #[test]
    fn finds_each_text_at_every_place() {
        let gate = Gate::new(TEXTS.into_iter()).unwrap();
        for text in TEXTS {
            for before in (0..150).chain(1000..1040) {
                for after in [0, 1, 2, 3, 7, 40, 1100] {
                    let log = format!("{}{text}{}", "x".repeat(before), "y".repeat(after));
                    assert!(has_one(&gate, log.as_bytes()), "{log}");
                    let cut = &log.as_bytes()[..before + text.len() - 1];
                    assert!(!has_one(&gate, cut), "{log}");
                }
            }
        }
    }

    #[test]
    fn short_texts_need_another_way() {
        assert!(Gate::new(["abcdef", "abcd"].into_iter()).is_none());
        let none = Gate::new(std::iter::empty()).unwrap();
        assert!(!has_one(&none, b"some log"));
    }

    #[test]
    fn the_same_texts_are_made_ready_once() {
        let gate = || Gate::new(["only here", "and there"].into_iter()).unwrap();
        assert!(Arc::ptr_eq(&gate(), &gate()));
    }

    proptest! {
        #[test]
        fn is_right_about_any_log(
            texts in proptest::collection::vec("[abcde\\[ ]{5,14}", 1..30),
            log in "[abcde\\[ ]{0,200}",
        ) {
            let gate = Gate::new(texts.iter().map(String::as_str)).unwrap();
            let wanted = texts.iter().any(|text| log.contains(text.as_str()));
            prop_assert_eq!(has_one(&gate, log.as_bytes()), wanted);
        }

        #[test]
        fn is_right_about_any_bytes(
            texts in proptest::collection::vec("[ -~]{5,20}", 1..60),
            log in proptest::collection::vec(any::<u8>(), 0..300),
            at in 0..300_usize,
            which in 0..60_usize,
        ) {
            let gate = Gate::new(texts.iter().map(String::as_str)).unwrap();
            let text = texts[which % texts.len()].as_bytes();
            let mut with = log.clone();
            with.splice(at.min(log.len())..at.min(log.len()), text.iter().copied());
            prop_assert!(has_one(&gate, &with));
            let wanted = texts.iter().any(|t| log.windows(t.len()).any(|w| w == t.as_bytes()));
            prop_assert_eq!(has_one(&gate, &log), wanted);
        }
    }
}
