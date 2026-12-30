//! Tells fast that a log has none of the texts by which its type could be found.
//!
//! Every text is looked for by a part of it that is rare in logs. Only every second place of a log
//! is read, so each text has two parts, and the second starts one byte after the first. A place
//! goes through three checks, and few get past each: a table for the hash of four bytes, a table
//! for the hash of seven, and the bytes around the part.

use std::collections::HashMap;
use std::hash::Hash;

/// How many bytes of a part are looked for first.
const PART: usize = 4;
/// The shortest text that can be looked for.
pub(super) const MIN_TEXT: usize = PART + 1;
/// How many bytes of a part are looked for next, in a text that has as many.
const LONG_PART: usize = 7;
const HASH_BITS: u32 = 16;
const HASHES: usize = 1 << HASH_BITS;
const FACTOR: u32 = 0x9E37_79B1;
/// How many groups the parts are in, as a power of two.
const GROUP_BITS: u32 = 12;
/// How many parts of a group are compared at once. Few groups have more.
const GROUP: usize = 4;
/// How many bytes of a log are read at a time, and how many places that are.
const STEP: usize = 32;
const PLACES: usize = STEP / 2;
/// One block with the end of its last part.
type Block = [u8; STEP + PART - 2];
/// How many blocks are read before the places found in them are looked at.
const BLOCKS: usize = 16;
const MANY: usize = BLOCKS * PLACES;

/// What the table says about a hash: a part has these four bytes.
const ANY: u8 = 1;
/// A part of a text that is too short for seven bytes has these four.
const SHORT: u8 = 2;
/// A part has these seven bytes.
const LONG: u8 = 4;

#[derive(Debug)]
pub(super) struct Gate {
    marks: Box<[u8; HASHES]>,
    /// Sorted by their hash.
    parts: Vec<Part>,
    /// Where each group of `parts` starts.
    groups: Vec<u32>,
    texts: Vec<Box<[u8]>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Part {
    bytes: u32,
    /// The four bytes before the part and the four after it, and which of them the text has.
    around: u64,
    of_text: u64,
    text: u32,
    /// Where the part starts in the text.
    at: u32,
}

const fn hash(part: u32) -> usize {
    (part.wrapping_mul(FACTOR) >> (u32::BITS - HASH_BITS)) as usize
}

/// Of the first seven bytes.
#[allow(clippy::cast_possible_truncation)]
const fn long_hash(bytes: u64) -> usize {
    ((bytes << 8).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (u64::BITS - HASH_BITS)) as usize
}

const fn group_of(part: u32) -> usize {
    hash(part) >> (HASH_BITS - GROUP_BITS)
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn part_at(text: &[u8], at: usize) -> Option<u32> {
    text.get(at..)?
        .first_chunk()
        .map(|part| u32::from_le_bytes(*part))
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn eight_at(text: &[u8], at: usize) -> Option<u64> {
    text.get(at..)?
        .first_chunk()
        .map(|bytes| u64::from_le_bytes(*bytes))
}

/// The bytes around the part at `at`, with zeros for those that `text` does not have.
#[inline(always)]
#[allow(clippy::inline_always)]
fn around(text: &[u8], at: usize) -> u64 {
    let near = at
        .checked_sub(PART)
        .and_then(|start| text.get(start..)?.first_chunk::<{ 3 * PART }>());
    let ends = near.and_then(|near| Some((near.first_chunk()?, near.last_chunk()?)));
    let Some((before, after)) = ends else {
        return around_edge(text, at, |byte| byte);
    };
    u64::from(u32::from_le_bytes(*before)) | u64::from(u32::from_le_bytes(*after)) << 32
}

#[cold]
fn around_edge(text: &[u8], at: usize, of: impl Fn(u8) -> u8) -> u64 {
    let byte = |place: Option<usize>| {
        place
            .and_then(|place| text.get(place))
            .map_or(0, |b| of(*b))
    };
    u64::from_le_bytes(std::array::from_fn(|n| {
        if n < PART {
            byte((at + n).checked_sub(PART))
        } else {
            byte(Some(at + n))
        }
    }))
}

/// How often logs have a byte, very roughly.
const fn commonness(byte: u8) -> usize {
    match byte {
        b' ' | b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 5,
        b'a'..=b'z' | b'0'..=b'9' => 3,
        b'"' | b':' | b',' | b'.' | b'-' | b'/' | b'=' | b'_' => 2,
        _ => 1,
    }
}

fn count_up<K: Eq + Hash>(counts: &mut HashMap<K, usize>, key: K) {
    *counts.entry(key).or_default() += 1;
}

/// Keeps those of the first `count` places that pass a check, and says how many these are.
#[inline(always)]
#[allow(clippy::inline_always)]
fn keep(places: &mut [u16; MANY], count: usize, check: impl Fn(usize) -> bool) -> usize {
    let mut kept = 0;
    for n in 0..count.min(MANY) {
        let place = places[n];
        places[kept % MANY] = place;
        kept += usize::from(check(usize::from(place)));
    }
    kept
}

#[allow(clippy::cast_possible_truncation)]
fn plain_hashes(block: &Block) -> [u16; PLACES] {
    std::array::from_fn(|place| {
        let from = 2 * place;
        let part = [
            block[from],
            block[from + 1],
            block[from + 2],
            block[from + 3],
        ];
        hash(u32::from_le_bytes(part)) as u16
    })
}

impl Gate {
    /// `None` when a text is too short to be looked for in this way.
    pub(super) fn new<'a>(texts: impl Iterator<Item = &'a str>) -> Option<Self> {
        let texts: Vec<Box<[u8]>> = texts.map(|text| text.as_bytes().into()).collect();
        let mut uses = HashMap::new();
        for text in &texts {
            for part in text.to_ascii_lowercase().windows(PART) {
                count_up(&mut uses, part.to_vec());
            }
        }
        let mut marks = Box::<[u8; HASHES]>::try_from(vec![0; HASHES]).ok()?;
        let mut parts = Vec::new();
        for (number, text) in (0_u32..).zip(&texts) {
            let lower = text.to_ascii_lowercase();
            let is_long = text.len() > LONG_PART;
            let length = if is_long { LONG_PART } else { PART };
            // (what many texts have is also in many logs)
            let common = |at: &usize| {
                let bytes = text[*at..=at + PART].iter().map(|b| commonness(*b));
                let parts = lower[*at..=at + PART].windows(PART);
                bytes.sum::<usize>() + 5 * parts.map(|part| uses[part]).sum::<usize>()
            };
            let first = (0..text.len().checked_sub(length)?).min_by_key(common)?;
            for at in [first, first + 1] {
                let bytes = part_at(text, at)?;
                marks[hash(bytes)] |= if is_long { ANY } else { ANY | SHORT };
                if is_long {
                    let mut long = [0; 8];
                    long[..LONG_PART].copy_from_slice(text.get(at..at + LONG_PART)?);
                    marks[long_hash(u64::from_le_bytes(long))] |= LONG;
                }
                parts.push(Part {
                    bytes,
                    around: around(text, at),
                    of_text: around_edge(text, at, |_| u8::MAX),
                    text: number,
                    at: u32::try_from(at).ok()?,
                });
            }
        }
        parts.sort_unstable_by_key(|part| hash(part.bytes));
        let groups = (0..=1_usize << GROUP_BITS)
            .map(|group| parts.partition_point(|part| group_of(part.bytes) < group))
            .map(|start| u32::try_from(start).ok())
            .collect::<Option<_>>()?;
        // (so that there are enough after the start of each group)
        parts.extend([Part::default(); GROUP]);
        Some(Self {
            marks,
            parts,
            groups,
            texts,
        })
    }

    /// Whether `log` has one of the texts.
    pub(super) fn is_open(&self, log: &[u8]) -> bool {
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(x86::Scan {
                simd,
                gate: self,
                log,
            });
        }
        self.scan(log, plain_hashes)
    }

    /// `hashes` gives those of the parts at every second place of a block.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn scan(&self, log: &[u8], hashes: impl Fn(&Block) -> [u16; PLACES]) -> bool {
        let Some(last) = log.len().checked_sub(size_of::<Block>()) else {
            return (0..log.len())
                .step_by(2)
                .any(|place| self.has_text(log, place));
        };
        // (the last block starts at an even place too, and reads some places a second time)
        let last = last & !1;
        let mut places = [0; MANY];
        let mut start = 0;
        loop {
            let mut at = start;
            let mut count = 0;
            let mut is_all = false;
            for _ in 0..BLOCKS {
                let Some(block) = log.get(at..).and_then(<[u8]>::first_chunk) else {
                    return true;
                };
                for (place, hash) in hashes(block).into_iter().enumerate() {
                    #[allow(clippy::cast_possible_truncation)]
                    let place = (at - start + 2 * place) as u16;
                    places[count % MANY] = place;
                    count += usize::from(self.marks[usize::from(hash)] & ANY);
                }
                is_all = at == last;
                if is_all {
                    break;
                }
                at = (at + STEP).min(last);
            }
            // Each check goes over all places without a jump for each: those are hard to foresee.
            let count = keep(&mut places, count, |place| {
                self.may_have_part(log, start + place)
            });
            let count = keep(&mut places, count, |place| {
                self.may_have_text(log, start + place)
            });
            let mut places = places.iter().take(count);
            if places.any(|place| self.has_text(log, start + usize::from(*place))) {
                return true;
            }
            if is_all {
                return false;
            }
            start = at;
        }
    }

    /// Whether the bytes at `place` may be those of a part, going by the hash of the first seven.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn may_have_part(&self, log: &[u8], place: usize) -> bool {
        let Some(bytes) = eight_at(log, place) else {
            return true;
        };
        #[allow(clippy::cast_possible_truncation)]
        let of_four = self.marks[hash(bytes as u32) % HASHES] & SHORT;
        let of_seven = self.marks[long_hash(bytes) % HASHES] & LONG;
        (of_four | of_seven) != 0
    }

    /// Whether the bytes at `place` and around it are those of a part.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn may_have_text(&self, log: &[u8], place: usize) -> bool {
        let Some(bytes) = part_at(log, place) else {
            return false;
        };
        let around = around(log, place);
        let group = group_of(bytes);
        let (start, end) = (self.groups[group], self.groups[group + 1]);
        let parts = self.parts[start as usize..].first_chunk::<GROUP>();
        parts.is_none_or(|parts| {
            let many = (end - start) as usize > GROUP;
            parts
                .iter()
                .fold(many, |any, part| any | part.fits(bytes, around))
        })
    }

    #[inline(never)]
    fn has_text(&self, log: &[u8], place: usize) -> bool {
        let Some(bytes) = part_at(log, place) else {
            return false;
        };
        let around = around(log, place);
        let group = group_of(bytes);
        let range = self.groups[group] as usize..self.groups[group + 1] as usize;
        self.parts[range]
            .iter()
            .filter(|part| part.fits(bytes, around))
            .any(|part| {
                let start = place.checked_sub(part.at as usize);
                let text = &*self.texts[part.text as usize];
                start.is_some_and(|start| log[start..].starts_with(text))
            })
    }
}

impl Part {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    const fn fits(&self, bytes: u32, around: u64) -> bool {
        // (one comparison, so that no jump is needed)
        ((self.bytes ^ bytes) as u64 | ((self.around ^ around) & self.of_text)) == 0
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{Block, FACTOR, Gate, HASH_BITS, PLACES, STEP};
    use pulp::x86::V3;

    pub(super) struct Scan<'a> {
        pub(super) simd: V3,
        pub(super) gate: &'a Gate,
        pub(super) log: &'a [u8],
    }

    impl pulp::NullaryFnOnce for Scan<'_> {
        type Output = bool;

        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn call(self) -> bool {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let factor = avx._mm256_set1_epi32(FACTOR.cast_signed());
            self.gate.scan(self.log, |block: &Block| -> [u16; PLACES] {
                let (Some(even), Some(odd)) = (
                    block.first_chunk::<STEP>(),
                    block[2..].first_chunk::<STEP>(),
                ) else {
                    return [0; PLACES];
                };
                let even = avx2._mm256_mullo_epi32(pulp::cast(*even), factor);
                let odd = avx2._mm256_mullo_epi32(pulp::cast(*odd), factor);
                let even = avx2._mm256_srli_epi32::<{ HASH_BITS.cast_signed() }>(even);
                pulp::cast(avx2._mm256_blend_epi16::<0b1010_1010>(even, odd))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TEXTS: [&str; 7] = [
        "ms = ",
        "nginx[",
        "\"auth\"",
        "] from",
        "bytes)",
        "\"kernel.name\":",
        "Zażółć gęślą",
    ];

    #[test]
    fn finds_each_text_at_every_place() {
        let gate = Gate::new(TEXTS.into_iter()).unwrap();
        for text in TEXTS {
            for before in (0..70).chain(500..580) {
                for after in [0, 1, 2, 3, 40, 600] {
                    let log = format!("{}{text}{}", "x".repeat(before), "y".repeat(after));
                    assert!(gate.is_open(log.as_bytes()), "{log}");
                    let cut = &log.as_bytes()[..before + text.len() - 1];
                    assert!(!gate.is_open(cut), "{log}");
                }
            }
        }
    }

    #[test]
    fn short_texts_need_another_way() {
        assert!(Gate::new(["abcdef", "abcd"].into_iter()).is_none());
        assert!(!Gate::new(std::iter::empty()).unwrap().is_open(b"some log"));
    }

    proptest! {
        #[test]
        fn is_right_about_any_log(
            texts in proptest::collection::vec("[ab\\[ ]{5,10}", 1..12),
            log in "[ab\\[ ]{0,90}",
        ) {
            let gate = Gate::new(texts.iter().map(String::as_str)).unwrap();
            let has_one = texts.iter().any(|text| log.contains(text.as_str()));
            prop_assert_eq!(gate.is_open(log.as_bytes()), has_one);
            #[cfg(target_arch = "x86_64")]
            prop_assert_eq!(gate.scan(log.as_bytes(), plain_hashes), has_one);
        }
    }
}
