//! Tells fast that a log has none of the texts by which its type could be found.
//!
//! Each text is looked for by five bytes in a row that are rare in logs. The places where these can
//! start are found for 64 bytes at once: next to punctuation and capitals, of which logs have few,
//! and for the texts without any at four letters that seldom follow each other. A place goes on
//! when a table has the hash of its five bytes, and then the bytes around it are compared.

/// How many bytes of a text are looked for first.
const WINDOW: usize = 5;
/// The shortest text that can be looked for.
pub(super) const MIN_TEXT: usize = WINDOW;
const HASH_BITS: u32 = 17;
const WORDS: usize = 1 << (HASH_BITS - 6);
/// How many groups the parts are in, as a power of two.
const GROUP_BITS: u32 = 12;

const BLOCK: usize = 64;
/// Bytes before a block that are looked at with it.
const BEFORE: usize = WINDOW - 1;
/// A block with those before it, and enough after it to read eight bytes from each of its places.
type Region = [u8; BEFORE + BLOCK + 4];

/// Letters in a row that show where a text without punctuation can be.
const RUN: usize = 4;
/// Sets of bytes: a window can start with one of the first, or end with one of the second. The
/// others have the letters of a run.
const SETS: usize = 2 + RUN;
const STARTS: usize = 0;
const ENDS: usize = 1;
/// For each set, the first halves that a byte with this second half may have.
type Sets = [[u8; 16]; SETS];

/// How often logs and English text have a byte, of 65,536.
#[rustfmt::skip]
const USE: [u16; 128] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 11, 329, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 8092, 7, 113, 196,
    14, 30, 73, 9, 400, 400, 926, 72, 781, 737, 965, 739,
    500, 418, 516, 230, 179, 166, 181, 140, 152, 120, 293, 11,
    6, 121, 15, 10, 4, 327, 127, 318, 148, 209, 146, 95,
    164, 216, 49, 80, 248, 209, 115, 213, 323, 18, 245, 532,
    315, 79, 59, 126, 22, 18, 33, 100, 6, 100, 2, 499,
    2375, 3211, 520, 1677, 1866, 5024, 684, 824, 1205, 2727, 59, 526,
    2009, 922, 2493, 2995, 1078, 61, 3061, 3139, 3290, 1256, 632, 661,
    222, 493, 94, 5, 8, 5, 2, 1,
];

#[derive(Debug)]
pub(super) struct Gate {
    sets: Sets,
    /// One bit for each hash of a window.
    known: Box<[u64; WORDS]>,
    /// Sorted by the hash of their window.
    parts: Vec<Part>,
    /// Where each group of `parts` starts.
    groups: Vec<u32>,
    texts: Vec<Box<[u8]>>,
}

/// A window of a text, with the bytes around it.
#[derive(Debug, Clone, Copy)]
struct Part {
    /// Eight bytes before the window and eight from its start, and which of them the text has.
    around: [u64; 2],
    of_text: [u64; 2],
    text: u32,
    /// Where the window starts in the text.
    at: u32,
}

#[inline(always)]
#[allow(clippy::inline_always, clippy::cast_possible_truncation)]
const fn hash(bytes: u64) -> usize {
    // (only the first five)
    ((bytes << 24).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (u64::BITS - HASH_BITS)) as usize
}

const fn group_of(hash: usize) -> usize {
    hash >> (HASH_BITS - GROUP_BITS)
}

/// Eight bytes from `at` on, with zeros for those that `text` does not have.
#[inline]
fn eight_at(text: &[u8], at: usize) -> u64 {
    let rest = text.get(at..).unwrap_or_default();
    let bytes = rest.first_chunk().copied().unwrap_or_else(|| {
        let mut bytes = [0; 8];
        bytes[..rest.len()].copy_from_slice(rest);
        bytes
    });
    u64::from_le_bytes(bytes)
}

/// The eight bytes before `at` and the eight from there on.
#[inline]
fn around(text: &[u8], at: usize) -> [u64; 2] {
    let before = match at.checked_sub(8) {
        Some(start) => eight_at(text, start),
        None if at == 0 => 0,
        None => eight_at(&text[..at.min(text.len())], 0) << (8 * (8 - at)),
    };
    [before, eight_at(text, at)]
}

/// Which bytes of [`around`] a text of this length has.
#[allow(clippy::cast_possible_truncation)]
fn covered(length: usize, at: usize) -> [u64; 2] {
    let bytes = |count: usize| {
        u64::MAX
            .checked_shr(64 - 8 * count.min(8) as u32)
            .unwrap_or(0)
    };
    let before = bytes(at);
    [
        before.checked_shl(64 - 8 * at.min(8) as u32).unwrap_or(0),
        bytes(length - at),
    ]
}

const fn has(sets: &Sets, set: usize, byte: u8) -> bool {
    byte < 128 && sets[set][(byte & 15) as usize] >> (byte >> 4) & 1 == 1
}

const fn add(sets: &mut Sets, set: usize, byte: u8) {
    sets[set][(byte & 15) as usize] |= 1 << (byte >> 4);
}

fn use_of(byte: u8) -> f64 {
    f64::from(USE.get(usize::from(byte)).copied().unwrap_or(64)) / 65536.0
}

/// Bytes by which a window can start or end, each with the set that it would be in.
fn edges(text: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let ascii = text.iter().enumerate().filter(|(_, b)| b.is_ascii());
    ascii.flat_map(|(at, &byte)| {
        let starts = (at + WINDOW <= text.len()).then_some((STARTS, byte));
        let ends = (at + 1 >= WINDOW).then_some((ENDS, byte));
        starts.into_iter().chain(ends)
    })
}

/// Chooses few and rare bytes, so that each text that has punctuation or a capital has a window that
/// starts or ends with one of them. Returns the texts without.
fn choose_edges(texts: &[Box<[u8]>], sets: &mut Sets) -> Vec<usize> {
    let is_letter = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b' ';
    let mut with = vec![Vec::new(); 256];
    let mut without = Vec::new();
    for (number, text) in texts.iter().enumerate() {
        let mut edges: Vec<_> = edges(text).filter(|(_, b)| !is_letter(*b)).collect();
        edges.sort_unstable();
        edges.dedup();
        for &(set, byte) in &edges {
            with[2 * usize::from(byte) + set].push(number);
        }
        if edges.is_empty() {
            without.push(number);
        }
    }
    // Always the one next that covers most texts for how common it is.
    let mut covered = vec![0_u32; texts.len()];
    let mut chosen = Vec::new();
    let byte_of = |edge: usize| u8::try_from(edge / 2).unwrap_or(u8::MAX);
    loop {
        let worth = |edge: usize| {
            let new = with[edge].iter().filter(|&&text| covered[text] == 0);
            f64::from(u32::try_from(new.count()).unwrap_or(u32::MAX)) / use_of(byte_of(edge))
        };
        let best = (0..with.len())
            .map(|edge| (edge, worth(edge)))
            .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
        let Some((edge, worth)) = best else { break };
        if worth <= 0.0 {
            break;
        }
        with[edge].iter().for_each(|&text| covered[text] += 1);
        chosen.push(edge);
    }
    // Those chosen later can make an earlier one needless.
    chosen.sort_by(|a, b| use_of(byte_of(*b)).total_cmp(&use_of(byte_of(*a))));
    for edge in chosen {
        if with[edge].iter().all(|&text| covered[text] > 1) {
            with[edge].iter().for_each(|&text| covered[text] -= 1);
        } else {
            add(sets, edge % 2, byte_of(edge));
        }
    }
    without
}

/// Chooses a run of letters in each of these texts, so that few logs have one like them.
fn choose_runs(texts: &[Box<[u8]>], numbers: &[usize], sets: &mut Sets) -> Option<()> {
    let runs_of = |number: usize| {
        let text = &texts[number];
        let runs = text.windows(WINDOW).filter_map(|w| w.first_chunk::<RUN>());
        runs.filter(|run| run.is_ascii())
    };
    let mut counts = [[0_u32; 128]; RUN];
    let mut sums = [0.0; RUN];
    let mut chosen: Vec<Option<[u8; RUN]>> = vec![None; numbers.len()];
    // (the first ones are chosen again when the others are known)
    for _ in 0..4 {
        for (&number, chosen) in numbers.iter().zip(&mut chosen) {
            if let Some(old) = chosen {
                for (n, byte) in old.iter().enumerate() {
                    counts[n][usize::from(*byte)] -= 1;
                    if counts[n][usize::from(*byte)] == 0 {
                        sums[n] -= use_of(*byte);
                    }
                }
            }
            let new = |n: usize, byte: u8| match counts[n][usize::from(byte)] {
                0 => use_of(byte),
                _ => 0.0,
            };
            let cost = |run: &[u8; RUN]| {
                let all = run.iter().enumerate().map(|(n, b)| sums[n] + new(n, *b));
                all.product::<f64>()
            };
            let best = runs_of(number).min_by(|a, b| cost(a).total_cmp(&cost(b)));
            *chosen = best.copied();
            for (n, byte) in best.into_iter().flatten().enumerate() {
                let count = &mut counts[n][usize::from(*byte)];
                if *count == 0 {
                    sums[n] += use_of(*byte);
                }
                *count += 1;
            }
        }
    }
    for (&number, chosen) in numbers.iter().zip(&chosen) {
        if let Some(run) = chosen {
            for (n, byte) in run.iter().enumerate() {
                add(sets, ENDS + 1 + n, *byte);
            }
        } else {
            let (set, byte) =
                edges(&texts[number]).min_by(|a, b| use_of(a.1).total_cmp(&use_of(b.1)))?;
            add(sets, set, byte);
        }
    }
    Some(())
}

/// Where `sets` find the text, at the window that is the rarest in logs.
fn best_window(text: &[u8], sets: &Sets) -> Option<usize> {
    let is_found = |window: &[u8]| {
        let run = window.iter().take(RUN).enumerate();
        has(sets, STARTS, window[0])
            || has(sets, ENDS, window[WINDOW - 1])
            || run.into_iter().all(|(n, b)| has(sets, ENDS + 1 + n, *b))
    };
    let windows = text.windows(WINDOW).enumerate();
    windows
        .filter(|(_, window)| is_found(window))
        .map(|(at, window)| (at, window.iter().map(|b| use_of(*b)).product::<f64>()))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(at, _)| at)
}

/// Tells which bytes of a block are in which set.
trait Marks {
    fn of(&self, block: &[u8; BLOCK]) -> [u64; SETS];
}

struct PlainMarks<'a>(&'a Sets);

impl Marks for PlainMarks<'_> {
    fn of(&self, block: &[u8; BLOCK]) -> [u64; SETS] {
        std::array::from_fn(|set| {
            let bits = block.iter().enumerate();
            bits.fold(0, |all, (n, byte)| {
                all | u64::from(has(self.0, set, *byte)) << n
            })
        })
    }
}

/// A block at the start or the end of a log, with zeros around it.
#[cold]
fn at_the_edge(log: &[u8], base: usize) -> Region {
    let mut region = [0; size_of::<Region>()];
    let skip = BEFORE.saturating_sub(base);
    let from = base.saturating_sub(BEFORE);
    for (to, byte) in region[skip..].iter_mut().zip(&log[from..]) {
        *to = *byte;
    }
    region
}

impl Gate {
    /// `None` when a text cannot be looked for in this way, because it is too short.
    pub(super) fn new<'a>(texts: impl Iterator<Item = &'a str>) -> Option<Self> {
        let texts: Vec<Box<[u8]>> = texts.map(|text| text.as_bytes().into()).collect();
        if texts.iter().any(|text| text.len() < MIN_TEXT) {
            return None;
        }
        let mut sets = Sets::default();
        let without = choose_edges(&texts, &mut sets);
        choose_runs(&texts, &without, &mut sets)?;
        let mut known = Box::<[u64; WORDS]>::try_from(vec![0; WORDS]).ok()?;
        let mut parts = Vec::with_capacity(texts.len());
        for (number, text) in (0_u32..).zip(&texts) {
            let at = best_window(text, &sets)?;
            let around = around(text, at);
            let hash = hash(around[1]);
            known[hash / 64] |= 1 << (hash % 64);
            let of_text = covered(text.len(), at);
            let part = Part {
                around,
                of_text,
                text: number,
                at: u32::try_from(at).ok()?,
            };
            parts.push((hash, part));
        }
        parts.sort_by_key(|(hash, _)| *hash);
        let groups = (0..=1_usize << GROUP_BITS)
            .map(|group| parts.partition_point(|(hash, _)| group_of(*hash) < group))
            .map(|start| u32::try_from(start).ok())
            .collect::<Option<_>>()?;
        Some(Self {
            sets,
            known,
            parts: parts.into_iter().map(|(_, part)| part).collect(),
            groups,
            texts,
        })
    }

    /// Whether `log` has one of the texts.
    pub(super) fn is_open(&self, log: &[u8]) -> bool {
        self.finds(log, |_| true)
    }

    /// Calls `is_enough` with the number of each text that `log` has, until it says so.
    pub(super) fn finds(&self, log: &[u8], mut is_enough: impl FnMut(usize) -> bool) -> bool {
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(x86::Scan512 {
                simd,
                gate: self,
                log,
                is_enough: &mut is_enough,
            });
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(x86::Scan256 {
                simd,
                gate: self,
                log,
                is_enough: &mut is_enough,
            });
        }
        self.scan(log, PlainMarks(&self.sets), &mut is_enough)
    }

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        clippy::cast_possible_truncation,
        clippy::needless_pass_by_value
    )]
    fn scan(
        &self,
        log: &[u8],
        marks: impl Marks,
        is_enough: &mut impl FnMut(usize) -> bool,
    ) -> bool {
        let mut last = [0; SETS];
        let mut last_runs = 0;
        let mut places = [0_u8; BLOCK];
        for base in (0..log.len()).step_by(BLOCK) {
            let from = base.wrapping_sub(BEFORE);
            let padded;
            let region: &Region =
                if let Some(region) = log.get(from..).and_then(<[u8]>::first_chunk) {
                    region
                } else {
                    padded = at_the_edge(log, base);
                    &padded
                };
            let Some(block) = region[BEFORE..].first_chunk() else {
                return true;
            };
            let now = marks.of(block);
            // Bit N of each is about a window that ends with byte N of the block.
            let back = |set: usize, by: u32| now[set] << by | last[set] >> (u64::BITS - by);
            let runs = now[ENDS + 4] & back(ENDS + 3, 1) & back(ENDS + 2, 2) & back(ENDS + 1, 3);
            let mut left =
                back(STARTS, BEFORE as u32) | now[ENDS] | runs << 1 | last_runs >> (u64::BITS - 1);
            (last, last_runs) = (now, runs);
            // No jump for each place, because those are hard to foresee.
            let mut count = 0;
            while left != 0 {
                let place = left.trailing_zeros() as usize % BLOCK;
                left &= left - 1;
                let bytes = region[place..].first_chunk().copied().unwrap_or_default();
                let hash = hash(u64::from_le_bytes(bytes));
                places[count % BLOCK] = place as u8;
                count += (self.known[hash / 64 % WORDS] >> (hash % 64)) as usize & 1;
            }
            let places = places.iter().take(count);
            if count > 0
                && places
                    .into_iter()
                    .any(|p| self.has_text(log, from, usize::from(*p), is_enough))
            {
                return true;
            }
        }
        false
    }

    #[inline(never)]
    fn has_text(
        &self,
        log: &[u8],
        from: usize,
        place: usize,
        is_enough: &mut impl FnMut(usize) -> bool,
    ) -> bool {
        // (the first block has bytes before the log)
        let at = from.wrapping_add(place);
        if at >= log.len() {
            return false;
        }
        let around = around(log, at);
        let group = group_of(hash(around[1]));
        let range = self.groups[group] as usize..self.groups[group + 1] as usize;
        self.parts[range].iter().any(|part| {
            part.fits(around) && {
                let start = at.checked_sub(part.at as usize);
                let text = &*self.texts[part.text as usize];
                start.is_some_and(|start| log[start..].starts_with(text))
                    && is_enough(part.text as usize)
            }
        })
    }
}

impl Part {
    #[inline]
    const fn fits(&self, around: [u64; 2]) -> bool {
        let [before, after] = around;
        (self.around[0] ^ before) & self.of_text[0] | (self.around[1] ^ after) & self.of_text[1]
            == 0
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{BLOCK, Gate, Marks, SETS};
    use core::arch::x86_64::{__m128i, __m256i, __m512i};
    use pulp::x86::{V3, V4};

    /// One bit for each first half of an ASCII byte.
    const FIRST_HALVES: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0];

    // (Every function here has to become part of the one that turns these instructions on. That is
    // why there are no closures.)

    /// 64 bytes at once.
    #[derive(Clone, Copy)]
    struct Marks512 {
        simd: V4,
        sets: [__m512i; SETS],
        first: __m512i,
        low: __m512i,
    }

    impl Marks for Marks512 {
        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn of(&self, block: &[u8; BLOCK]) -> [u64; SETS] {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let text: __m512i = pulp::cast(*block);
            let top = all._mm512_and_si512(bytes._mm512_srli_epi16::<4>(text), self.low);
            let first = bytes._mm512_shuffle_epi8(self.first, top);
            let mut marks = [0; SETS];
            let mut set = 0;
            while set < SETS {
                // (bytes from 0x80 get no bits here)
                let second = bytes._mm512_shuffle_epi8(self.sets[set], text);
                marks[set] = bytes._mm512_test_epi8_mask(second, first);
                set += 1;
            }
            marks
        }
    }

    pub(super) struct Scan512<'a, F> {
        pub(super) simd: V4,
        pub(super) gate: &'a Gate,
        pub(super) log: &'a [u8],
        pub(super) is_enough: &'a mut F,
    }

    impl<F: FnMut(usize) -> bool> pulp::NullaryFnOnce for Scan512<'_, F> {
        type Output = bool;

        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn call(self) -> bool {
            let all = self.simd.avx512f;
            let mut sets = [all._mm512_setzero_si512(); SETS];
            let mut set = 0;
            while set < SETS {
                sets[set] = all._mm512_broadcast_i32x4(pulp::cast(self.gate.sets[set]));
                set += 1;
            }
            let marks = Marks512 {
                simd: self.simd,
                sets,
                first: all._mm512_broadcast_i32x4(pulp::cast::<[u8; 16], __m128i>(FIRST_HALVES)),
                low: all._mm512_set1_epi8(0x0F),
            };
            self.gate.scan(self.log, marks, self.is_enough)
        }
    }

    /// 32 bytes at once.
    #[derive(Clone, Copy)]
    struct Marks256 {
        simd: V3,
        sets: [__m256i; SETS],
        first: __m256i,
        low: __m256i,
    }

    impl Marks256 {
        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn half(&self, text: __m256i, marks: &mut [u64; SETS], shift: u32) {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let top = avx2._mm256_and_si256(avx2._mm256_srli_epi16::<4>(text), self.low);
            let first = avx2._mm256_shuffle_epi8(self.first, top);
            let mut set = 0;
            while set < SETS {
                let second = avx2._mm256_shuffle_epi8(self.sets[set], text);
                let found = avx2._mm256_and_si256(second, first);
                let is_none = avx2._mm256_cmpeq_epi8(found, avx._mm256_setzero_si256());
                let found = !avx2._mm256_movemask_epi8(is_none).cast_unsigned();
                marks[set] |= u64::from(found) << shift;
                set += 1;
            }
        }
    }

    impl Marks for Marks256 {
        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn of(&self, block: &[u8; BLOCK]) -> [u64; SETS] {
            let [low, high]: [__m256i; 2] = pulp::cast(*block);
            let mut marks = [0; SETS];
            self.half(low, &mut marks, 0);
            self.half(high, &mut marks, 32);
            marks
        }
    }

    pub(super) struct Scan256<'a, F> {
        pub(super) simd: V3,
        pub(super) gate: &'a Gate,
        pub(super) log: &'a [u8],
        pub(super) is_enough: &'a mut F,
    }

    impl<F: FnMut(usize) -> bool> pulp::NullaryFnOnce for Scan256<'_, F> {
        type Output = bool;

        #[inline(always)]
        #[allow(clippy::inline_always)]
        fn call(self) -> bool {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let mut sets = [avx._mm256_setzero_si256(); SETS];
            let mut set = 0;
            while set < SETS {
                sets[set] = avx2._mm256_broadcastsi128_si256(pulp::cast(self.gate.sets[set]));
                set += 1;
            }
            let first = pulp::cast::<[u8; 16], __m128i>(FIRST_HALVES);
            let marks = Marks256 {
                simd: self.simd,
                sets,
                first: avx2._mm256_broadcastsi128_si256(first),
                low: avx._mm256_set1_epi8(0x0F),
            };
            self.gate.scan(self.log, marks, self.is_enough)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TEXTS: [&str; 9] = [
        "ms = ",
        "nginx[",
        "\"auth\"",
        "] from",
        "bytes)",
        "\"kernel.name\":",
        "Zażółć gęślą",
        "session closed",
        "żółćż a",
    ];

    fn all_ways(gate: &Gate, log: &[u8]) -> bool {
        let is_open = gate.is_open(log);
        let plain = gate.scan(log, PlainMarks(&gate.sets), &mut |_| true);
        assert_eq!(is_open, plain, "{}", String::from_utf8_lossy(log));
        let mut found = std::collections::BTreeSet::new();
        let is_enough = gate.finds(log, |number| {
            found.insert(number);
            false
        });
        assert!(!is_enough);
        let is_in = |text: &[u8]| log.windows(text.len()).any(|part| part == text);
        let all = gate.texts.iter().enumerate();
        let has: Vec<usize> = all.filter(|(_, t)| is_in(t)).map(|(n, _)| n).collect();
        assert_eq!(found.iter().copied().collect::<Vec<_>>(), has);
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V3::try_new() {
            let scan = x86::Scan256 {
                simd,
                gate,
                log,
                is_enough: &mut |_| true,
            };
            assert_eq!(is_open, simd.vectorize(scan));
        }
        is_open
    }

    #[test]
    fn finds_each_text_at_every_place() {
        let gate = Gate::new(TEXTS.into_iter()).unwrap();
        for text in TEXTS {
            for before in (0..150).chain(500..580) {
                for after in [0, 1, 2, 3, 7, 40, 600] {
                    let log = format!("{}{text}{}", "x".repeat(before), "y".repeat(after));
                    assert!(all_ways(&gate, log.as_bytes()), "{log}");
                    let cut = &log.as_bytes()[..before + text.len() - 1];
                    assert!(!all_ways(&gate, cut), "{log}");
                }
            }
        }
    }

    #[test]
    fn short_texts_need_another_way() {
        assert!(Gate::new(["abcdef", "abcd"].into_iter()).is_none());
        assert!(Gate::new(["żółćżółć"].into_iter()).is_none());
        assert!(!Gate::new(std::iter::empty()).unwrap().is_open(b"some log"));
    }

    proptest! {
        #[test]
        fn is_right_about_any_log(
            texts in proptest::collection::vec("[abcde\\[ ]{5,14}", 1..30),
            log in "[abcde\\[ ]{0,200}",
        ) {
            let gate = Gate::new(texts.iter().map(String::as_str)).unwrap();
            let has_one = texts.iter().any(|text| log.contains(text.as_str()));
            prop_assert_eq!(all_ways(&gate, log.as_bytes()), has_one);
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
            prop_assert!(all_ways(&gate, &with));
            let has_one = texts.iter().any(|t| log.windows(t.len()).any(|w| w == t.as_bytes()));
            prop_assert_eq!(all_ways(&gate, &log), has_one);
        }
    }
}
