//! Word index stored inside every archived file.
//!
//! The rows of a file are split into chunks of [`CHUNK_ROWS`] rows, the same size as the Parquet
//! pages. Every chunk has a filter of its words, trace ids and service names. The filters are
//! stored segment by segment across all chunks, so one small read (256 bytes per chunk) tells
//! which chunks of a file can hold a word, and only those pages are read and decoded.
//!
//! A word is a run of ASCII letters, digits and `_`, compared without case. The filter can say
//! "maybe" for a word that is not there (about 1 in 65,000), but never "no" for a word that is.
//!
//! The filter is a homogeneous ribbon filter (Dillinger, Hübschle-Schneider, Sanders, Walzer:
//! "Fast Succinct Retrieval and Approximate Membership Using Ribbon"). It is a table of slots with
//! [`COLUMNS`] bits each. A key picks some of [`WINDOW`] slots in a row, and the table is solved so
//! that these slots have an even number of ones in every column. For another key that is chance.
//!
//! The bytes sit between the row group and the footer. Other Parquet readers skip them.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::ops::Range;

/// Parquet key/value metadata key that says where the v1 index is and how it is laid out.
pub const WORD_INDEX_META_KEY: &str = "hallow.word_index.v1";
/// Parquet key/value metadata key for the v2 index (8-byte-at-a-time word hash).
pub const WORD_INDEX_META_KEY_V2: &str = "hallow.word_index.v2";
/// Rows per chunk, and the row limit of a Parquet page.
pub const CHUNK_ROWS: usize = 2048;

/// Word-hash version stored in a Parquet file's word index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordIndexVersion {
    /// Legacy byte-at-a-time FNV-1a word hash (`hallow.word_index.v1`).
    V1,
    /// 8-byte-at-a-time multiply-mix word hash (`hallow.word_index.v2`).
    V2,
}

impl WordIndexVersion {
    /// Parquet key/value metadata key for this index version.
    pub const fn meta_key(self) -> &'static str {
        match self {
            Self::V1 => WORD_INDEX_META_KEY,
            Self::V2 => WORD_INDEX_META_KEY_V2,
        }
    }
}

/// Slots a key can pick from, and slots per segment.
const WINDOW: usize = u64::BITS as usize;
/// Bits per slot.
const COLUMNS: usize = 16;
/// One segment of one chunk: a `u64` with the bits of all its slots for every column.
const SEGMENT_BYTES: usize = COLUMNS * 8;
const HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;
const HASH_PRIME: u64 = 0x0000_0100_0000_01b3;
const V2_SEED: u64 = 0xA076_1D64_78BD_642F;
const V2_SECRET1: u64 = 0xE703_7ED1_A0B4_28DB;
const V2_SECRET2: u64 = 0x8EBC_6AF0_9C88_C6E3;
const FOLD_MASK_U64: u64 = 0x2020_2020_2020_2020;
/// Lowercase byte for a word byte, `0` for a separator.
const FOLD: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut b = 0u8;
    loop {
        if b.is_ascii_alphanumeric() || b == b'_' {
            table[b as usize] = b.to_ascii_lowercase();
        }
        if b == u8::MAX {
            break;
        }
        b += 1;
    }
    table
};

/// `true` when `b` is part of a word.
#[inline]
pub fn is_word_byte(b: u8) -> bool {
    FOLD[usize::from(b)] != 0
}

const fn finish_hash(mut h: u64) -> u64 {
    h = (h ^ (h >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 29)
}

/// The lowercase byte when `b` is part of a word, else 0.
#[inline]
pub fn fold(b: u8) -> u8 {
    FOLD[usize::from(b)]
}

/// Call `f` with the v1 key of every word in `text`.
#[inline]
pub fn for_each_word(text: &[u8], mut f: impl FnMut(u64)) {
    for_each_word_slice(text, |word| f(hash_word_v1(word)));
}

/// Call `f` with the v2 key of every word in `text`.
#[inline]
pub fn for_each_word_v2(text: &[u8], mut f: impl FnMut(u64)) {
    for_each_word_slice(text, |word| f(hash_word_v2(word)));
}

#[inline]
fn hash_word_v1(word: &[u8]) -> u64 {
    let mut h = HASH_SEED;
    for &b in word {
        h = (h ^ u64::from(fold(b))).wrapping_mul(HASH_PRIME);
    }
    finish_hash(h)
}

#[inline]
fn mum(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    #[allow(clippy::cast_possible_truncation)]
    let (low, high) = (product as u64, (product >> 64) as u64);
    low ^ high
}

/// Pack a 1..=8-byte ASCII word into little-endian folded bytes (`b | 0x20`), zero-padded.
/// For ASCII word bytes `[0-9A-Za-z_]`, `b | 0x20` is non-zero and injective (`0-9` -> `0x30..=0x39`,
/// letters -> `0x61..=0x7A`, `_` -> `0x7F`), so this representation is lossless.
#[inline]
fn pack_short_word(word: &[u8]) -> u64 {
    let len = word.len();
    match len {
        8 => {
            u64::from_le_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]) | FOLD_MASK_U64
        }
        4..=7 => {
            let lo = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            let hi =
                u32::from_le_bytes([word[len - 4], word[len - 3], word[len - 2], word[len - 1]]);
            let raw = u64::from(lo) | (u64::from(hi) << ((len - 4) * 8));
            raw | (FOLD_MASK_U64 >> ((8 - len) * 8))
        }
        2..=3 => {
            let lo = u16::from_le_bytes([word[0], word[1]]);
            let hi = u64::from(word[len - 1]) << ((len - 1) * 8);
            (u64::from(lo) | hi) | (FOLD_MASK_U64 >> ((8 - len) * 8))
        }
        1 => u64::from(word[0] | 0x20),
        _ => 0,
    }
}

#[inline]
fn hash_short_v2(packed: u64) -> u64 {
    mum(packed ^ V2_SEED, V2_SECRET1)
}

#[inline]
fn hash_word_v2(word: &[u8]) -> u64 {
    if word.len() <= 8 {
        return hash_short_v2(pack_short_word(word));
    }
    let mut h = V2_SEED ^ (word.len() as u64).wrapping_mul(V2_SECRET2);
    let (chunks, tail) = word.as_chunks::<8>();
    for chunk in chunks {
        let v = u64::from_le_bytes(*chunk) | FOLD_MASK_U64;
        h = mum(h ^ v, V2_SECRET1);
    }
    if !tail.is_empty() {
        h = mum(h ^ pack_short_word(tail), V2_SECRET2);
    }
    mum(h, V2_SEED ^ V2_SECRET1)
}

/// Split `text` into maximal ASCII word runs (`[0-9A-Za-z_]`) using SIMD bitmasks.
#[inline]
fn for_each_word_slice<'a>(text: &'a [u8], mut f: impl FnMut(&'a [u8])) {
    if text.len() < 16 {
        let mut start = None;
        for (i, &b) in text.iter().enumerate() {
            if is_word_byte(b) {
                start.get_or_insert(i);
            } else if let Some(s) = start.take() {
                f(&text[s..i]);
            }
        }
        if let Some(s) = start {
            f(&text[s..]);
        }
        return;
    }
    let (blocks, rest) = text.as_chunks::<64>();
    let mut masks = [0u64; 64];
    let mut word_start: Option<usize> = None;
    let mut base = 0usize;
    for group in blocks.chunks(64) {
        let group_masks = &mut masks[..group.len()];
        crate::byte_marks::word_masks(group, group_masks);
        for &mask in &*group_masks {
            drain_word_mask(text, base, mask, &mut word_start, &mut f);
            base += 64;
        }
    }
    if !rest.is_empty() {
        let mut tail = [0u8; 64];
        tail[..rest.len()].copy_from_slice(rest);
        let mask = crate::byte_marks::word_mask_64(&tail);
        drain_word_mask(text, base, mask, &mut word_start, &mut f);
    }
    if let Some(s) = word_start {
        f(&text[s..]);
    }
}

#[inline]
fn drain_word_mask<'a>(
    text: &'a [u8],
    base: usize,
    mut mask: u64,
    word_start: &mut Option<usize>,
    f: &mut impl FnMut(&'a [u8]),
) {
    if let Some(start) = *word_start {
        if mask == u64::MAX {
            return;
        }
        let end_in_block = (!mask).trailing_zeros() as usize;
        f(&text[start..base + end_in_block]);
        *word_start = None;
        mask &= u64::MAX << end_in_block;
    }
    while mask != 0 {
        let s = mask.trailing_zeros() as usize;
        let ones = (mask >> s).trailing_ones() as usize;
        let end = s + ones;
        if end == 64 {
            *word_start = Some(base + s);
            return;
        }
        f(&text[base + s..base + end]);
        mask &= u64::MAX << end;
    }
}

/// The key of a trace id by its first 16 bytes. `None` when it is shorter.
pub fn trace_id_key(id: &[u8]) -> Option<u64> {
    let (hi, rest) = id.split_first_chunk::<8>()?;
    let lo = rest.first_chunk::<8>()?;
    let lo = finish_hash(u64::from_le_bytes(*lo));
    Some(finish_hash(u64::from_le_bytes(*hi) ^ lo.rotate_left(17)))
}

/// The key of an exact service name.
pub fn service_key(name: &[u8]) -> u64 {
    let step = |h: u64, &b: &u8| (h ^ u64::from(b)).wrapping_mul(HASH_PRIME);
    finish_hash(name.iter().fold(!HASH_SEED, step))
}

/// The words are already hashed, but anyone can work out that hash. A secret number is mixed in, so
/// that nobody can write logs whose words all end up in one place of the set.
#[derive(Clone)]
struct Secret(u64);

impl BuildHasher for Secret {
    type Hasher = Self;
    fn build_hasher(&self) -> Self {
        self.clone()
    }
}

impl Hasher for Secret {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {}
    fn write_u64(&mut self, v: u64) {
        let product = u128::from(v ^ self.0) * 0x9E37_79B9_7F4A_7C15;
        #[allow(clippy::cast_possible_truncation)]
        let (low, high) = (product as u64, (product >> 64) as u64);
        self.0 = low ^ high;
    }
}

type WordSet = HashSet<u64, Secret>;

/// A chunk with this many different words is not indexed: every search looks into it.
const MOST_WORDS: usize = 1 << 18;
const SHORT_CACHE_SIZE: usize = 1024;
const SHORT_CACHE_MASK: u64 = 1023;
const RECENT_KEYS_SIZE: usize = 512;
const RECENT_KEYS_MASK: u64 = 511;

/// Collects the words of a file, row by row.
pub struct WordIndexBuilder {
    version: WordIndexVersion,
    all_keys: Vec<u64>,
    chunk_starts: Vec<usize>,
    active_set: WordSet,
    /// Lossless cache of 1..=8-byte folded words seen in the current chunk (`0` = empty).
    seen_short: Box<[u64; SHORT_CACHE_SIZE]>,
    /// Direct-mapped cache of recent keys inserted into `active_set` (`0` = empty).
    recent_keys: Box<[u64; RECENT_KEYS_SIZE]>,
    /// Whether entries in `seen_short` have also been recorded in the caller's `TrigramSet`.
    chunk_has_trigrams: bool,
    rows: usize,
    secret: Secret,
    solve_rows: Vec<u64>,
}

impl Default for WordIndexBuilder {
    fn default() -> Self {
        Self::with_version(WordIndexVersion::V1)
    }
}

impl std::fmt::Debug for WordIndexBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WordIndexBuilder")
            .field("version", &self.version)
            .field("rows", &self.rows)
            .finish_non_exhaustive()
    }
}

impl WordIndexBuilder {
    /// Create a builder using the v2 8-byte word hash (`hallow.word_index.v2`).
    pub fn v2() -> Self {
        Self::with_version(WordIndexVersion::V2)
    }

    /// Create a builder for a specific word-index version.
    pub fn with_version(version: WordIndexVersion) -> Self {
        let secret = Secret(RandomState::new().hash_one(0));
        Self {
            version,
            all_keys: Vec::new(),
            chunk_starts: Vec::new(),
            active_set: WordSet::with_hasher(secret.clone()),
            seen_short: Box::new([0u64; SHORT_CACHE_SIZE]),
            recent_keys: Box::new([0u64; RECENT_KEYS_SIZE]),
            chunk_has_trigrams: false,
            rows: 0,
            secret,
            solve_rows: Vec::new(),
        }
    }

    /// Version of word hashes written by this builder.
    pub const fn version(&self) -> WordIndexVersion {
        self.version
    }

    /// Clear collected rows while retaining bounded internal buffers for reuse across files.
    pub(crate) fn reset(&mut self) {
        self.all_keys.clear();
        if self.all_keys.capacity() > (1 << 20) {
            self.all_keys.shrink_to(1 << 18);
        }
        self.chunk_starts.clear();
        self.active_set.clear();
        if self.active_set.capacity() > (1 << 17) {
            self.active_set = WordSet::with_hasher(self.secret.clone());
        }
        self.seen_short.fill(0);
        self.recent_keys.fill(0);
        self.chunk_has_trigrams = false;
        self.rows = 0;
        if self.solve_rows.capacity() > (1 << 18) {
            self.solve_rows.shrink_to(1 << 16);
        }
    }

    fn flush_active_chunk(&mut self) {
        self.chunk_starts.push(self.all_keys.len());
        self.all_keys.extend(self.active_set.drain());
        self.seen_short.fill(0);
        self.recent_keys.fill(0);
        self.chunk_has_trigrams = false;
    }

    #[inline]
    fn chunk_slice(&self, chunk: usize) -> &[u64] {
        let start = self.chunk_starts[chunk];
        let end = self
            .chunk_starts
            .get(chunk + 1)
            .copied()
            .unwrap_or(self.all_keys.len());
        &self.all_keys[start..end]
    }

    #[cfg(test)]
    fn chunk_len(&self, chunk: usize) -> usize {
        if chunk < self.chunk_starts.len() {
            self.chunk_slice(chunk).len()
        } else if chunk == self.chunk_starts.len() && self.rows > 0 {
            self.active_set.len()
        } else {
            0
        }
    }

    /// Start the next row. Every row of the file has to be started, also an empty one.
    pub fn next_row(&mut self) {
        if self.rows > 0 && self.rows.is_multiple_of(CHUNK_ROWS) {
            self.flush_active_chunk();
        }
        self.rows += 1;
    }

    /// Add a key to the current row.
    #[inline]
    pub fn add_key(&mut self, key: u64) {
        if self.rows == 0 || self.active_set.len() >= MOST_WORDS {
            return;
        }
        if key != 0 {
            let slot = usize::try_from(key & RECENT_KEYS_MASK).unwrap_or(0);
            if self.recent_keys[slot] == key {
                return;
            }
            self.recent_keys[slot] = key;
        }
        self.active_set.insert(key);
    }

    /// Add the words of a text to the current row.
    pub fn add_text(&mut self, text: &[u8]) {
        self.add_text_with_trigrams(text, None);
    }

    /// Add the words of `text` to the current row, and when `trigrams` is `Some`, record every
    /// word's 3-byte trigrams in the same SIMD pass.
    pub(crate) fn add_text_with_trigrams(
        &mut self,
        text: &[u8],
        mut trigrams: Option<&mut crate::search_index::TrigramSet>,
    ) {
        if self.rows == 0 {
            if let Some(t) = trigrams {
                t.add_text(text);
            }
            return;
        }
        if trigrams.is_some() && !self.chunk_has_trigrams {
            self.seen_short.fill(0);
            self.chunk_has_trigrams = true;
        }
        let version = self.version;
        for_each_word_slice(text, |word| {
            if word.len() <= 8 {
                let packed = pack_short_word(word);
                let slot = usize::try_from(
                    (packed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) & SHORT_CACHE_MASK,
                )
                .unwrap_or(0);
                if self.seen_short[slot] == packed {
                    return;
                }
                self.seen_short[slot] = packed;
                if let Some(t) = trigrams.as_deref_mut() {
                    t.add_short_folded(packed, word.len());
                }
                if self.active_set.len() < MOST_WORDS {
                    let key = match version {
                        WordIndexVersion::V2 => hash_short_v2(packed),
                        WordIndexVersion::V1 => hash_word_v1(word),
                    };
                    self.active_set.insert(key);
                }
                return;
            }
            // Long words always update trigrams unconditionally so a colliding trace_id key
            // in `recent_keys` can never hide a word from the file-level trigram bloom filter.
            if let Some(t) = trigrams.as_deref_mut() {
                t.add_word_bytes(word);
            }
            if self.active_set.len() < MOST_WORDS {
                let key = match version {
                    WordIndexVersion::V2 => hash_word_v2(word),
                    WordIndexVersion::V1 => hash_word_v1(word),
                };
                self.add_key(key);
            }
        });
    }

    /// Build the index bytes. `None` when the file has no words.
    pub fn finish(mut self) -> Option<(Vec<u8>, WordIndexLayout)> {
        let mut out = Vec::new();
        let layout = self.finish_into(&mut out)?;
        Some((out, layout))
    }

    /// Build the index bytes into `out`, reusing internal scratch buffers.
    pub(crate) fn finish_into(&mut self, out: &mut Vec<u8>) -> Option<WordIndexLayout> {
        if self.rows == 0 {
            return None;
        }
        self.flush_active_chunk();
        let num_chunks = self.chunk_starts.len();
        // Every chunk gets as much space as the largest one. So that a few large chunks cannot blow
        // up the index, those far above the average are not indexed.
        let total = self.all_keys.len();
        let limit = (4 * total).max(1 << 20) / num_chunks.max(1);
        let limit = limit.min(MOST_WORDS - 1);
        let mut most = 0usize;
        for chunk in 0..num_chunks {
            let len = self.chunk_slice(chunk).len();
            if len <= limit && len > most {
                most = len;
            }
        }
        if most == 0 {
            return None;
        }
        // With fewer spare slots, some large chunks would answer "maybe" far more often.
        let slots = most + most.div_ceil(5);
        let layout = WordIndexLayout {
            offset: 0,
            segments: u32::try_from(slots.div_ceil(WINDOW)).ok()?,
            chunks: u32::try_from(num_chunks).ok()?,
        };
        let byte_len = layout.byte_len()?;
        out.clear();
        out.resize(byte_len, 0);
        let row_count = layout.segments as usize * WINDOW;
        self.solve_rows.clear();
        self.solve_rows.resize(row_count, 0);
        let chunk_starts = &self.chunk_starts;
        let all_keys = &self.all_keys;
        let solve_rows = &mut self.solve_rows;
        for chunk in 0..num_chunks {
            let start = chunk_starts[chunk];
            let end = chunk_starts
                .get(chunk + 1)
                .copied()
                .unwrap_or(all_keys.len());
            let words = &all_keys[start..end];
            if words.len() > limit {
                continue; // (all zeros is a "maybe" for every word)
            }
            solve_rows.fill(0);
            for &key in words {
                let (at, picks) = layout.slots_of(key);
                add_equation(solve_rows, at, picks);
            }
            let row_of_segments = out.chunks_exact_mut(num_chunks * SEGMENT_BYTES);
            solve(
                solve_rows,
                chunk as u64,
                row_of_segments.map(|r| &mut r[chunk * SEGMENT_BYTES..]),
            );
        }
        Some(layout)
    }
}

/// Keep the equation "the picked slots from `at` on are even" in `rows`, each row starting with its
/// own slot. One that follows from the others is not needed.
#[inline]
fn add_equation(rows: &mut [u64], mut at: usize, mut picks: u64) {
    while let Some(row) = rows.get_mut(at) {
        if *row == 0 {
            *row = picks;
            return;
        }
        picks ^= *row;
        if picks == 0 {
            return;
        }
        let skip = picks.trailing_zeros();
        picks >>= skip;
        at += skip as usize;
    }
}

/// Fill the slots from the last to the first, so that every row is even. Slots without a row get
/// random bits.
fn solve<'a>(
    rows: &[u64],
    seed: u64,
    segments: impl DoubleEndedIterator<Item = &'a mut [u8]> + ExactSizeIterator,
) {
    let mut columns = [0u64; COLUMNS];
    let mut random = seed;
    for (rows, out) in rows.chunks_exact(WINDOW).zip(segments).rev() {
        for &row in rows.iter().rev() {
            random = random.wrapping_add(HASH_SEED);
            // Branchless: when row == 0, (next & 0) is 0 so only rand_bits contributes;
            // when row != 0, rand_bits is 0 so only the parity bit contributes.
            let rand_bits = if row == 0 { finish_hash(random) } else { 0 };
            for (i, column) in columns.iter_mut().enumerate() {
                let next = *column << 1;
                let bit = u64::from((next & row).count_ones() & 1) | ((rand_bits >> i) & 1);
                *column = next | bit;
            }
        }
        for (bytes, column) in out.chunks_exact_mut(8).zip(columns) {
            bytes.copy_from_slice(&column.to_le_bytes());
        }
    }
}

/// Where the index is in the file and how it is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WordIndexLayout {
    pub offset: u64,
    pub segments: u32,
    pub chunks: u32,
}

impl WordIndexLayout {
    fn byte_len(&self) -> Option<usize> {
        (self.segments as usize)
            .checked_mul(self.chunks as usize)?
            .checked_mul(SEGMENT_BYTES)
    }

    /// The first slot of a key, and which slots from there on it picks.
    #[inline]
    fn slots_of(&self, key: u64) -> (usize, u64) {
        let starts = (u64::from(self.segments) - 1) * WINDOW as u64 + 1;
        let start = (u128::from(key) * u128::from(starts)) >> 64;
        (usize::try_from(start).unwrap_or(0), finish_hash(key) | 1)
    }

    /// The metadata value for [`WORD_INDEX_META_KEY`].
    pub fn to_meta(&self) -> String {
        format!(
            "{}:{}:{}:{CHUNK_ROWS}",
            self.offset, self.segments, self.chunks
        )
    }

    /// Read a metadata value back. `None` when it does not fit a file of `rows` rows whose
    /// data ends before `end`; the file is then searched without the index.
    pub fn from_meta(raw: &str, rows: usize, end: u64) -> Option<Self> {
        let mut parts = raw.split(':');
        let layout = Self {
            offset: parts.next()?.parse().ok()?,
            segments: parts.next()?.parse().ok()?,
            chunks: parts.next()?.parse().ok()?,
        };
        let chunk_rows: usize = parts.next()?.parse().ok()?;
        let len = u64::try_from(layout.byte_len()?).ok()?;
        (parts.next().is_none()
            && layout.segments > 0
            && chunk_rows == CHUNK_ROWS
            && layout.chunks as usize == rows.div_ceil(CHUNK_ROWS)
            && layout.offset.checked_add(len)? <= end)
            .then_some(layout)
    }

    /// The bytes of the file that tell which chunks can hold the word: the one or two segments
    /// with its slots, for all chunks.
    pub fn range(&self, word: u64) -> Range<u64> {
        let stride = u64::from(self.chunks) * SEGMENT_BYTES as u64;
        let first = (self.slots_of(word).0 / WINDOW) as u64;
        let end = (first + 2).min(u64::from(self.segments));
        self.offset + first * stride..self.offset + end * stride
    }

    /// Clear `keep[i]` for every chunk that cannot hold the word. `bytes` is [`Self::range`].
    pub fn keep_chunks_with(&self, word: u64, bytes: &[u8], keep: &mut [bool]) {
        let (start, picks) = self.slots_of(word);
        let shift = start % WINDOW;
        // (the picks in the first and in the second segment)
        let low = picks << shift;
        let high = (picks >> 1) >> (WINDOW - 1 - shift);
        let (first, second) = bytes.split_at(bytes.len().min(keep.len() * SEGMENT_BYTES));
        let mut second = second.chunks_exact(SEGMENT_BYTES);
        for (first, keep) in first.chunks_exact(SEGMENT_BYTES).zip(keep) {
            let mut second = second.next().unwrap_or(&[]).chunks_exact(8);
            *keep &= first.chunks_exact(8).all(|column| {
                let ones = (word_at(column) & low).count_ones()
                    + (second.next().map_or(0, word_at) & high).count_ones();
                ones.is_multiple_of(2)
            });
        }
    }
}

#[inline]
fn word_at(bytes: &[u8]) -> u64 {
    bytes.first_chunk().map_or(0, |b| u64::from_le_bytes(*b))
}

/// A whole word, or a phrase that starts and ends at a word boundary. Letters match without case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phrase(Vec<u8>);

impl Phrase {
    /// `None` when `text` is empty after trimming.
    pub fn new(text: &str) -> Option<Self> {
        let text = text.trim();
        (!text.is_empty()).then(|| Self(text.to_ascii_lowercase().into_bytes()))
    }

    /// The v1 word keys every matching log has to hold.
    pub fn words(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for_each_word(&self.0, |h| out.push(h));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The v2 word keys every matching log has to hold.
    pub fn words_v2(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for_each_word_v2(&self.0, |h| out.push(h));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// `true` when the phrase is in `text` and is not part of a longer word.
    pub fn is_in(&self, text: &[u8]) -> bool {
        let needle = self.0.as_slice();
        let (Some(&first), Some(&last)) = (needle.first(), needle.last()) else {
            return false;
        };
        let glued = |edge: u8, next: Option<&u8>| {
            let joins = |b: u8| is_word_byte(b) || !b.is_ascii();
            joins(edge) && next.is_some_and(|&b| joins(b))
        };
        memchr::memchr2_iter(first, first.to_ascii_uppercase(), text).any(|at| {
            text.get(at..at + needle.len())
                .is_some_and(|found| found.eq_ignore_ascii_case(needle))
                && !glued(first, at.checked_sub(1).and_then(|p| text.get(p)))
                && !glued(last, text.get(at + needle.len()))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<u64> {
        let mut v = Vec::new();
        for_each_word(text.as_bytes(), |h| v.push(h));
        v
    }

    fn chunks_with(index: &[u8], layout: &WordIndexLayout, word: &str) -> Vec<usize> {
        let mut keep = vec![true; layout.chunks as usize];
        for h in words(word) {
            let r = layout.range(h);
            let (a, b) = (r.start - layout.offset, r.end - layout.offset);
            let bytes = &index[usize::try_from(a).unwrap()..usize::try_from(b).unwrap()];
            layout.keep_chunks_with(h, bytes, &mut keep);
        }
        (0..keep.len()).filter(|&i| keep[i]).collect()
    }

    #[test]
    fn words_split_at_every_other_byte_and_ignore_case() {
        assert_eq!(words("GET /api/v1 id=Ab_9"), words("get.api.v1.ID.ab_9"));
        assert_eq!(words("caf\u{e9}7"), words("caf 7"));
        assert!(words(" =/-.\n").is_empty());
    }

    #[test]
    fn a_chunk_with_far_more_words_is_always_searched_and_does_not_grow_the_index() {
        let mut b = WordIndexBuilder::default();
        for chunk in 0..100u64 {
            for row in 0..CHUNK_ROWS as u64 {
                b.next_row();
                b.add_key(finish_hash(chunk * 10_000 + row));
                if chunk == 7 {
                    (0..200).for_each(|i| b.add_key(finish_hash((row * 200 + i) << 32)));
                }
            }
        }
        assert_eq!(b.chunk_len(7), MOST_WORDS);
        let (bytes, layout) = b.finish().unwrap();
        assert!(bytes.len() < 100 * CHUNK_ROWS * 3, "{}", bytes.len());
        for chunk in [0u64, 7, 99] {
            let key = finish_hash(chunk * 10_000 + 5);
            let range = layout.range(key);
            let range = usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap();
            let mut keep = vec![true; 100];
            layout.keep_chunks_with(key, &bytes[range], &mut keep);
            assert!(keep[usize::try_from(chunk).unwrap()] && keep[7]);
            assert!(keep.iter().filter(|&&k| k).count() <= 3);
        }
    }

    #[test]
    fn index_finds_the_chunk_and_never_misses_a_word() {
        let mut b = WordIndexBuilder::default();
        let rows = CHUNK_ROWS * 3 + 7;
        for i in 0..rows {
            b.next_row();
            b.add_key(trace_id_key(&(i as u128).to_be_bytes()).unwrap());
            b.add_text(format!("req={i:08x} handled path=/v1/orders/{}", i * 7).as_bytes());
        }
        let (bytes, layout) = b.finish().unwrap();
        assert_eq!(layout.chunks, 4);
        let mut extra = 0;
        for i in (0..rows).step_by(13) {
            let hits = chunks_with(&bytes, &layout, &format!("{i:08x}"));
            assert!(hits.contains(&(i / CHUNK_ROWS)), "row {i}: {hits:?}");
            extra += hits.len() - 1;
        }
        assert!(extra < 3, "{extra} false chunks in {} lookups", rows / 13);
        assert_eq!(chunks_with(&bytes, &layout, "handled").len(), 4);
        let absent = (0..10_000)
            .filter(|i| !chunks_with(&bytes, &layout, &format!("absent{i}")).is_empty())
            .count();
        assert!(absent < 8, "{absent} of 10000 absent words not ruled out");
    }

    #[test]
    fn chunks_of_any_size_find_their_words() {
        let sizes = [1, 2, 40, 53, 54, 107, 1000, 0, 60_000];
        for largest in 1..=sizes.len() {
            let mut b = WordIndexBuilder::default();
            for &size in &sizes[..largest] {
                for row in 0..CHUNK_ROWS {
                    b.next_row();
                    for i in (row..size).step_by(CHUNK_ROWS) {
                        b.add_key(service_key(format!("{size}-{i}").as_bytes()));
                    }
                }
            }
            let (bytes, layout) = b.finish().unwrap();
            let look = |key: u64| {
                let mut keep = vec![true; largest];
                let at = |v: u64| usize::try_from(v - layout.offset).unwrap();
                let range = layout.range(key);
                layout.keep_chunks_with(key, &bytes[at(range.start)..at(range.end)], &mut keep);
                keep
            };
            for (chunk, &size) in sizes[..largest].iter().enumerate() {
                for i in 0..size {
                    let key = service_key(format!("{size}-{i}").as_bytes());
                    assert!(look(key)[chunk], "{size}-{i} of {largest} chunks");
                }
            }
            if largest == sizes.len() {
                let wrong: usize = (0..20_000)
                    .map(|i| look(service_key(format!("no-{i}").as_bytes())))
                    .map(|keep| keep.iter().filter(|k| **k).count())
                    .sum();
                assert!(wrong < 20, "{wrong} of 180000 are false");
            }
        }
    }

    #[test]
    fn layout_survives_the_metadata_and_a_wrong_one_is_refused() {
        let layout = WordIndexLayout {
            offset: 100,
            segments: 9,
            chunks: 2,
        };
        let raw = layout.to_meta();
        let end = 100 + 9 * 2 * 128;
        assert_eq!(
            WordIndexLayout::from_meta(&raw, CHUNK_ROWS + 1, end),
            Some(layout)
        );
        assert_eq!(
            WordIndexLayout::from_meta(&raw, CHUNK_ROWS + 1, end - 1),
            None
        );
        assert_eq!(WordIndexLayout::from_meta(&raw, CHUNK_ROWS, end), None);
        for bad in [
            "",
            "1:2",
            "100:0:2:2048",
            "100:9:2:1000",
            "100:9:2:2048:1",
            "x:9:2:2048",
            "18446744073709551615:9:2:2048",
            "0:4294967295:2:2048",
        ] {
            assert_eq!(
                WordIndexLayout::from_meta(bad, CHUNK_ROWS + 1, end),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn an_empty_file_has_no_index() {
        assert!(WordIndexBuilder::default().finish().is_none());
        let mut b = WordIndexBuilder::default();
        b.next_row();
        assert!(b.finish().is_none());
    }

    #[test]
    fn a_phrase_matches_whole_words_only() {
        let yes =
            |p: &str, t: &str| assert!(Phrase::new(p).unwrap().is_in(t.as_bytes()), "{p} in {t}");
        let no =
            |p: &str, t: &str| assert!(!Phrase::new(p).unwrap().is_in(t.as_bytes()), "{p} in {t}");
        yes("timeout", "upstream Timeout, retry");
        yes("timeout", "timeouts then timeout");
        yes("id=77", "user id=77;");
        yes("=77", "id=77");
        yes("  card declined ", "a CARD declined b");
        no("timeout", "timeouts");
        no("timeout", "connect_timeout");
        no("77", "id=778");
        no("caf", "caf\u{e9}");
        no("card declined", "card  declined");
        assert!(Phrase::new("  ").is_none());
    }

    #[test]
    fn v2_index_never_misses_words_across_block_edges_odd_utf8_and_reuse() {
        let mut seed = 0xD1B5_4A32_D192_ED03_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: &[u8] =
            b"abcXYZ019_ /:=.-,\n\t\x00\x7f\x80\xc0\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\xff";
        let mut b = WordIndexBuilder::v2();
        let mut out = Vec::new();

        for pass in 0..2 {
            b.reset();
            let mut trigrams = crate::search_index::TrigramSet::default();
            let mut expected_trigrams = crate::search_index::TrigramSet::default();
            let mut texts = Vec::new();
            for row in 0..(CHUNK_ROWS + 37) {
                b.next_row();
                let len = usize::try_from(next() % 260).unwrap();
                let mut line = Vec::with_capacity(len + 32);
                // Force words straddling 64-byte block boundaries and odd/broken UTF-8.
                if row.is_multiple_of(17) {
                    line.extend_from_slice(&[b'x'; 61]);
                    line.extend_from_slice(b"BridgeWord_64");
                    line.extend_from_slice(&[0xFF, 0xFE, 0xC3, 0x28]);
                    line.extend_from_slice(b"caf\xc3\xa9_Tail9");
                }
                for _ in 0..len {
                    line.push(alphabet[usize::try_from(next() % alphabet.len() as u64).unwrap()]);
                }
                b.add_text_with_trigrams(&line, Some(&mut trigrams));
                expected_trigrams.add_text(&line);
                texts.push(line);
            }
            let layout = b.finish_into(&mut out).unwrap();
            assert_eq!(layout.chunks, 2);

            let mut f_fast = crate::search_index::BodyTokenFilter::with_body_bytes_hint(65_536);
            let mut f_ref = crate::search_index::BodyTokenFilter::with_body_bytes_hint(65_536);
            f_fast.insert_trigrams(&trigrams);
            f_ref.insert_trigrams(&expected_trigrams);
            assert_eq!(f_fast, f_ref, "pass {pass}");

            for (row, text) in texts.iter().enumerate() {
                // Compare SIMD splitting with a byte-by-byte scalar reference.
                let mut simd_words = Vec::new();
                for_each_word_slice(text, |w| simd_words.push(w));
                let scalar_words: Vec<&[u8]> = text
                    .split(|&c| !is_word_byte(c))
                    .filter(|w| !w.is_empty())
                    .collect();
                assert_eq!(simd_words, scalar_words, "pass {pass} row {row}");

                let chunk = row / CHUNK_ROWS;
                for w in scalar_words {
                    let upper: Vec<u8> = w.iter().map(u8::to_ascii_uppercase).collect();
                    let lower: Vec<u8> = w.iter().map(u8::to_ascii_lowercase).collect();
                    let k = hash_word_v2(w);
                    assert_eq!(k, hash_word_v2(&upper));
                    assert_eq!(k, hash_word_v2(&lower));
                    let range = layout.range(k);
                    let a = usize::try_from(range.start - layout.offset).unwrap();
                    let e = usize::try_from(range.end - layout.offset).unwrap();
                    let mut keep = vec![true; layout.chunks as usize];
                    layout.keep_chunks_with(k, &out[a..e], &mut keep);
                    assert!(keep[chunk], "pass {pass} row {row} missed word {w:?}");
                }
            }
        }
    }
}
