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

use crate::byte_marks::{Work, with_newest};
use std::hash::{BuildHasher as _, RandomState};
use std::ops::Range;

/// Parquet key/value metadata key that says where the v1 index is and how it is laid out.
pub const WORD_INDEX_META_KEY: &str = "hallow.word_index.v1";
/// Parquet key/value metadata key for the v2 index (8-byte-at-a-time word hash).
pub const WORD_INDEX_META_KEY_V2: &str = "hallow.word_index.v2";
/// Parquet key/value metadata flag noting that the word index also covers attributes and JSON values.
pub const WORD_INDEX_ATTRS_META_KEY: &str = "hallow.word_index.attrs";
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
    let len = word.len();
    if len <= 8 {
        return hash_short_v2(pack_short_word(word));
    }
    let h0 = V2_SEED ^ (len as u64).wrapping_mul(V2_SECRET2);
    if len <= 16 {
        let v0 = u64::from_le_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]) | FOLD_MASK_U64;
        let h1 = mum(h0 ^ v0, V2_SECRET1);
        let h2 = if len == 16 {
            let v1 = u64::from_le_bytes([
                word[8], word[9], word[10], word[11], word[12], word[13], word[14], word[15],
            ]) | FOLD_MASK_U64;
            mum(h1 ^ v1, V2_SECRET1)
        } else {
            let tail_raw = u64::from_le_bytes([
                word[len - 8],
                word[len - 7],
                word[len - 6],
                word[len - 5],
                word[len - 4],
                word[len - 3],
                word[len - 2],
                word[len - 1],
            ]);
            let shift = (16 - len) * 8;
            let tail = (tail_raw >> shift) | (FOLD_MASK_U64 >> shift);
            mum(h1 ^ tail, V2_SECRET2)
        };
        return mum(h2, V2_SEED ^ V2_SECRET1);
    }
    let mut h = h0;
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

/// A chunk with this many different words is not indexed: every search looks into it.
const MOST_WORDS: usize = 1 << 18;
/// Words that `seen` has room for: 64 KiB, which is faster than a smaller table with more misses.
const SEEN_BITS: u32 = 12;
const INIT_SET_CAP: usize = 8192;
const MAX_KEPT_SET_CAP: usize = 65_536;
/// All words up to this long are looked up in the same way, without a branch on the length.
const SHORT: usize = 16;
/// Zeros behind a text, so that a word can be read as [`SHORT`] bytes wherever it starts.
const PADDING: usize = 64;
/// Ones for the bytes of a word of this length.
const LENGTH_MASK: [u128; SHORT + 1] = {
    let mut out = [0; SHORT + 1];
    let mut len = 1;
    while len <= SHORT {
        out[len] = u128::MAX >> (8 * (SHORT - len));
        len += 1;
    }
    out
};
const FOLD_MASK: u128 = u128::MAX / 255 * 0x20;

/// Where to look for a word in `seen`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn slot_of(word: u128) -> usize {
    let (low, high) = (word as u64, (word >> 64) as u64);
    let mixed = (low ^ high.wrapping_mul(V2_SECRET2)).wrapping_mul(HASH_SEED);
    (mixed >> (64 - SEEN_BITS)) as usize
}

/// A text on its way to words.
#[derive(Default)]
struct Splitter {
    padded: Vec<u8>,
    /// Where words start and end, in turns.
    edges: Vec<u32>,
    found: usize,
    was_word: u64,
}

impl Splitter {
    /// Blocks of 64 bytes that are split at once.
    const BLOCKS: usize = 64;
    const MAX_KEPT_BYTES: usize = 256 * 1024;

    /// Start with `text`. Returns how many blocks it has.
    fn start(&mut self, text: &[u8]) -> usize {
        // At least one zero comes after the text, so its last word ends too.
        let blocks = text.len() / 64 + 1;
        self.padded.clear();
        self.padded.reserve(blocks * 64 + PADDING);
        self.padded.extend_from_slice(text);
        self.padded.resize(blocks * 64 + PADDING, 0);
        self.edges.resize(Self::BLOCKS * 64 + 1, 0);
        (self.found, self.was_word) = (0, 0);
        blocks
    }

    /// Find the words that end in the blocks from `first` on. A word that goes on behind them comes
    /// with the next ones.
    #[inline(always)]
    #[allow(clippy::cast_possible_truncation, clippy::inline_always)]
    fn words(&mut self, first: usize, end: usize) -> (&[u8], &[[u32; 2]]) {
        if self.found % 2 == 1 {
            self.edges[0] = self.edges[self.found - 1];
        }
        self.found %= 2;
        let mut masks = [0; Self::BLOCKS];
        let blocks = &self.padded.as_chunks::<64>().0[first..end];
        crate::byte_marks::word_masks(blocks, &mut masks[..blocks.len()]);
        for (block, &mask) in masks[..blocks.len()].iter().enumerate() {
            let at = ((first + block) * 64) as u32;
            let mut edges = mask ^ (mask << 1 | self.was_word);
            self.was_word = mask >> 63;
            while edges != 0 {
                self.edges[self.found] = at + edges.trailing_zeros();
                self.found += 1;
                edges &= edges - 1;
            }
        }
        (&self.padded, self.edges[..self.found].as_chunks().0)
    }

    fn finish(&mut self) {
        if self.padded.capacity() > Self::MAX_KEPT_BYTES {
            self.padded = Vec::new();
        }
    }
}

/// Flat open-addressed table for one chunk's keys, reset in O(1) via generation numbers.
/// A secret seed is mixed into the slot hash so crafted logs cannot force probe collisions.
struct FlatKeySet {
    keys: Vec<u64>,
    epochs: Vec<u32>,
    mask: usize,
    epoch: u32,
    len: usize,
    secret: u64,
}

impl FlatKeySet {
    fn new(secret: u64) -> Self {
        Self {
            keys: vec![0; INIT_SET_CAP],
            epochs: vec![0; INIT_SET_CAP],
            mask: INIT_SET_CAP - 1,
            epoch: 1,
            len: 0,
            secret,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epochs.fill(0);
            self.epoch = 1;
        }
    }

    fn reset(&mut self) {
        if self.keys.len() > MAX_KEPT_SET_CAP {
            self.keys = vec![0; INIT_SET_CAP];
            self.epochs = vec![0; INIT_SET_CAP];
            self.mask = INIT_SET_CAP - 1;
            self.epoch = 1;
            self.len = 0;
        } else {
            self.clear();
        }
    }

    #[inline]
    fn slot_of(&self, key: u64) -> usize {
        let h = mum(key ^ self.secret, 0x9E37_79B9_7F4A_7C15);
        #[allow(clippy::cast_possible_truncation)]
        {
            (h as usize) & self.mask
        }
    }

    /// Insert `key`, returning `true` only when it was not already present in this chunk.
    #[inline]
    fn insert(&mut self, key: u64) -> bool {
        if self.len * 4 >= self.keys.len() * 3 {
            self.grow();
        }
        let mut idx = self.slot_of(key);
        let epoch = self.epoch;
        loop {
            if self.epochs[idx] != epoch {
                self.epochs[idx] = epoch;
                self.keys[idx] = key;
                self.len += 1;
                return true;
            }
            if self.keys[idx] == key {
                return false;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = self.keys.len() * 2;
        let new_mask = new_cap - 1;
        let mut new_keys = vec![0u64; new_cap];
        let mut new_epochs = vec![0u32; new_cap];
        let cur_epoch = self.epoch;
        let secret = self.secret;
        for (&k, &e) in self.keys.iter().zip(&self.epochs) {
            if e != cur_epoch {
                continue;
            }
            let h = mum(k ^ secret, 0x9E37_79B9_7F4A_7C15);
            #[allow(clippy::cast_possible_truncation)]
            let mut idx = (h as usize) & new_mask;
            while new_epochs[idx] != 0 {
                idx = (idx + 1) & new_mask;
            }
            new_epochs[idx] = 1;
            new_keys[idx] = k;
        }
        self.keys = new_keys;
        self.epochs = new_epochs;
        self.mask = new_mask;
        self.epoch = 1;
    }
}

struct IndexText<'a> {
    index: &'a mut WordIndexBuilder,
    text: &'a [u8],
    trigrams: Option<&'a mut crate::search_index::TrigramSet>,
}

impl Work for IndexText<'_> {
    type Output = ();
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn run(self) {
        self.index.index_words(self.text, self.trigrams);
    }
}

/// Collects the words of a file, row by row.
pub struct WordIndexBuilder {
    version: WordIndexVersion,
    all_keys: Vec<u64>,
    chunk_ends: Vec<usize>,
    active_set: FlatKeySet,
    /// Words of up to [`SHORT`] bytes that this chunk has already, in lowercase. 0 is none.
    seen: Box<[u128; 1 << SEEN_BITS]>,
    split: Splitter,
    /// Whether the words in `seen` are also in the caller's `TrigramSet`.
    chunk_has_trigrams: bool,
    rows: usize,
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
        let secret = RandomState::new().hash_one(0);
        Self {
            version,
            all_keys: Vec::new(),
            chunk_ends: Vec::new(),
            active_set: FlatKeySet::new(secret),
            #[allow(clippy::large_stack_arrays)]
            seen: Box::new([0; 1 << SEEN_BITS]),
            split: Splitter::default(),
            chunk_has_trigrams: false,
            rows: 0,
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
        self.chunk_ends.clear();
        self.active_set.reset();
        self.seen.fill(0);
        self.chunk_has_trigrams = false;
        self.rows = 0;
        if self.solve_rows.capacity() > (1 << 18) {
            self.solve_rows.shrink_to(1 << 16);
        }
    }

    fn flush_active_chunk(&mut self) {
        self.chunk_ends.push(self.all_keys.len());
        self.active_set.clear();
        self.seen.fill(0);
        self.chunk_has_trigrams = false;
    }

    #[inline]
    fn chunk_slice(&self, chunk: usize) -> &[u64] {
        let start = if chunk == 0 {
            0
        } else {
            self.chunk_ends[chunk - 1]
        };
        let end = self.chunk_ends[chunk];
        &self.all_keys[start..end]
    }

    #[cfg(test)]
    fn chunk_len(&self, chunk: usize) -> usize {
        if chunk < self.chunk_ends.len() {
            self.chunk_slice(chunk).len()
        } else if chunk == self.chunk_ends.len() && self.rows > 0 {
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
        if self.active_set.insert(key) {
            self.all_keys.push(key);
        }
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
        trigrams: Option<&mut crate::search_index::TrigramSet>,
    ) {
        if let Some(trigrams) = trigrams {
            let _ = self.add_body_with_trigrams(text, trigrams);
            return;
        }
        if self.rows == 0 {
            return;
        }
        self.index_text(text, None);
    }

    /// Add the words and trigrams of a log body. Returns whether all of `text` is ASCII.
    pub(crate) fn add_body_with_trigrams(
        &mut self,
        text: &[u8],
        trigrams: &mut crate::search_index::TrigramSet,
    ) -> bool {
        if self.rows == 0 {
            trigrams.add_text(text);
        } else {
            if !self.chunk_has_trigrams {
                self.seen.fill(0);
                self.chunk_has_trigrams = true;
            }
            self.index_text(text, Some(trigrams));
        }
        text.is_ascii()
    }

    fn index_text(&mut self, text: &[u8], trigrams: Option<&mut crate::search_index::TrigramSet>) {
        with_newest(IndexText {
            index: self,
            text,
            trigrams,
        });
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn index_words(
        &mut self,
        text: &[u8],
        mut trigrams: Option<&mut crate::search_index::TrigramSet>,
    ) {
        let mut split = std::mem::take(&mut self.split);
        let blocks = split.start(text);
        for first in (0..blocks).step_by(Splitter::BLOCKS) {
            let end = blocks.min(first + Splitter::BLOCKS);
            let (padded, words) = split.words(first, end);
            for &[start, end] in words {
                let (start, len) = (start as usize, (end - start) as usize);
                let Some(bytes) = padded.get(start..).and_then(<[u8]>::first_chunk) else {
                    continue;
                };
                let word = u128::from_le_bytes(*bytes) | FOLD_MASK;
                let word = word & LENGTH_MASK[len.min(SHORT)];
                let slot = slot_of(word);
                if self.seen[slot] != word || len > SHORT {
                    let text = &padded[start..start + len];
                    self.index_word(text, word, slot, trigrams.as_deref_mut());
                }
            }
        }
        split.finish();
        self.split = split;
    }

    /// Add a word that is not in `seen`.
    #[inline(never)]
    fn index_word(
        &mut self,
        text: &[u8],
        word: u128,
        slot: usize,
        trigrams: Option<&mut crate::search_index::TrigramSet>,
    ) {
        if text.len() <= SHORT && (trigrams.is_some() || !self.chunk_has_trigrams) {
            self.seen[slot] = word;
        }
        if let Some(trigrams) = trigrams {
            trigrams.add_word_bytes(text);
        }
        if self.active_set.len() < MOST_WORDS {
            let key = match self.version {
                WordIndexVersion::V1 => hash_word_v1(text),
                WordIndexVersion::V2 => hash_word_v2(text),
            };
            if self.active_set.insert(key) {
                self.all_keys.push(key);
            }
        }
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
        let num_chunks = self.chunk_ends.len();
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
        let chunk_ends = &self.chunk_ends;
        let all_keys = &self.all_keys;
        let solve_rows = &mut self.solve_rows;
        for chunk in 0..num_chunks {
            let start = if chunk == 0 { 0 } else { chunk_ends[chunk - 1] };
            let end = chunk_ends[chunk];
            let words = &all_keys[start..end];
            if words.len() > limit {
                continue; // (all zeros is a "maybe" for every word)
            }
            solve_rows.fill(0);
            for &key in words {
                let (at, picks) = layout.slots_of(key);
                add_equation(solve_rows, at, picks);
            }
            with_newest(Solve {
                rows: solve_rows,
                out,
                chunk,
                num_chunks,
            });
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

/// Fill the slots of a chunk from the last to the first, so that every row is even. Slots without a
/// row get random bits.
struct Solve<'a> {
    rows: &'a [u64],
    out: &'a mut [u8],
    chunk: usize,
    num_chunks: usize,
}

impl Work for Solve<'_> {
    type Output = ();
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn run(self) {
        let mut columns = [0u64; COLUMNS];
        let mut random = self.chunk as u64;
        let segments = self.out.chunks_exact_mut(self.num_chunks * SEGMENT_BYTES);
        for (rows, out) in self.rows.chunks_exact(WINDOW).zip(segments).rev() {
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
            let out = &mut out[self.chunk * SEGMENT_BYTES..];
            for (bytes, column) in out.chunks_exact_mut(8).zip(columns) {
                bytes.copy_from_slice(&column.to_le_bytes());
            }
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

    #[test]
    fn hash_word_v2_fast_paths_match_loop_for_all_lengths() {
        let ref_hash = |word: &[u8]| {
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
        };
        let sample = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_xyz";
        for len in 1..=sample.len() {
            let w = &sample[..len];
            assert_eq!(hash_word_v2(w), ref_hash(w), "len={len}");
        }
    }

    #[test]
    fn line_diff_matches_scalar_reference_on_boundaries_and_chunks() {
        let base = "2026-01-15T10:00:00Z fw-edge01 action=ALLOW proto=TCP src=10.20.30.40 dst=192.168.1.50 dport=443 bytes=1280 msg=connection_established_ok_tail_marker_0123456789";
        let lines: Vec<Vec<u8>> = vec![
            base.as_bytes().to_vec(),
            // Identical line (100% skipped)
            base.as_bytes().to_vec(),
            // Split word across block boundary (byte 63/64) and change single char
            base.replace("192.168", "192 168").into_bytes(),
            // Re-join word across separator
            base.replace("action=ALLOW", "action_ALLOW").into_bytes(),
            // Shorten line mid-word so final word is a strict prefix of previous line's final word
            base.as_bytes()[..base.len() - 5].to_vec(),
            // Lengthen line back past previous line
            format!("{base} extra_suffix_word_99").into_bytes(),
            // Non-ASCII byte near tail
            format!("{base} caf\u{00e9}_end").into_bytes(),
            // Invalid UTF-8 byte in middle
            [
                &base.as_bytes()[..70],
                &[0xFF, 0xFE],
                &base.as_bytes()[72..],
            ]
            .concat(),
            // Short line (< 32 bytes) then long line again
            b"short_ok".to_vec(),
            base.replace("ALLOW", "DENY").into_bytes(),
            // Words of another length, one more and one less, and other separators
            base.replace("10.20.30.40", "8.8.4.114")
                .replace("443", "65535")
                .into_bytes(),
            base.replace("proto=TCP ", "").into_bytes(),
            base.replace("dport=", "zone=dmz;user=alice@example dport=")
                .into_bytes(),
            base.replace('=', ":").into_bytes(),
            format!("{base}=").into_bytes(),
            b"2026-01-15T10:00:00Z".to_vec(),
            b"2026-01-1 now something else that is not like it at all, but starts the same"
                .to_vec(),
        ];

        let mut fast = WordIndexBuilder::v2();
        let mut fast_tri = crate::search_index::TrigramSet::default();
        let mut ref_tri = crate::search_index::TrigramSet::default();
        let mut all_rows: Vec<(usize, Vec<u8>)> = Vec::new();

        // Span two chunks so chunk boundary resets `prev_body` properly.
        for row in 0..(CHUNK_ROWS + lines.len()) {
            fast.next_row();
            let line = if row < lines.len() {
                lines[row].clone()
            } else if row >= CHUNK_ROWS {
                lines[row - CHUNK_ROWS].clone()
            } else {
                base.as_bytes().to_vec()
            };
            let ascii = fast.add_body_with_trigrams(&line, &mut fast_tri);
            assert_eq!(ascii, line.is_ascii(), "row {row}");
            // Mix attribute indexing (without trigrams) into the same chunk, then ensure a later
            // body with the same short word still populates trigrams.
            if row == 0 {
                fast.add_text(b"attronly");
            } else if row == 1 {
                let extra = b"attronly_trigger attronly";
                let _ = fast.add_body_with_trigrams(extra, &mut fast_tri);
                ref_tri.add_text(extra);
            }
            ref_tri.add_text(&line);
            all_rows.push((row / CHUNK_ROWS, line));
        }

        let mut out = Vec::new();
        let layout = fast.finish_into(&mut out).unwrap();
        assert_eq!(layout.chunks, 2);

        let mut f_fast = crate::search_index::BodyTokenFilter::with_body_bytes_hint(65_536);
        let mut f_ref = crate::search_index::BodyTokenFilter::with_body_bytes_hint(65_536);
        f_fast.insert_trigrams(&fast_tri);
        f_ref.insert_trigrams(&ref_tri);
        assert_eq!(f_fast, f_ref);

        for (chunk, line) in &all_rows {
            for w in line.split(|&b| !is_word_byte(b)).filter(|w| !w.is_empty()) {
                let k = hash_word_v2(w);
                let r = layout.range(k);
                let a = usize::try_from(r.start - layout.offset).unwrap();
                let e = usize::try_from(r.end - layout.offset).unwrap();
                let mut keep = vec![true; layout.chunks as usize];
                layout.keep_chunks_with(k, &out[a..e], &mut keep);
                assert!(keep[*chunk], "chunk {chunk} missed word {w:?}");
            }
        }
    }

    /// Logs made of parts that repeat, change, go and come: every word is found, and the index has
    /// no others.
    #[test]
    fn comparing_logs_finds_the_same_words_as_reading_all_of_them() {
        let mut state = 7_u64;
        let mut random = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % below as u64).unwrap()
        };
        let parts: &[&[u8]] = &[
            b"date=",
            b" ",
            b"src",
            b"_",
            b"192",
            b".",
            b"=",
            b"\"",
            b"{\"a\":",
            b", ",
            b"x",
            b"accept",
            b"accepted",
            b"\xff",
            b"0",
            b"\n",
            b"aLongerWordThanSixteenBytes",
            b"-",
        ];
        for _ in 0..300 {
            let mut log: Vec<&[u8]> = (0..40).map(|_| parts[random(parts.len())]).collect();
            let (mut fast, mut simple) = (WordIndexBuilder::v2(), WordIndexBuilder::v2());
            let mut found = crate::search_index::TrigramSet::default();
            let mut expected = crate::search_index::TrigramSet::default();
            for _ in 0..30 {
                for _ in 0..random(6) {
                    let at = random(log.len());
                    match random(3) {
                        0 => log[at] = parts[random(parts.len())],
                        1 => log.insert(at, parts[random(parts.len())]),
                        _ if log.len() > 5 => drop(log.remove(at)),
                        _ => {}
                    }
                }
                let text = log.concat();
                fast.next_row();
                simple.next_row();
                assert_eq!(
                    fast.add_body_with_trigrams(&text, &mut found),
                    text.is_ascii()
                );
                simple.add_text(&text);
                expected.add_text(&text);
            }
            fast.all_keys.sort_unstable();
            simple.all_keys.sort_unstable();
            assert_eq!(fast.all_keys, simple.all_keys);
            let filter = |trigrams| {
                let mut filter = crate::search_index::BodyTokenFilter::with_body_bytes_hint(65_536);
                filter.insert_trigrams(trigrams);
                filter
            };
            assert_eq!(filter(&found), filter(&expected));
        }
    }
}
