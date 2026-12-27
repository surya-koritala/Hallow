//! One pass over received text that marks the bytes the direct log path looks for, so that each
//! byte is read once instead of once for every search.

use wide::u8x64;

/// Line ends.
pub(crate) const NEWLINE: usize = 0;
/// Spaces, tabs and line ends.
pub(crate) const SEPARATOR: usize = 1;
/// Bytes that cannot be copied into a JSON string as they are, and bytes that are not ASCII.
pub(crate) const SPECIAL: usize = 2;
pub(crate) const AT_SIGN: usize = 3;

/// One bit per byte for 64 bytes of text, for each kind of mark.
type Block = [u64; 4];

/// Text is marked this much at a time, just before it is used, while it is still in the fast cache.
const STEP: usize = 4096;

#[derive(Debug, Default)]
pub(crate) struct ByteMarks {
    /// Only the blocks of the first `covered` bytes mean anything. The rest is left over.
    blocks: Vec<Block>,
    /// Bytes of the text that are marked.
    covered: usize,
}

impl ByteMarks {
    /// Forget everything after the first `same` bytes, because the text is about to change there.
    pub(crate) fn keep(&mut self, same: usize) {
        self.covered = self.covered.min(same) / 64 * 64;
    }

    /// Mark `data` at least up to `end`.
    #[inline]
    pub(crate) fn cover(&mut self, data: &[u8], end: usize) {
        if self.covered < end {
            self.mark(data, end);
        }
    }

    #[inline(never)]
    fn mark(&mut self, data: &[u8], end: usize) {
        self.covered = self.covered / 64 * 64;
        let end = (end.next_multiple_of(64) + STEP).min(data.len());
        let (whole, rest) = data[self.covered..end].as_chunks::<64>();
        let first = self.covered / 64;
        let last = first + whole.len();
        if self.blocks.len() <= last {
            self.blocks.resize(last + 1, [0; 4]);
        }
        mark_blocks(whole, &mut self.blocks[first..last]);
        let mut text = [b'a'; 64];
        text[..rest.len()].copy_from_slice(rest);
        self.blocks[last] = mark_block(&text);
        self.covered = end;
    }

    /// Position of the first line end in `data[from..]`, marking as much as that takes.
    #[inline]
    pub(crate) fn next_line_end(&mut self, data: &[u8], mut from: usize) -> Option<usize> {
        loop {
            if let Some(hit) = self.next::<NEWLINE>(from, self.covered) {
                return Some(hit);
            }
            if self.covered == data.len() {
                return None;
            }
            from = from.max(self.covered);
            self.mark(data, from + 1);
        }
    }

    /// The `KIND` marks of the 64 bytes that start at `from`, as far as they are known.
    #[inline]
    pub(crate) fn window<const KIND: usize>(&self, from: usize) -> u64 {
        let word = |at: usize| self.blocks.get(at).map_or(0, |block| block[KIND]);
        let skip = from % 64;
        // (two shifts, because shifting by 64 is not allowed)
        (word(from / 64) >> skip) | (word(from / 64 + 1) << 1 << (63 - skip))
    }

    /// Position of the first `KIND` mark in `from..end`.
    #[inline]
    pub(crate) fn next<const KIND: usize>(&self, from: usize, end: usize) -> Option<usize> {
        let mut at = from / 64;
        let mut bits = self.blocks.get(at)?[KIND] & (u64::MAX << (from % 64));
        loop {
            if bits != 0 {
                let hit = at * 64 + bits.trailing_zeros() as usize;
                return (hit < end).then_some(hit);
            }
            at += 1;
            if at * 64 >= end {
                return None;
            }
            bits = self.blocks.get(at)?[KIND];
        }
    }
}

/// Mark whole blocks with the widest instructions this processor has.
fn mark_blocks(text: &[[u8; 64]], marks: &mut [Block]) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(wide_x86::Avx512 { simd, text, marks });
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(wide_x86::Avx2 { simd, text, marks });
        }
    }
    for (block, marks) in text.iter().zip(marks) {
        *marks = mark_block(block);
    }
}

#[cfg(target_arch = "x86_64")]
mod wide_x86 {
    use super::Block;
    use core::arch::x86_64::{__m256i, __m512i};
    use pulp::x86::{V3, V4};

    /// 64 bytes at once.
    pub(super) struct Avx512<'a> {
        pub(super) simd: V4,
        pub(super) text: &'a [[u8; 64]],
        pub(super) marks: &'a mut [Block],
    }

    impl pulp::NullaryFnOnce for Avx512<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let [newline, space, tab, quote, backslash, at_sign, first_plain] =
                [b'\n', b' ', b'\t', b'"', b'\\', b'@', 0x20]
                    .map(|b: u8| all._mm512_set1_epi8(b.cast_signed()));
            for (block, marks) in self.text.iter().zip(self.marks) {
                let text: __m512i = pulp::cast(*block);
                let newlines = bytes._mm512_cmpeq_epi8_mask(text, newline);
                // Bytes from 0x80 are negative here, so "less than" finds them too.
                *marks = [
                    newlines,
                    newlines
                        | bytes._mm512_cmpeq_epi8_mask(text, space)
                        | bytes._mm512_cmpeq_epi8_mask(text, tab),
                    bytes._mm512_cmplt_epi8_mask(text, first_plain)
                        | bytes._mm512_cmpeq_epi8_mask(text, quote)
                        | bytes._mm512_cmpeq_epi8_mask(text, backslash),
                    bytes._mm512_cmpeq_epi8_mask(text, at_sign),
                ];
            }
        }
    }

    /// 32 bytes at once.
    pub(super) struct Avx2<'a> {
        pub(super) simd: V3,
        pub(super) text: &'a [[u8; 64]],
        pub(super) marks: &'a mut [Block],
    }

    impl pulp::NullaryFnOnce for Avx2<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let [newline, space, tab, quote, backslash, at_sign, first_plain] =
                [b'\n', b' ', b'\t', b'"', b'\\', b'@', 0x20]
                    .map(|b: u8| avx._mm256_set1_epi8(b.cast_signed()));
            for (block, marks) in self.text.iter().zip(self.marks) {
                let halves: [__m256i; 2] = pulp::cast(*block);
                let mut found = [[0u32; 4]; 2];
                for (text, found) in halves.into_iter().zip(&mut found) {
                    let newlines = avx2._mm256_cmpeq_epi8(text, newline);
                    let separators = avx2._mm256_or_si256(
                        newlines,
                        avx2._mm256_or_si256(
                            avx2._mm256_cmpeq_epi8(text, space),
                            avx2._mm256_cmpeq_epi8(text, tab),
                        ),
                    );
                    let special = avx2._mm256_or_si256(
                        avx2._mm256_cmpgt_epi8(first_plain, text),
                        avx2._mm256_or_si256(
                            avx2._mm256_cmpeq_epi8(text, quote),
                            avx2._mm256_cmpeq_epi8(text, backslash),
                        ),
                    );
                    *found = [
                        avx2._mm256_movemask_epi8(newlines).cast_unsigned(),
                        avx2._mm256_movemask_epi8(separators).cast_unsigned(),
                        avx2._mm256_movemask_epi8(special).cast_unsigned(),
                        avx2._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, at_sign))
                            .cast_unsigned(),
                    ];
                }
                let [low, high] = found;
                for ((marks, low), high) in marks.iter_mut().zip(low).zip(high) {
                    *marks = u64::from(low) | (u64::from(high) << 32);
                }
            }
        }
    }
}

#[inline]
fn mark_block(block: &[u8; 64]) -> Block {
    let text = u8x64::from(*block);
    let is = |b: u8| text.simd_eq(u8x64::splat(b));
    let newline = is(b'\n');
    let separator = newline | is(b' ') | is(b'\t');
    // The mask is made of the top bits, and `text` itself has them set where it is not ASCII.
    let special = text | text.simd_lt(u8x64::splat(0x20)) | is(b'"') | is(b'\\');
    [newline, separator, special, is(b'@')].map(u8x64::to_bitmask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark_block_simply(block: &[u8; 64]) -> Block {
        let mut marks = [0u64; 4];
        for (i, &b) in block.iter().enumerate() {
            let hits = [
                b == b'\n',
                matches!(b, b' ' | b'\t' | b'\n'),
                b < 0x20 || !b.is_ascii() || b == b'"' || b == b'\\',
                b == b'@',
            ];
            for (mark, hit) in marks.iter_mut().zip(hits) {
                *mark |= u64::from(hit) << i;
            }
        }
        marks
    }

    #[test]
    fn every_byte_is_marked_the_same_as_the_simple_way() {
        for b in 0..=255u8 {
            for at in [0, 7, 8, 15, 16, 31, 32, 63] {
                let mut block = [b'a'; 64];
                block[at] = b;
                let want = mark_block_simply(&block);
                assert_eq!(mark_block(&block), want, "{b} at {at}");
                let mut marks = [[0; 4]];
                mark_blocks(&[block], &mut marks);
                assert_eq!(marks, [want], "{b} at {at}");
                #[cfg(target_arch = "x86_64")]
                if let Some(simd) = pulp::x86::V3::try_new() {
                    let (text, marks) = (&[block], &mut [[0; 4]]);
                    simd.vectorize(wide_x86::Avx2 { simd, text, marks });
                    assert_eq!(*marks, [want], "{b} at {at}");
                }
            }
        }
    }

    #[test]
    fn next_finds_marks_across_blocks() {
        let mut text: Vec<u8> = vec![b'a'; 400];
        for at in [0, 5, 63, 64, 130, 191, 192, 399] {
            text[at] = b' ';
        }
        let mut marks = ByteMarks::default();
        marks.cover(&text[..100], 100);
        marks.keep(100);
        marks.cover(&text, 400);
        for from in 0..400 {
            for end in from..=400 {
                let simple = text[from..end].iter().position(|&b| b == b' ');
                assert_eq!(
                    marks.next::<SEPARATOR>(from, end),
                    simple.map(|p| from + p),
                    "{from}..{end}"
                );
            }
        }
    }
}
