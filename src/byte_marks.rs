//! One pass over received text that marks the bytes the direct log path looks for, so that each
//! byte is read once instead of once for every search.

use wide::u8x64;

/// Which kinds of personal data [`find_starts`] looks for. All bits set for yes, none for no.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Wanted {
    pub(crate) card: u64,
    pub(crate) ssn: u64,
    pub(crate) github: u64,
    pub(crate) ip: u64,
    pub(crate) phone: u64,
}

/// Mark the bytes of `text` where personal data may be, one bit per byte. Marks too many rather
/// than too few: what is next to a block of 64 bytes is not looked at.
pub(crate) fn find_starts(text: &[[u8; 64]], wanted: &Wanted, starts: &mut [u64]) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(wide_x86::Starts512 {
                simd,
                text,
                wanted,
                starts,
            });
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(wide_x86::Starts256 {
                simd,
                text,
                wanted,
                starts,
            });
        }
    }
    for (block, starts) in text.iter().zip(starts) {
        *starts = starts_in(byte_classes(block), backslashes(block), wanted);
    }
}

/// Something to do with the newest instructions that this processor has.
pub(crate) trait Work {
    type Output;
    /// (has to be `#[inline(always)]`, like all that it calls)
    fn run(self) -> Self::Output;
}

/// The same code, compiled for newer processors, is often faster.
pub(crate) fn with_newest<W: Work>(work: W) -> W::Output {
    #[cfg(target_arch = "x86_64")]
    {
        struct Run<W>(W);
        impl<W: Work> pulp::NullaryFnOnce for Run<W> {
            type Output = W::Output;
            #[inline(always)]
            #[allow(clippy::inline_always)]
            fn call(self) -> W::Output {
                self.0.run()
            }
        }
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(Run(work));
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(Run(work));
        }
    }
    work.run()
}

/// One bit per byte in each 64-byte block: `1` for ASCII word bytes (`[0-9A-Za-z_]`).
pub(crate) fn word_masks(blocks: &[[u8; 64]], masks: &mut [u64]) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(wide_x86::Words512 {
                simd,
                blocks,
                masks,
            });
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(wide_x86::Words256 {
                simd,
                blocks,
                masks,
            });
        }
    }
    for (block, mask) in blocks.iter().zip(masks) {
        *mask = word_mask_64(block);
    }
}

/// One bit per byte in a 64-byte block: `1` for ASCII word bytes (`[0-9A-Za-z_]`).
#[inline]
pub(crate) fn word_mask_64(block: &[u8; 64]) -> u64 {
    let text = u8x64::from(*block);
    let digit = (text - u8x64::splat(b'0')).simd_lt(u8x64::splat(10));
    let letter = ((text | u8x64::splat(0x20)) - u8x64::splat(b'a')).simd_lt(u8x64::splat(26));
    let underscore = text.simd_eq(u8x64::splat(b'_'));
    (digit | letter | underscore).to_bitmask()
}

/// Digits, 3 to 6, dashes, one of `@AJ`, z, underscores, b and h, dots.
type Classes = [u64; 8];

#[inline(always)]
#[allow(clippy::inline_always)]
fn starts_in(classes: Classes, backslash: u64, wanted: &Wanted) -> u64 {
    let [
        digit,
        three_to_six,
        dash,
        letter,
        z,
        underscore,
        b_or_h,
        dot,
    ] = classes;
    let next = |mark: u64, by: u32| (mark >> by) | !(u64::MAX >> by);
    let prev = |mark: u64, by: u32| (mark << by) | !(u64::MAX << by);
    let three_digits = next(digit, 1) & next(digit, 2);
    // (a card after a JSON escape such as `\u00a0`, whose last digit hides where the card starts)
    let escaped_card = backslash & next(digit, 5) & next(three_to_six, 6);
    letter
        | (z & prev(letter, 2))
        | (wanted.card & escaped_card)
        | (wanted.card & three_to_six & three_digits & next(digit, 3) & !(digit << 1))
        | (wanted.ssn & dash & prev(digit, 1) & next(digit, 1) & next(dash, 3))
        | (wanted.github & underscore & (prev(b_or_h, 1) | prev(b_or_h, 2)))
        | (wanted.ip & dot & prev(digit, 1) & next(digit, 1))
        | (wanted.phone & digit & three_digits & !(digit >> 3))
}

#[inline]
fn byte_classes(block: &[u8; 64]) -> Classes {
    let text = u8x64::from(*block);
    let is = |b: u8| text.simd_eq(u8x64::splat(b));
    let from = |first: u8, count: u8| (text - u8x64::splat(first)).simd_lt(u8x64::splat(count));
    [
        from(b'0', 10),
        from(b'3', 4),
        is(b'-'),
        is(b'@') | is(b'A') | is(b'J'),
        is(b'z'),
        is(b'_'),
        is(b'b') | is(b'h'),
        is(b'.'),
    ]
    .map(u8x64::to_bitmask)
}

#[inline]
fn backslashes(block: &[u8; 64]) -> u64 {
    u8x64::from(*block)
        .simd_eq(u8x64::splat(b'\\'))
        .to_bitmask()
}

/// Line ends.
pub(crate) const NEWLINE: usize = 0;
/// Spaces, tabs and line ends.
pub(crate) const SEPARATOR: usize = 1;
/// Bytes that cannot be copied into a JSON string as they are, and bytes that are not ASCII.
pub(crate) const SPECIAL: usize = 2;
/// Bytes that can mark an e-mail address (`@` or `%` for `%40`).
pub(crate) const EMAIL_MARK: usize = 3;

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

    /// Drop backing memory if a huge body grew it past 512 KiB.
    pub(crate) fn shrink_if_large(&mut self) {
        self.covered = 0;
        if self.blocks.capacity() > 16_384 {
            self.blocks = Vec::new();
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
        if rest.is_empty() {
            self.blocks[last] = [0; 4];
        } else {
            let mut text = [b'a'; 64];
            text[..rest.len()].copy_from_slice(rest);
            self.blocks[last] = mark_block(&text);
        }
        self.covered = end;
    }

    /// Position of the first `KIND` mark in `data[from..]`, marking as much as that takes.
    #[inline]
    pub(crate) fn next_covering<const KIND: usize>(
        &mut self,
        data: &[u8],
        mut from: usize,
    ) -> Option<usize> {
        loop {
            if let Some(hit) = self.next::<KIND>(from, self.covered) {
                return Some(hit);
            }
            if self.covered >= data.len() {
                return None;
            }
            from = from.max(self.covered);
            if from >= data.len() {
                return None;
            }
            self.mark(data, from + 1);
        }
    }

    /// Position of the first line end in `data[from..]`, marking as much as that takes.
    #[inline]
    pub(crate) fn next_line_end(&mut self, data: &[u8], from: usize) -> Option<usize> {
        self.next_covering::<NEWLINE>(data, from)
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
        if from >= end {
            return None;
        }
        let first = from / 64;
        let last = ((end - 1) / 64 + 1).min(self.blocks.len());
        let (head, tail) = self.blocks.get(first..last)?.split_first()?;
        let bits = head[KIND] & (u64::MAX << (from % 64));
        if bits != 0 {
            let hit = first * 64 + bits.trailing_zeros() as usize;
            return (hit < end).then_some(hit);
        }
        for (i, block) in tail.iter().enumerate() {
            let bits = block[KIND];
            if bits != 0 {
                let hit = (first + 1 + i) * 64 + bits.trailing_zeros() as usize;
                return (hit < end).then_some(hit);
            }
        }
        None
    }

    /// Whether `from..end` has any `KIND` mark.
    #[inline]
    pub(crate) fn any<const KIND: usize>(&self, from: usize, end: usize) -> bool {
        if from >= end {
            return false;
        }
        let first = from / 64;
        let last = (end - 1) / 64;
        let Some(blocks) = self.blocks.get(first..=last) else {
            return true;
        };
        let head_mask = u64::MAX << (from % 64);
        let tail_mask = u64::MAX >> (0usize.wrapping_sub(end) & 63);
        let Some((head, rest)) = blocks.split_first() else {
            return false;
        };
        let Some((tail, middle)) = rest.split_last() else {
            return (head[KIND] & head_mask & tail_mask) != 0;
        };
        let mut bits = (head[KIND] & head_mask) | (tail[KIND] & tail_mask);
        for block in middle {
            bits |= block[KIND];
        }
        bits != 0
    }

    /// Whether `from..end` has any `A` mark and whether it has any `B` mark.
    #[inline]
    pub(crate) fn any_two<const A: usize, const B: usize>(
        &self,
        from: usize,
        end: usize,
    ) -> (bool, bool) {
        if from >= end {
            return (false, false);
        }
        let first = from / 64;
        let last = (end - 1) / 64;
        let Some(blocks) = self.blocks.get(first..=last) else {
            return (true, true);
        };
        let head_mask = u64::MAX << (from % 64);
        let tail_mask = u64::MAX >> (0usize.wrapping_sub(end) & 63);
        let Some((head, rest)) = blocks.split_first() else {
            return (false, false);
        };
        let Some((tail, middle)) = rest.split_last() else {
            let mask = head_mask & tail_mask;
            return ((head[A] & mask) != 0, (head[B] & mask) != 0);
        };
        let mut a = (head[A] & head_mask) | (tail[A] & tail_mask);
        let mut b = (head[B] & head_mask) | (tail[B] & tail_mask);
        for block in middle {
            a |= block[A];
            b |= block[B];
        }
        (a != 0, b != 0)
    }
}

/// Copy bytes from `src` to `dst` while they are plain JSON ASCII (not `< 0x20`, `>= 0x80`, `"`,
/// `\`, or, when `email` is true, `@` or `%`). Bytes in `dst` past the returned count may be
/// overwritten.
#[inline]
pub(crate) fn copy_plain_json(src: &[u8], dst: &mut [u8], email: bool) -> usize {
    let n = src.len().min(dst.len());
    let (src_in, dst_out) = (&src[..n], &mut dst[..n]);
    let mut done = 0usize;
    if n >= 64 {
        let ((sc, _), (dc, _)) = (src_in.as_chunks::<64>(), dst_out.as_chunks_mut::<64>());
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V4::try_new() {
            done = simd.vectorize(wide_x86::CopyPlain512(simd, sc, dc, email));
        } else {
            done = copy_plain_wide(sc, dc, email);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            done = copy_plain_wide(sc, dc, email);
        }
        if done < sc.len() * 64 {
            return done;
        }
    }
    for (&b, out) in src_in[done..].iter().zip(&mut dst_out[done..]) {
        if b < 0x20
            || !b.is_ascii()
            || matches!(b, b'"' | b'\\')
            || (email && matches!(b, b'@' | b'%'))
        {
            break;
        }
        *out = b;
        done += 1;
    }
    done
}

#[inline]
fn copy_plain_wide(src: &[[u8; 64]], dst: &mut [[u8; 64]], email: bool) -> usize {
    for (i, (s, d)) in src.iter().zip(dst.iter_mut()).enumerate() {
        let text = u8x64::from(*s);
        let is = |b: u8| text.simd_eq(u8x64::splat(b));
        let mut special = text | text.simd_lt(u8x64::splat(0x20)) | is(b'"') | is(b'\\');
        if email {
            special |= is(b'@') | is(b'%');
        }
        *d = *s;
        let stop = special.to_bitmask();
        if stop != 0 {
            return i * 64 + stop.trailing_zeros() as usize;
        }
    }
    src.len() * 64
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
#[allow(clippy::inline_always)]
mod wide_x86 {
    use super::{Block, Wanted, starts_in};
    use core::arch::x86_64::{__m128i, __m256i, __m512i};
    use pulp::x86::{V3, V4};

    /// The bits a byte may have for its first and for its second half. A byte is in a class if
    /// both halves have its bit.
    const HALVES: [[u8; 16]; 2] = {
        let classes: [(usize, &[u8]); 8] = [
            (0x3, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            (0x3, &[3, 4, 5, 6]),
            (0x2, &[0xD]),
            (0x4, &[0x0, 0x1, 0xA]),
            (0x7, &[0xA]),
            (0x5, &[0xF]),
            (0x6, &[0x2, 0x8]),
            (0x2, &[0xE]),
        ];
        let mut halves = [[0; 16]; 2];
        let mut class = 0;
        while class < 8 {
            let (first, second) = classes[class];
            halves[0][first] |= 1 << class;
            let mut i = 0;
            while i < second.len() {
                halves[1][second[i] as usize] |= 1 << class;
                i += 1;
            }
            class += 1;
        }
        halves
    };
    /// Bits of [`super::Classes`], in the same order.
    const CLASS_BITS: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

    /// 64 bytes at once.
    pub(super) struct Starts512<'a> {
        pub(super) simd: V4,
        pub(super) text: &'a [[u8; 64]],
        pub(super) wanted: &'a Wanted,
        pub(super) starts: &'a mut [u64],
    }

    impl pulp::NullaryFnOnce for Starts512<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let [first, second] =
                HALVES.map(|half| all._mm512_broadcast_i32x4(pulp::cast::<_, __m128i>(half)));
            let low = all._mm512_set1_epi8(0x0F);
            let class_bits = CLASS_BITS.map(|bits| all._mm512_set1_epi8(bits.cast_signed()));
            let backslash = all._mm512_set1_epi8(b'\\'.cast_signed());
            for (block, starts) in self.text.iter().zip(self.starts) {
                let text: __m512i = pulp::cast(*block);
                let top = all._mm512_and_si512(bytes._mm512_srli_epi16::<4>(text), low);
                // (bytes from 0x80 get no bits from the second one)
                let found = all._mm512_and_si512(
                    bytes._mm512_shuffle_epi8(first, top),
                    bytes._mm512_shuffle_epi8(second, text),
                );
                let classes = class_bits.map(|bits| bytes._mm512_test_epi8_mask(found, bits));
                let backslashes = bytes._mm512_cmpeq_epi8_mask(text, backslash);
                *starts = starts_in(classes, backslashes, self.wanted);
            }
        }
    }

    /// 32 bytes at once.
    pub(super) struct Starts256<'a> {
        pub(super) simd: V3,
        pub(super) text: &'a [[u8; 64]],
        pub(super) wanted: &'a Wanted,
        pub(super) starts: &'a mut [u64],
    }

    impl pulp::NullaryFnOnce for Starts256<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let [first, second] =
                HALVES.map(|half| avx2._mm256_broadcastsi128_si256(pulp::cast::<_, __m128i>(half)));
            let low = avx._mm256_set1_epi8(0x0F);
            let class_bits = CLASS_BITS.map(|bits| avx._mm256_set1_epi8(bits.cast_signed()));
            let backslash = avx._mm256_set1_epi8(b'\\'.cast_signed());
            for (block, starts) in self.text.iter().zip(self.starts) {
                let halves: [__m256i; 2] = pulp::cast(*block);
                let found = halves.map(|text| {
                    let top = avx2._mm256_and_si256(avx2._mm256_srli_epi16::<4>(text), low);
                    avx2._mm256_and_si256(
                        avx2._mm256_shuffle_epi8(first, top),
                        avx2._mm256_shuffle_epi8(second, text),
                    )
                });
                let classes = class_bits.map(|bits| {
                    let [low, high] = found.map(|found| {
                        let none = avx2._mm256_cmpeq_epi8(
                            avx2._mm256_and_si256(found, bits),
                            avx._mm256_setzero_si256(),
                        );
                        u64::from(!avx2._mm256_movemask_epi8(none).cast_unsigned())
                    });
                    low | (high << 32)
                });
                let [low, high] = halves.map(|text| {
                    let same = avx2._mm256_cmpeq_epi8(text, backslash);
                    u64::from(avx2._mm256_movemask_epi8(same).cast_unsigned())
                });
                *starts = starts_in(classes, low | (high << 32), self.wanted);
            }
        }
    }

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
            let [
                newline,
                space,
                tab,
                quote,
                backslash,
                at_sign,
                percent,
                first_plain,
            ] = [b'\n', b' ', b'\t', b'"', b'\\', b'@', b'%', 0x20]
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
                    bytes._mm512_cmpeq_epi8_mask(text, at_sign)
                        | bytes._mm512_cmpeq_epi8_mask(text, percent),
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
            let [
                newline,
                space,
                tab,
                quote,
                backslash,
                at_sign,
                percent,
                first_plain,
            ] = [b'\n', b' ', b'\t', b'"', b'\\', b'@', b'%', 0x20]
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
                    let email = avx2._mm256_or_si256(
                        avx2._mm256_cmpeq_epi8(text, at_sign),
                        avx2._mm256_cmpeq_epi8(text, percent),
                    );
                    *found = [
                        avx2._mm256_movemask_epi8(newlines).cast_unsigned(),
                        avx2._mm256_movemask_epi8(separators).cast_unsigned(),
                        avx2._mm256_movemask_epi8(special).cast_unsigned(),
                        avx2._mm256_movemask_epi8(email).cast_unsigned(),
                    ];
                }
                let [low, high] = found;
                for ((marks, low), high) in marks.iter_mut().zip(low).zip(high) {
                    *marks = u64::from(low) | (u64::from(high) << 32);
                }
            }
        }
    }

    /// Low-nibble LUT matching `"`, `\` (and `@`, `%` when email scanning is on) in ASCII.
    const LUT_EM: [u8; 16] = [b'@', 0, b'"', 0, 0, b'%', 0, 0, 0, 0, 0, 0, b'\\', 0, 0, 0];
    const LUT_NO: [u8; 16] = [0, 0, b'"', 0, 0, 0, 0, 0, 0, 0, 0, 0, b'\\', 0, 0, 0];

    pub(super) struct CopyPlain512<'a>(
        pub(super) V4,
        pub(super) &'a [[u8; 64]],
        pub(super) &'a mut [[u8; 64]],
        pub(super) bool,
    );
    impl pulp::NullaryFnOnce for CopyPlain512<'_> {
        type Output = usize;
        #[inline(always)]
        fn call(self) -> usize {
            let (all, bytes) = (self.0.avx512f, self.0.avx512bw);
            let plain = all._mm512_set1_epi8(0x20);
            let lut = all._mm512_broadcast_i32x4(pulp::cast::<[u8; 16], __m128i>(if self.3 {
                LUT_EM
            } else {
                LUT_NO
            }));
            for (i, (s, d)) in self.1.iter().zip(self.2.iter_mut()).enumerate() {
                let text: __m512i = pulp::cast(*s);
                *d = *s;
                let stop = bytes._mm512_cmplt_epi8_mask(text, plain)
                    | bytes._mm512_cmpeq_epi8_mask(text, bytes._mm512_shuffle_epi8(lut, text));
                if stop != 0 {
                    return i * 64 + stop.trailing_zeros() as usize;
                }
            }
            self.1.len() * 64
        }
    }

    /// High- and low-nibble bitmasks for ASCII word bytes (`0-9`, `A-Z`, `a-z`, `_`).
    const WORD_HALVES: [[u8; 16]; 2] = [
        [
            0, 0, 0, 0x01, 0x02, 0x0C, 0x02, 0x04, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        [
            0x05, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x02, 0x02, 0x02,
            0x02, 0x0A,
        ],
    ];

    /// 64 bytes at once: bitmask of ASCII word bytes.
    pub(super) struct Words512<'a> {
        pub(super) simd: V4,
        pub(super) blocks: &'a [[u8; 64]],
        pub(super) masks: &'a mut [u64],
    }

    impl pulp::NullaryFnOnce for Words512<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let [first, second] =
                WORD_HALVES.map(|half| all._mm512_broadcast_i32x4(pulp::cast::<_, __m128i>(half)));
            let low = all._mm512_set1_epi8(0x0F);
            for (block, mask) in self.blocks.iter().zip(self.masks) {
                let text: __m512i = pulp::cast(*block);
                let top = all._mm512_and_si512(bytes._mm512_srli_epi16::<4>(text), low);
                let found = all._mm512_and_si512(
                    bytes._mm512_shuffle_epi8(first, top),
                    bytes._mm512_shuffle_epi8(second, text),
                );
                *mask = bytes._mm512_test_epi8_mask(found, found);
            }
        }
    }

    /// 32 bytes at once: bitmask of ASCII word bytes.
    pub(super) struct Words256<'a> {
        pub(super) simd: V3,
        pub(super) blocks: &'a [[u8; 64]],
        pub(super) masks: &'a mut [u64],
    }

    impl pulp::NullaryFnOnce for Words256<'_> {
        type Output = ();
        #[inline(always)]
        fn call(self) {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let [first, second] = WORD_HALVES
                .map(|half| avx2._mm256_broadcastsi128_si256(pulp::cast::<_, __m128i>(half)));
            let low = avx._mm256_set1_epi8(0x0F);
            let zero = avx._mm256_setzero_si256();
            for (block, mask) in self.blocks.iter().zip(self.masks) {
                let halves: [__m256i; 2] = pulp::cast(*block);
                let [lo, hi] = halves.map(|text| {
                    let top = avx2._mm256_and_si256(avx2._mm256_srli_epi16::<4>(text), low);
                    let found = avx2._mm256_and_si256(
                        avx2._mm256_shuffle_epi8(first, top),
                        avx2._mm256_shuffle_epi8(second, text),
                    );
                    let none = avx2._mm256_cmpeq_epi8(found, zero);
                    u64::from(!avx2._mm256_movemask_epi8(none).cast_unsigned())
                });
                *mask = lo | (hi << 32);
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
    let email = is(b'@') | is(b'%');
    [newline, separator, special, email].map(u8x64::to_bitmask)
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
                b == b'@' || b == b'%',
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

    /// Rules of [`starts_in`], byte by byte.
    fn starts_simply(text: &[u8; 64], wanted: &Wanted) -> u64 {
        let digit = |at: Option<usize>, unknown: bool| {
            at.and_then(|at| text.get(at))
                .map_or(unknown, u8::is_ascii_digit)
        };
        let is = |at: Option<usize>, any: &[u8]| {
            at.and_then(|at| text.get(at))
                .is_none_or(|b| any.contains(b))
        };
        let mut starts = 0;
        for (i, &b) in text.iter().enumerate() {
            let after = |n: usize| Some(i + n);
            let before = |n: usize| i.checked_sub(n);
            let digits = |n: usize| (1..=n).all(|n| digit(after(n), true));
            let around = digit(before(1), true) && digit(after(1), true);
            let start = match b {
                b'@' | b'A' | b'J' => true,
                b'z' => is(before(2), b"@AJ"),
                b'\\' => wanted.card != 0 && digit(after(5), true) && is(after(6), b"3456"),
                b'-' => wanted.ssn != 0 && around && is(after(3), b"-"),
                b'.' => wanted.ip != 0 && around,
                b'_' => wanted.github != 0 && (is(before(1), b"bh") || is(before(2), b"bh")),
                b'0'..=b'9' => {
                    (wanted.phone != 0 && digits(2) && !digit(after(3), false))
                        || (wanted.card != 0
                            && (b'3'..=b'6').contains(&b)
                            && digits(3)
                            && !digit(before(1), false))
                }
                _ => false,
            };
            starts |= u64::from(start) << i;
        }
        starts
    }

    #[test]
    fn starts_are_the_same_with_every_instruction_set() {
        const BYTES: &[u8] = b"0123456789345634--__@AJzbhh.. axIa/\\\\\x00\xb0\xad\xc1\xff\n";
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for round in 0..20_000usize {
            let block: [u8; 64] = std::array::from_fn(|i| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                if round < 256 && i % 8 == 0 {
                    u8::try_from(round).unwrap()
                } else {
                    BYTES[usize::try_from(seed % BYTES.len() as u64).unwrap()]
                }
            });
            let on = |bit: usize| if round >> bit & 1 == 1 { u64::MAX } else { 0 };
            let wanted = &Wanted {
                card: on(0),
                ssn: on(1),
                github: on(2),
                ip: on(3),
                phone: on(4),
            };
            let want = starts_simply(&block, wanted);
            let shown = block.escape_ascii().to_string();
            assert_eq!(
                starts_in(byte_classes(&block), backslashes(&block), wanted),
                want,
                "{shown}"
            );
            let mut starts = [0];
            find_starts(&[block], wanted, &mut starts);
            assert_eq!(starts, [want], "{shown}");
            #[cfg(target_arch = "x86_64")]
            if let Some(simd) = pulp::x86::V3::try_new() {
                let (text, starts) = (&[block], &mut [0]);
                simd.vectorize(wide_x86::Starts256 {
                    simd,
                    text,
                    wanted,
                    starts,
                });
                assert_eq!(*starts, [want], "{shown}");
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

    #[test]
    fn any_and_any_two_match_plain_scan_across_block_edges() {
        let mut text = vec![b'a'; 300];
        text[0] = b'"';
        text[63] = b'@';
        text[64] = b'\\';
        text[127] = b'%';
        text[128] = 0x80;
        text[255] = b'\x01';
        text[256] = b'@';
        text[299] = b'%';

        let mut marks = ByteMarks::default();
        marks.cover(&text, text.len());

        let is_special = |b: u8| b < 0x20 || !b.is_ascii() || b == b'"' || b == b'\\';
        let is_email = |b: u8| b == b'@' || b == b'%';

        for from in 0..=text.len() {
            for end in from..=text.len() {
                let want_special = text[from..end].iter().any(|&b| is_special(b));
                let want_email = text[from..end].iter().any(|&b| is_email(b));
                assert_eq!(
                    marks.any::<SPECIAL>(from, end),
                    want_special,
                    "any SPECIAL {from}..{end}"
                );
                assert_eq!(
                    marks.any::<EMAIL_MARK>(from, end),
                    want_email,
                    "any EMAIL_MARK {from}..{end}"
                );
                assert_eq!(
                    marks.any_two::<SPECIAL, EMAIL_MARK>(from, end),
                    (want_special, want_email),
                    "any_two {from}..{end}"
                );
            }
        }
    }

    #[test]
    fn next_covering_spans_multiple_steps() {
        let mut text = vec![b'x'; STEP * 2 + 137];
        let positions = [0, 63, 64, STEP - 1, STEP, STEP + 1, text.len() - 1];
        for &at in &positions {
            text[at] = b'"';
        }
        let mut marks = ByteMarks::default();
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(hit) = marks.next_covering::<SPECIAL>(&text, at) {
            found.push(hit);
            at = hit + 1;
        }
        assert_eq!(found, positions);
        assert_eq!(marks.next_covering::<SPECIAL>(&text, text.len()), None);
        assert_eq!(ByteMarks::default().next_covering::<SPECIAL>(&[], 0), None);
    }

    #[test]
    fn copy_plain_json_matches_scalar_for_every_byte_and_block_edge() {
        let is_stop = |b: u8, email: bool| {
            b < 0x20
                || !b.is_ascii()
                || b == b'"'
                || b == b'\\'
                || (email && (b == b'@' || b == b'%'))
        };
        for email in [false, true] {
            for b in 0..=255u8 {
                for at in [0usize, 1, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 191] {
                    let len = (at + 17).max(192);
                    let mut src = vec![b'a'; len];
                    src[at] = b;
                    let want = src.iter().position(|&c| is_stop(c, email)).unwrap_or(len);

                    let mut dst = vec![0xEE; len];
                    let got = copy_plain_json(&src, &mut dst, email);
                    assert_eq!(got, want, "email={email} byte={b:#x} at={at}");
                    assert_eq!(&dst[..got], &src[..got]);

                    let (s_chunks, _) = src.as_chunks::<64>();
                    let mut wdst = vec![[0xEE; 64]; s_chunks.len()];
                    let copied = copy_plain_wide(s_chunks, &mut wdst, email);
                    let expected = want.min(s_chunks.len() * 64);
                    assert_eq!(copied, expected, "wide email={email} byte={b:#x} at={at}");
                    let wbytes: &[u8] = wdst.as_flattened();
                    assert_eq!(&wbytes[..copied], &src[..copied]);
                }
            }
            // Empty, short, exact block sizes, and shorter destination buffer.
            for len in [0usize, 1, 31, 32, 33, 63, 64, 65, 128, 300] {
                let src = vec![b'z'; len];
                let mut dst = vec![0u8; len];
                assert_eq!(copy_plain_json(&src, &mut dst, email), len);
                assert_eq!(dst, src);
                let short = len / 2;
                let mut small = vec![0u8; short];
                assert_eq!(copy_plain_json(&src, &mut small, email), short);
                assert_eq!(small, src[..short]);
            }
        }
    }

    #[test]
    fn word_masks_match_is_word_byte_for_every_byte() {
        let simple = |block: &[u8; 64]| {
            let mut mask = 0u64;
            for (i, &b) in block.iter().enumerate() {
                if crate::word_index::is_word_byte(b) {
                    mask |= 1u64 << i;
                }
            }
            mask
        };
        for b in 0..=255u8 {
            for at in [0usize, 1, 15, 16, 31, 32, 62, 63] {
                let mut block = [b' '; 64];
                block[at] = b;
                let want = simple(&block);
                assert_eq!(word_mask_64(&block), want, "{b:#x} at {at}");
                let mut masks = [0u64];
                word_masks(&[block], &mut masks);
                assert_eq!(masks, [want], "{b:#x} at {at}");
                #[cfg(target_arch = "x86_64")]
                if let Some(simd) = pulp::x86::V3::try_new() {
                    let (blocks, masks) = (&[block], &mut [0u64]);
                    simd.vectorize(wide_x86::Words256 {
                        simd,
                        blocks,
                        masks,
                    });
                    assert_eq!(*masks, [want], "avx2 {b:#x} at {at}");
                }
            }
        }
    }
}
