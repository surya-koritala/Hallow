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

/// One 64-byte block of bitmasks for plain-ASCII `key=value` scanning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KvMaskBlock {
    pub(crate) eq: u64,
    pub(crate) quote: u64,
    pub(crate) space: u64,
    pub(crate) key: u64,
    pub(crate) comma: u64,
}

/// Aggregate counts collected while building [`KvMaskBlock`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KvMarkSummary {
    pub(crate) any_comma: bool,
    pub(crate) eq_count: u32,
    pub(crate) quote_count: u32,
}

/// Result of scanning a JSON body into outside-string structural and quote offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonMarkOutcome {
    Ok {
        colon_count: u32,
        comma_count: u32,
        quote_count: u32,
    },
    Invalid,
    Fallback,
}

/// Whether every byte is printable ASCII (`0x20..0x80`) and not `\`.
#[inline]
pub(crate) fn is_plain_ascii_no_bs(bytes: &[u8]) -> bool {
    let (chunks, rest) = bytes.as_chunks::<64>();
    if !chunks.is_empty() {
        #[cfg(target_arch = "x86_64")]
        let chunks_ok = if let Some(simd) = pulp::x86::V4::try_new() {
            simd.vectorize(wide_x86::PlainNoBs512 { simd, chunks })
        } else if let Some(simd) = pulp::x86::V3::try_new() {
            simd.vectorize(wide_x86::PlainNoBs256 { simd, chunks })
        } else {
            plain_no_bs_wide(chunks)
        };
        #[cfg(not(target_arch = "x86_64"))]
        let chunks_ok = plain_no_bs_wide(chunks);
        if !chunks_ok {
            return false;
        }
    }
    for &b in rest {
        if b < 0x20 || !b.is_ascii() || b == b'\\' {
            return false;
        }
    }
    true
}

#[inline]
fn plain_no_bs_wide(chunks: &[[u8; 64]]) -> bool {
    for block in chunks {
        let v = u8x64::from(*block);
        let bad = v | v.simd_lt(u8x64::splat(0x20)) | v.simd_eq(u8x64::splat(b'\\'));
        if bad.to_bitmask() != 0 {
            return false;
        }
    }
    true
}

/// Build `key=value` bitmasks for all 64-byte blocks of `data` in one SIMD pass.
/// Returns `None` if `data` contains any control byte (`< 0x20`), non-ASCII (`>= 0x80`), or `\`.
pub(crate) fn mark_kv_blocks(data: &[u8], out: &mut Vec<KvMaskBlock>) -> Option<KvMarkSummary> {
    out.clear();
    out.reserve(data.len().div_ceil(64));
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(wide_x86::Kv512 { simd, data, out });
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(wide_x86::Kv256 { simd, data, out });
        }
    }
    mark_kv_blocks_wide(data, out)
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn kv_mask_chunk(chunk: [u8; 64]) -> Option<KvMaskBlock> {
    let v = u8x64::from(chunk);
    let bad = v | v.simd_lt(u8x64::splat(0x20)) | v.simd_eq(u8x64::splat(b'\\'));
    if bad.to_bitmask() != 0 {
        return None;
    }
    let eq = v.simd_eq(u8x64::splat(b'=')).to_bitmask();
    let quote = v.simd_eq(u8x64::splat(b'"')).to_bitmask();
    let space = v.simd_eq(u8x64::splat(b' ')).to_bitmask();
    let comma = v.simd_eq(u8x64::splat(b',')).to_bitmask();
    let digit = (v - u8x64::splat(b'0')).simd_lt(u8x64::splat(10));
    let letter = ((v | u8x64::splat(0x20)) - u8x64::splat(b'a')).simd_lt(u8x64::splat(26));
    let dot_dash = (v - u8x64::splat(b'-')).simd_lt(u8x64::splat(2));
    let under = v.simd_eq(u8x64::splat(b'_'));
    let key = (digit | letter | dot_dash | under).to_bitmask();
    Some(KvMaskBlock {
        eq,
        quote,
        space,
        key,
        comma,
    })
}

fn mark_kv_blocks_wide(data: &[u8], out: &mut Vec<KvMaskBlock>) -> Option<KvMarkSummary> {
    let (chunks, rest) = data.as_chunks::<64>();
    let mut any_comma = false;
    let mut eq_count = 0u32;
    let mut quote_count = 0u32;
    for chunk in chunks {
        let blk = kv_mask_chunk(*chunk)?;
        any_comma |= blk.comma != 0;
        eq_count = eq_count.wrapping_add(blk.eq.count_ones());
        quote_count = quote_count.wrapping_add(blk.quote.count_ones());
        out.push(blk);
    }
    if !rest.is_empty() {
        // `b'!'` has all mask bits zero, so trailing lanes past `data.len()` never match.
        let mut tail = [b'!'; 64];
        tail[..rest.len()].copy_from_slice(rest);
        let blk = kv_mask_chunk(tail)?;
        any_comma |= blk.comma != 0;
        eq_count = eq_count.wrapping_add(blk.eq.count_ones());
        quote_count = quote_count.wrapping_add(blk.quote.count_ones());
        out.push(blk);
    }
    Some(KvMarkSummary {
        any_comma,
        eq_count,
        quote_count,
    })
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn prefix_xor_quote(quote: u64, carry: &mut u64) -> u64 {
    let mut p = quote;
    p ^= p << 1;
    p ^= p << 2;
    p ^= p << 4;
    p ^= p << 8;
    p ^= p << 16;
    p ^= p << 32;
    let in_str = p ^ *carry;
    *carry = 0u64.wrapping_sub(in_str >> 63);
    in_str
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn drain_json_marks(mut marks: u64, base: u32, out: &mut Vec<u32>) {
    if marks == 0 {
        return;
    }
    let mut buf = [0u32; 64];
    let mut n = 0usize;
    while marks != 0 && n < 64 {
        buf[n] = base + marks.trailing_zeros();
        n += 1;
        marks &= marks - 1;
    }
    out.extend_from_slice(&buf[..n]);
}

/// Extract sorted positions of quotes and outside-string JSON structural marks (`{ } [ ] : ,`)
/// in one SIMD pass. Returns `Fallback` if `data` has any `\`, any byte `>= 0x80`, or any
/// control byte (`< 0x20`) inside a string, and `Invalid` if quotes are unbalanced.
pub(crate) fn mark_json_blocks(
    data: &[u8],
    base_offset: u32,
    out: &mut Vec<u32>,
) -> JsonMarkOutcome {
    out.clear();
    if u32::try_from(data.len())
        .ok()
        .and_then(|n| base_offset.checked_add(n))
        .is_none()
    {
        return JsonMarkOutcome::Invalid;
    }
    out.reserve((data.len() / 4 + 8).min(64 * 1024));
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(simd) = pulp::x86::V4::try_new() {
            return simd.vectorize(wide_x86::Json512 {
                simd,
                data,
                base_offset,
                out,
            });
        }
        if let Some(simd) = pulp::x86::V3::try_new() {
            return simd.vectorize(wide_x86::Json256 {
                simd,
                data,
                base_offset,
                out,
            });
        }
    }
    mark_json_blocks_wide(data, base_offset, out)
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn json_mark_chunk(chunk: [u8; 64], carry: &mut u64) -> Option<(u64, u32, u32, u32)> {
    let v = u8x64::from(chunk);
    if (v | v.simd_eq(u8x64::splat(b'\\'))).to_bitmask() != 0 {
        return None;
    }
    let quote = v.simd_eq(u8x64::splat(b'"')).to_bitmask();
    let ctrl = v.simd_lt(u8x64::splat(0x20)).to_bitmask();
    let in_str = prefix_xor_quote(quote, carry);
    if (in_str & ctrl) != 0 {
        return None;
    }
    let colon = v.simd_eq(u8x64::splat(b':')).to_bitmask();
    let comma = v.simd_eq(u8x64::splat(b',')).to_bitmask();
    let v_or = v | u8x64::splat(0x20);
    let braces = (v_or.simd_eq(u8x64::splat(b'{')) | v_or.simd_eq(u8x64::splat(b'}'))).to_bitmask();
    let outside = !in_str;
    let out_colon = colon & outside;
    let out_comma = comma & outside;
    let marks = out_colon | out_comma | (braces & outside) | quote;
    Some((
        marks,
        out_colon.count_ones(),
        out_comma.count_ones(),
        quote.count_ones(),
    ))
}

fn mark_json_blocks_wide(data: &[u8], base_offset: u32, out: &mut Vec<u32>) -> JsonMarkOutcome {
    let (chunks, rest) = data.as_chunks::<64>();
    let mut carry = 0u64;
    let mut base = base_offset;
    let mut colon_count = 0u32;
    let mut comma_count = 0u32;
    let mut quote_count = 0u32;
    for chunk in chunks {
        let Some((marks, col, com, quo)) = json_mark_chunk(*chunk, &mut carry) else {
            return JsonMarkOutcome::Fallback;
        };
        colon_count = colon_count.wrapping_add(col);
        comma_count = comma_count.wrapping_add(com);
        quote_count = quote_count.wrapping_add(quo);
        drain_json_marks(marks, base, out);
        base = base.wrapping_add(64);
    }
    if !rest.is_empty() {
        // `b' '` has zero bits in quote, backslash, structural, and ctrl/non-ASCII masks.
        let mut tail = [b' '; 64];
        tail[..rest.len()].copy_from_slice(rest);
        let Some((marks, col, com, quo)) = json_mark_chunk(tail, &mut carry) else {
            return JsonMarkOutcome::Fallback;
        };
        colon_count = colon_count.wrapping_add(col);
        comma_count = comma_count.wrapping_add(com);
        quote_count = quote_count.wrapping_add(quo);
        drain_json_marks(marks, base, out);
    }
    if carry == 0 {
        JsonMarkOutcome::Ok {
            colon_count,
            comma_count,
            quote_count,
        }
    } else {
        JsonMarkOutcome::Invalid
    }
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

    /// Block slice and boundary masks covering `from..end` for walking `SPECIAL` bits directly.
    #[inline]
    pub(crate) fn block_span(
        &self,
        from: usize,
        end: usize,
    ) -> Option<(usize, u64, u64, &[[u64; 4]])> {
        if from >= end {
            return Some((0, 0, 0, &[]));
        }
        if end > self.covered {
            return None;
        }
        let first = from / 64;
        let last = (end - 1) / 64;
        let blocks = self.blocks.get(first..=last)?;
        let head_mask = u64::MAX << (from % 64);
        let tail_mask = u64::MAX >> (0usize.wrapping_sub(end) & 63);
        Some((first, head_mask, tail_mask, blocks))
    }
}

/// Kinds of [`TextMarks`]: what [`SPECIAL`] and [`SEPARATOR`] stand for, bytes that are no digit, and
/// three single letters.
pub(crate) mod kind {
    pub(crate) const SPECIAL: usize = 0;
    pub(crate) const SEPARATOR: usize = 1;
    pub(crate) const NO_DIGIT: usize = 2;
    pub(crate) const EQUALS: usize = 3;
    pub(crate) const COMMA: usize = 4;
    pub(crate) const DOT: usize = 5;
    pub(crate) const COUNT: usize = 6;
}

/// The longest text that [`TextMarks`] are for.
const MARKED_TEXT_BYTES: usize = 16 * 1024;

/// The marks of one text. All of a kind are in one piece, so one read gives those of the next bytes.
#[derive(Debug)]
pub(crate) struct TextMarks {
    kinds: Box<[[u8; MARKED_TEXT_BYTES / 8 + 16]; kind::COUNT]>,
}

impl Default for TextMarks {
    fn default() -> Self {
        Self {
            kinds: Box::new([[0; MARKED_TEXT_BYTES / 8 + 16]; kind::COUNT]),
        }
    }
}

impl TextMarks {
    /// How many marks one read gives for sure.
    pub(crate) const READ: usize = 57;

    /// Mark `text`. `false` when it is too long.
    #[inline]
    pub(crate) fn set(&mut self, text: &[u8]) -> bool {
        if text.len() > MARKED_TEXT_BYTES {
            return false;
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V4::try_new() {
            simd.vectorize(wide_x86::MarkText {
                simd,
                text,
                marks: self,
            });
            return true;
        }
        let (whole, rest) = text.as_chunks::<64>();
        for (at, block) in whole.iter().enumerate() {
            self.put(at, text_marks_of(block));
        }
        let mut last = [0u8; 64];
        last[..rest.len()].copy_from_slice(rest);
        self.put(whole.len(), text_marks_of(&last));
        true
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn put(&mut self, block: usize, marks: [u64; kind::COUNT]) {
        for (kind, marks) in self.kinds.iter_mut().zip(marks) {
            if let Some(to) = kind.get_mut(block * 8..block * 8 + 8) {
                to.copy_from_slice(&marks.to_le_bytes());
            }
        }
    }

    /// The marks from `at` on, at least [`Self::READ`] of them.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn from<const KIND: usize>(&self, at: usize) -> u64 {
        self.kinds[KIND]
            .get(at / 8..)
            .and_then(|marks| marks.first_chunk::<8>())
            .map_or(0, |marks| u64::from_le_bytes(*marks) >> (at % 8))
    }

    /// Where the first mark in `at..end` is, or `end`.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn next<const KIND: usize>(&self, mut at: usize, end: usize) -> usize {
        loop {
            let marks = self.from::<KIND>(at);
            if marks != 0 {
                return (at + marks.trailing_zeros() as usize).min(end);
            }
            at += Self::READ;
            if at >= end {
                return end;
            }
        }
    }
}

fn text_marks_of(block: &[u8; 64]) -> [u64; kind::COUNT] {
    let text = u8x64::from(*block);
    let is = |b: u8| text.simd_eq(u8x64::splat(b));
    let mut digits = 0u64;
    for (at, byte) in block.iter().enumerate() {
        digits |= u64::from(byte.is_ascii_digit()) << at;
    }
    [
        (text | text.simd_lt(u8x64::splat(0x20)) | is(b'"') | is(b'\\')).to_bitmask(),
        (is(b'\n') | is(b' ') | is(b'\t')).to_bitmask(),
        !digits,
        is(b'=').to_bitmask(),
        is(b',').to_bitmask(),
        is(b'.').to_bitmask(),
    ]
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
    use super::{
        Block, JsonMarkOutcome, KvMarkSummary, KvMaskBlock, Wanted, drain_json_marks,
        prefix_xor_quote, starts_in,
    };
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

    pub(super) struct MarkText<'a> {
        pub(super) simd: V4,
        pub(super) text: &'a [u8],
        pub(super) marks: &'a mut super::TextMarks,
    }

    impl pulp::NullaryFnOnce for MarkText<'_> {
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
                equals,
                comma,
                dot,
                first_plain,
                zero,
                nine,
            ] = [
                b'\n', b' ', b'\t', b'"', b'\\', b'=', b',', b'.', 0x20, b'0', 9,
            ]
            .map(|b: u8| all._mm512_set1_epi8(b.cast_signed()));
            let (whole, rest) = self.text.as_chunks::<64>();
            let mut last = [0u8; 64];
            last[..rest.len()].copy_from_slice(rest);
            // (no closures here, because they are not made for these registers)
            for (at, block) in whole.iter().chain([&last]).enumerate() {
                let text: __m512i = pulp::cast(*block);
                let marks = [
                    bytes._mm512_cmplt_epi8_mask(text, first_plain)
                        | bytes._mm512_cmpeq_epi8_mask(text, quote)
                        | bytes._mm512_cmpeq_epi8_mask(text, backslash),
                    bytes._mm512_cmpeq_epi8_mask(text, newline)
                        | bytes._mm512_cmpeq_epi8_mask(text, space)
                        | bytes._mm512_cmpeq_epi8_mask(text, tab),
                    bytes._mm512_cmpgt_epu8_mask(bytes._mm512_sub_epi8(text, zero), nine),
                    bytes._mm512_cmpeq_epi8_mask(text, equals),
                    bytes._mm512_cmpeq_epi8_mask(text, comma),
                    bytes._mm512_cmpeq_epi8_mask(text, dot),
                ];
                self.marks.put(at, marks);
            }
        }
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

    /// High- and low-nibble bitmasks for KV key bytes (`0-9`, `A-Z`, `a-z`, `-`, `.`, `_`).
    const KV_KEY_HALVES: [[u8; 16]; 2] = [
        [
            0, 0, 0x10, 0x01, 0x02, 0x0C, 0x02, 0x04, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        [
            0x05, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x02, 0x02, 0x12,
            0x12, 0x0A,
        ],
    ];

    /// 64 bytes at once: check all bytes are `0x20..0x80` and not `\`.
    pub(super) struct PlainNoBs512<'a> {
        pub(super) simd: V4,
        pub(super) chunks: &'a [[u8; 64]],
    }

    impl pulp::NullaryFnOnce for PlainNoBs512<'_> {
        type Output = bool;
        #[inline(always)]
        fn call(self) -> bool {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let plain = all._mm512_set1_epi8(0x20);
            let backslash = all._mm512_set1_epi8(b'\\'.cast_signed());
            for block in self.chunks {
                let text: __m512i = pulp::cast(*block);
                let bad = bytes._mm512_cmplt_epi8_mask(text, plain)
                    | bytes._mm512_cmpeq_epi8_mask(text, backslash);
                if bad != 0 {
                    return false;
                }
            }
            true
        }
    }

    /// 32 bytes at once: check all bytes are `0x20..0x80` and not `\`.
    pub(super) struct PlainNoBs256<'a> {
        pub(super) simd: V3,
        pub(super) chunks: &'a [[u8; 64]],
    }

    impl pulp::NullaryFnOnce for PlainNoBs256<'_> {
        type Output = bool;
        #[inline(always)]
        fn call(self) -> bool {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let plain = avx._mm256_set1_epi8(0x20);
            let backslash = avx._mm256_set1_epi8(b'\\'.cast_signed());
            for block in self.chunks {
                let [lo, hi]: [__m256i; 2] = pulp::cast(*block);
                let bad_lo = avx2._mm256_or_si256(
                    avx2._mm256_cmpgt_epi8(plain, lo),
                    avx2._mm256_cmpeq_epi8(lo, backslash),
                );
                let bad_hi = avx2._mm256_or_si256(
                    avx2._mm256_cmpgt_epi8(plain, hi),
                    avx2._mm256_cmpeq_epi8(hi, backslash),
                );
                if avx2._mm256_movemask_epi8(avx2._mm256_or_si256(bad_lo, bad_hi)) != 0 {
                    return false;
                }
            }
            true
        }
    }

    #[derive(Clone, Copy)]
    struct Kv512State {
        simd: V4,
        first: __m512i,
        second: __m512i,
        low: __m512i,
        plain: __m512i,
        backslash: __m512i,
        eq_v: __m512i,
        quote_v: __m512i,
        space_v: __m512i,
        comma_v: __m512i,
    }

    impl Kv512State {
        #[inline(always)]
        fn mark_chunk(self, chunk: [u8; 64]) -> Option<KvMaskBlock> {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let text: __m512i = pulp::cast(chunk);
            let bad = bytes._mm512_cmplt_epi8_mask(text, self.plain)
                | bytes._mm512_cmpeq_epi8_mask(text, self.backslash);
            if bad != 0 {
                return None;
            }
            let eq = bytes._mm512_cmpeq_epi8_mask(text, self.eq_v);
            let quote = bytes._mm512_cmpeq_epi8_mask(text, self.quote_v);
            let space = bytes._mm512_cmpeq_epi8_mask(text, self.space_v);
            let comma = bytes._mm512_cmpeq_epi8_mask(text, self.comma_v);
            let top = all._mm512_and_si512(bytes._mm512_srli_epi16::<4>(text), self.low);
            let found = all._mm512_and_si512(
                bytes._mm512_shuffle_epi8(self.first, top),
                bytes._mm512_shuffle_epi8(self.second, text),
            );
            let key = bytes._mm512_test_epi8_mask(found, found);
            Some(KvMaskBlock {
                eq,
                quote,
                space,
                key,
                comma,
            })
        }
    }

    /// 64 bytes at once: build `key=value` masks for an entire log body.
    pub(super) struct Kv512<'a> {
        pub(super) simd: V4,
        pub(super) data: &'a [u8],
        pub(super) out: &'a mut Vec<KvMaskBlock>,
    }

    impl pulp::NullaryFnOnce for Kv512<'_> {
        type Output = Option<KvMarkSummary>;
        #[inline(always)]
        fn call(self) -> Option<KvMarkSummary> {
            let all = self.simd.avx512f;
            let state = Kv512State {
                simd: self.simd,
                first: all._mm512_broadcast_i32x4(pulp::cast::<_, __m128i>(KV_KEY_HALVES[0])),
                second: all._mm512_broadcast_i32x4(pulp::cast::<_, __m128i>(KV_KEY_HALVES[1])),
                low: all._mm512_set1_epi8(0x0F),
                plain: all._mm512_set1_epi8(0x20),
                backslash: all._mm512_set1_epi8(b'\\'.cast_signed()),
                eq_v: all._mm512_set1_epi8(b'='.cast_signed()),
                quote_v: all._mm512_set1_epi8(b'"'.cast_signed()),
                space_v: all._mm512_set1_epi8(b' '.cast_signed()),
                comma_v: all._mm512_set1_epi8(b','.cast_signed()),
            };
            let (chunks, rest) = self.data.as_chunks::<64>();
            let mut any_comma = false;
            let mut eq_count = 0u32;
            let mut quote_count = 0u32;
            for chunk in chunks {
                let blk = state.mark_chunk(*chunk)?;
                any_comma |= blk.comma != 0;
                eq_count = eq_count.wrapping_add(blk.eq.count_ones());
                quote_count = quote_count.wrapping_add(blk.quote.count_ones());
                self.out.push(blk);
            }
            if !rest.is_empty() {
                let mut tail = [b'!'; 64];
                tail[..rest.len()].copy_from_slice(rest);
                let blk = state.mark_chunk(tail)?;
                any_comma |= blk.comma != 0;
                eq_count = eq_count.wrapping_add(blk.eq.count_ones());
                quote_count = quote_count.wrapping_add(blk.quote.count_ones());
                self.out.push(blk);
            }
            Some(KvMarkSummary {
                any_comma,
                eq_count,
                quote_count,
            })
        }
    }

    #[derive(Clone, Copy)]
    struct Kv256State {
        simd: V3,
        first: __m256i,
        second: __m256i,
        low: __m256i,
        zero: __m256i,
        plain: __m256i,
        backslash: __m256i,
        eq_v: __m256i,
        quote_v: __m256i,
        space_v: __m256i,
        comma_v: __m256i,
    }

    impl Kv256State {
        #[inline(always)]
        fn mark_chunk(self, chunk: [u8; 64]) -> Option<KvMaskBlock> {
            let avx2 = self.simd.avx2;
            let [lo, hi]: [__m256i; 2] = pulp::cast(chunk);
            let bad_lo = avx2._mm256_or_si256(
                avx2._mm256_cmpgt_epi8(self.plain, lo),
                avx2._mm256_cmpeq_epi8(lo, self.backslash),
            );
            let bad_hi = avx2._mm256_or_si256(
                avx2._mm256_cmpgt_epi8(self.plain, hi),
                avx2._mm256_cmpeq_epi8(hi, self.backslash),
            );
            if avx2._mm256_movemask_epi8(avx2._mm256_or_si256(bad_lo, bad_hi)) != 0 {
                return None;
            }
            let mut out = [[0u32; 5]; 2];
            let halves = [lo, hi];
            let mut h = 0;
            while h < 2 {
                let text = halves[h];
                let eq = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.eq_v))
                    .cast_unsigned();
                let quote = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.quote_v))
                    .cast_unsigned();
                let space = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.space_v))
                    .cast_unsigned();
                let comma = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.comma_v))
                    .cast_unsigned();
                let top = avx2._mm256_and_si256(avx2._mm256_srli_epi16::<4>(text), self.low);
                let found = avx2._mm256_and_si256(
                    avx2._mm256_shuffle_epi8(self.first, top),
                    avx2._mm256_shuffle_epi8(self.second, text),
                );
                let none = avx2._mm256_cmpeq_epi8(found, self.zero);
                let key = !avx2._mm256_movemask_epi8(none).cast_unsigned();
                out[h] = [eq, quote, space, key, comma];
                h += 1;
            }
            Some(KvMaskBlock {
                eq: u64::from(out[0][0]) | (u64::from(out[1][0]) << 32),
                quote: u64::from(out[0][1]) | (u64::from(out[1][1]) << 32),
                space: u64::from(out[0][2]) | (u64::from(out[1][2]) << 32),
                key: u64::from(out[0][3]) | (u64::from(out[1][3]) << 32),
                comma: u64::from(out[0][4]) | (u64::from(out[1][4]) << 32),
            })
        }
    }

    /// 32 bytes at once: build `key=value` masks for an entire log body.
    pub(super) struct Kv256<'a> {
        pub(super) simd: V3,
        pub(super) data: &'a [u8],
        pub(super) out: &'a mut Vec<KvMaskBlock>,
    }

    impl pulp::NullaryFnOnce for Kv256<'_> {
        type Output = Option<KvMarkSummary>;
        #[inline(always)]
        fn call(self) -> Option<KvMarkSummary> {
            let (avx, avx2) = (self.simd.avx, self.simd.avx2);
            let state = Kv256State {
                simd: self.simd,
                first: avx2._mm256_broadcastsi128_si256(pulp::cast::<_, __m128i>(KV_KEY_HALVES[0])),
                second: avx2
                    ._mm256_broadcastsi128_si256(pulp::cast::<_, __m128i>(KV_KEY_HALVES[1])),
                low: avx._mm256_set1_epi8(0x0F),
                zero: avx._mm256_setzero_si256(),
                plain: avx._mm256_set1_epi8(0x20),
                backslash: avx._mm256_set1_epi8(b'\\'.cast_signed()),
                eq_v: avx._mm256_set1_epi8(b'='.cast_signed()),
                quote_v: avx._mm256_set1_epi8(b'"'.cast_signed()),
                space_v: avx._mm256_set1_epi8(b' '.cast_signed()),
                comma_v: avx._mm256_set1_epi8(b','.cast_signed()),
            };
            let (chunks, rest) = self.data.as_chunks::<64>();
            let mut any_comma = false;
            let mut eq_count = 0u32;
            let mut quote_count = 0u32;
            for chunk in chunks {
                let blk = state.mark_chunk(*chunk)?;
                any_comma |= blk.comma != 0;
                eq_count = eq_count.wrapping_add(blk.eq.count_ones());
                quote_count = quote_count.wrapping_add(blk.quote.count_ones());
                self.out.push(blk);
            }
            if !rest.is_empty() {
                let mut tail = [b'!'; 64];
                tail[..rest.len()].copy_from_slice(rest);
                let blk = state.mark_chunk(tail)?;
                any_comma |= blk.comma != 0;
                eq_count = eq_count.wrapping_add(blk.eq.count_ones());
                quote_count = quote_count.wrapping_add(blk.quote.count_ones());
                self.out.push(blk);
            }
            Some(KvMarkSummary {
                any_comma,
                eq_count,
                quote_count,
            })
        }
    }

    #[derive(Clone, Copy)]
    struct Json512State {
        simd: V4,
        zero: __m512i,
        plain: __m512i,
        backslash: __m512i,
        quote_v: __m512i,
        colon_v: __m512i,
        comma_v: __m512i,
        mask_df: __m512i,
        lbrack: __m512i,
        rbrack: __m512i,
    }

    impl Json512State {
        #[inline(always)]
        fn mark_chunk(self, chunk: [u8; 64], carry: &mut u64) -> Option<(u64, u32, u32, u32)> {
            let (all, bytes) = (self.simd.avx512f, self.simd.avx512bw);
            let text: __m512i = pulp::cast(chunk);
            let bad = bytes._mm512_cmplt_epi8_mask(text, self.zero)
                | bytes._mm512_cmpeq_epi8_mask(text, self.backslash);
            if bad != 0 {
                return None;
            }
            let ctrl = bytes._mm512_cmplt_epi8_mask(text, self.plain);
            let quote = bytes._mm512_cmpeq_epi8_mask(text, self.quote_v);
            let in_str = prefix_xor_quote(quote, carry);
            if (in_str & ctrl) != 0 {
                return None;
            }
            let colon = bytes._mm512_cmpeq_epi8_mask(text, self.colon_v);
            let comma = bytes._mm512_cmpeq_epi8_mask(text, self.comma_v);
            let masked = all._mm512_and_si512(text, self.mask_df);
            let braces = bytes._mm512_cmpeq_epi8_mask(masked, self.lbrack)
                | bytes._mm512_cmpeq_epi8_mask(masked, self.rbrack);
            let outside = !in_str;
            let out_colon = colon & outside;
            let out_comma = comma & outside;
            let marks = out_colon | out_comma | (braces & outside) | quote;
            Some((
                marks,
                out_colon.count_ones(),
                out_comma.count_ones(),
                quote.count_ones(),
            ))
        }
    }

    /// 64 bytes at once: extract JSON structural marks for an entire log body.
    pub(super) struct Json512<'a> {
        pub(super) simd: V4,
        pub(super) data: &'a [u8],
        pub(super) base_offset: u32,
        pub(super) out: &'a mut Vec<u32>,
    }

    impl pulp::NullaryFnOnce for Json512<'_> {
        type Output = JsonMarkOutcome;
        #[inline(always)]
        fn call(self) -> JsonMarkOutcome {
            let all = self.simd.avx512f;
            let state = Json512State {
                simd: self.simd,
                zero: all._mm512_set1_epi8(0),
                plain: all._mm512_set1_epi8(0x20),
                backslash: all._mm512_set1_epi8(b'\\'.cast_signed()),
                quote_v: all._mm512_set1_epi8(b'"'.cast_signed()),
                colon_v: all._mm512_set1_epi8(b':'.cast_signed()),
                comma_v: all._mm512_set1_epi8(b','.cast_signed()),
                mask_df: all._mm512_set1_epi8(0xDFu8.cast_signed()),
                lbrack: all._mm512_set1_epi8(b'['.cast_signed()),
                rbrack: all._mm512_set1_epi8(b']'.cast_signed()),
            };
            let (chunks, rest) = self.data.as_chunks::<64>();
            let mut carry = 0u64;
            let mut base = self.base_offset;
            let mut colon_count = 0u32;
            let mut comma_count = 0u32;
            let mut quote_count = 0u32;
            for chunk in chunks {
                let Some((marks, col, com, quo)) = state.mark_chunk(*chunk, &mut carry) else {
                    return JsonMarkOutcome::Fallback;
                };
                colon_count = colon_count.wrapping_add(col);
                comma_count = comma_count.wrapping_add(com);
                quote_count = quote_count.wrapping_add(quo);
                drain_json_marks(marks, base, self.out);
                base = base.wrapping_add(64);
            }
            if !rest.is_empty() {
                let mut tail = [b' '; 64];
                tail[..rest.len()].copy_from_slice(rest);
                let Some((marks, col, com, quo)) = state.mark_chunk(tail, &mut carry) else {
                    return JsonMarkOutcome::Fallback;
                };
                colon_count = colon_count.wrapping_add(col);
                comma_count = comma_count.wrapping_add(com);
                quote_count = quote_count.wrapping_add(quo);
                drain_json_marks(marks, base, self.out);
            }
            if carry == 0 {
                JsonMarkOutcome::Ok {
                    colon_count,
                    comma_count,
                    quote_count,
                }
            } else {
                JsonMarkOutcome::Invalid
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Json256State {
        simd: V3,
        plain: __m256i,
        backslash: __m256i,
        quote_v: __m256i,
        colon_v: __m256i,
        comma_v: __m256i,
        mask_df: __m256i,
        lbrack: __m256i,
        rbrack: __m256i,
    }

    impl Json256State {
        #[inline(always)]
        fn mark_chunk(self, chunk: [u8; 64], carry: &mut u64) -> Option<(u64, u32, u32, u32)> {
            let avx2 = self.simd.avx2;
            let [lo, hi]: [__m256i; 2] = pulp::cast(chunk);
            let bad_lo = avx2._mm256_movemask_epi8(lo)
                | avx2._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(lo, self.backslash));
            let bad_hi = avx2._mm256_movemask_epi8(hi)
                | avx2._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(hi, self.backslash));
            if (bad_lo | bad_hi) != 0 {
                return None;
            }
            let mut out = [[0u32; 5]; 2];
            let halves = [lo, hi];
            let mut h = 0;
            while h < 2 {
                let text = halves[h];
                let ctrl = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpgt_epi8(self.plain, text))
                    .cast_unsigned();
                let quote = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.quote_v))
                    .cast_unsigned();
                let colon = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.colon_v))
                    .cast_unsigned();
                let comma = avx2
                    ._mm256_movemask_epi8(avx2._mm256_cmpeq_epi8(text, self.comma_v))
                    .cast_unsigned();
                let masked = avx2._mm256_and_si256(text, self.mask_df);
                let braces = avx2
                    ._mm256_movemask_epi8(avx2._mm256_or_si256(
                        avx2._mm256_cmpeq_epi8(masked, self.lbrack),
                        avx2._mm256_cmpeq_epi8(masked, self.rbrack),
                    ))
                    .cast_unsigned();
                out[h] = [ctrl, quote, colon, comma, braces];
                h += 1;
            }
            let ctrl = u64::from(out[0][0]) | (u64::from(out[1][0]) << 32);
            let quote = u64::from(out[0][1]) | (u64::from(out[1][1]) << 32);
            let in_str = prefix_xor_quote(quote, carry);
            if (in_str & ctrl) != 0 {
                return None;
            }
            let colon = u64::from(out[0][2]) | (u64::from(out[1][2]) << 32);
            let comma = u64::from(out[0][3]) | (u64::from(out[1][3]) << 32);
            let braces = u64::from(out[0][4]) | (u64::from(out[1][4]) << 32);
            let outside = !in_str;
            let out_colon = colon & outside;
            let out_comma = comma & outside;
            let marks = out_colon | out_comma | (braces & outside) | quote;
            Some((
                marks,
                out_colon.count_ones(),
                out_comma.count_ones(),
                quote.count_ones(),
            ))
        }
    }

    /// 32 bytes at once: extract JSON structural marks for an entire log body.
    pub(super) struct Json256<'a> {
        pub(super) simd: V3,
        pub(super) data: &'a [u8],
        pub(super) base_offset: u32,
        pub(super) out: &'a mut Vec<u32>,
    }

    impl pulp::NullaryFnOnce for Json256<'_> {
        type Output = JsonMarkOutcome;
        #[inline(always)]
        fn call(self) -> JsonMarkOutcome {
            let avx = self.simd.avx;
            let state = Json256State {
                simd: self.simd,
                plain: avx._mm256_set1_epi8(0x20),
                backslash: avx._mm256_set1_epi8(b'\\'.cast_signed()),
                quote_v: avx._mm256_set1_epi8(b'"'.cast_signed()),
                colon_v: avx._mm256_set1_epi8(b':'.cast_signed()),
                comma_v: avx._mm256_set1_epi8(b','.cast_signed()),
                mask_df: avx._mm256_set1_epi8(0xDFu8.cast_signed()),
                lbrack: avx._mm256_set1_epi8(b'['.cast_signed()),
                rbrack: avx._mm256_set1_epi8(b']'.cast_signed()),
            };
            let (chunks, rest) = self.data.as_chunks::<64>();
            let mut carry = 0u64;
            let mut base = self.base_offset;
            let mut colon_count = 0u32;
            let mut comma_count = 0u32;
            let mut quote_count = 0u32;
            for chunk in chunks {
                let Some((marks, col, com, quo)) = state.mark_chunk(*chunk, &mut carry) else {
                    return JsonMarkOutcome::Fallback;
                };
                colon_count = colon_count.wrapping_add(col);
                comma_count = comma_count.wrapping_add(com);
                quote_count = quote_count.wrapping_add(quo);
                drain_json_marks(marks, base, self.out);
                base = base.wrapping_add(64);
            }
            if !rest.is_empty() {
                let mut tail = [b' '; 64];
                tail[..rest.len()].copy_from_slice(rest);
                let Some((marks, col, com, quo)) = state.mark_chunk(tail, &mut carry) else {
                    return JsonMarkOutcome::Fallback;
                };
                colon_count = colon_count.wrapping_add(col);
                comma_count = comma_count.wrapping_add(com);
                quote_count = quote_count.wrapping_add(quo);
                drain_json_marks(marks, base, self.out);
            }
            if carry == 0 {
                JsonMarkOutcome::Ok {
                    colon_count,
                    comma_count,
                    quote_count,
                }
            } else {
                JsonMarkOutcome::Invalid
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

    #[test]
    fn the_marks_of_a_text_are_those_of_its_bytes() {
        fn check<const KIND: usize>(marks: &TextMarks, text: &[u8], is: impl Fn(u8) -> bool) {
            for at in 0..text.len() {
                let want = text[at..].iter().position(|b| is(*b));
                let want = want.map_or(text.len(), |next| at + next);
                assert_eq!(marks.next::<KIND>(at, text.len()), want, "{KIND} from {at}");
            }
        }
        let every_byte: Vec<u8> = (0..=255u8).chain(0..=255).collect();
        let log = b"date=2026-12-31,time=10:00:01 msg=\"a \\ b\"\t10.0.0.7 caf\xc3\xa9\n".repeat(5);
        let mut marks = TextMarks::default();
        for text in [&every_byte[..], &log] {
            for len in (0..=130).chain([text.len()]) {
                let text = &text[..len];
                assert!(marks.set(text));
                check::<{ kind::SPECIAL }>(&marks, text, |b| {
                    b < 0x20 || !b.is_ascii() || b == b'"' || b == b'\\'
                });
                check::<{ kind::SEPARATOR }>(&marks, text, |b| matches!(b, b' ' | b'\t' | b'\n'));
                check::<{ kind::NO_DIGIT }>(&marks, text, |b| !b.is_ascii_digit());
                check::<{ kind::EQUALS }>(&marks, text, |b| b == b'=');
                check::<{ kind::COMMA }>(&marks, text, |b| b == b',');
                check::<{ kind::DOT }>(&marks, text, |b| b == b'.');
                for (at, block) in text.as_chunks::<64>().0.iter().enumerate() {
                    let simple = text_marks_of(block);
                    for (kind, want) in simple.into_iter().enumerate() {
                        let from = &marks.kinds[kind][at * 8..at * 8 + 8];
                        assert_eq!(from, want.to_le_bytes(), "kind {kind} in block {at}");
                    }
                }
            }
        }
        assert!(!marks.set(&vec![b'a'; MARKED_TEXT_BYTES + 1]));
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

    #[test]
    fn is_plain_ascii_no_bs_matches_scalar_for_every_byte() {
        for b in 0..=255u8 {
            let want = (0x20..0x80).contains(&b) && b != b'\\';
            for at in [0usize, 1, 31, 32, 63, 64, 65, 127, 128, 150] {
                let mut buf = vec![b'a'; at + 13];
                buf[at] = b;
                assert_eq!(is_plain_ascii_no_bs(&buf), want, "{b:#x} at {at}");
                #[cfg(target_arch = "x86_64")]
                if let Some(simd) = pulp::x86::V3::try_new() {
                    let (chunks, rest) = buf.as_chunks::<64>();
                    let got = simd.vectorize(wide_x86::PlainNoBs256 { simd, chunks })
                        && rest
                            .iter()
                            .all(|&c| (0x20..0x80).contains(&c) && c != b'\\');
                    assert_eq!(got, want, "avx2 {b:#x} at {at}");
                }
            }
        }
        assert!(is_plain_ascii_no_bs(b""));
    }

    #[test]
    fn mark_kv_blocks_matches_scalar_for_every_byte_and_tail() {
        let simple = |data: &[u8]| -> Option<(Vec<KvMaskBlock>, KvMarkSummary)> {
            let mut out = Vec::new();
            let mut any_comma = false;
            let mut eq_count = 0u32;
            let mut quote_count = 0u32;
            for chunk in data.chunks(64) {
                let mut blk = KvMaskBlock::default();
                for (i, &b) in chunk.iter().enumerate() {
                    if b < 0x20 || !b.is_ascii() || b == b'\\' {
                        return None;
                    }
                    let bit = 1u64 << i;
                    if b == b'=' {
                        blk.eq |= bit;
                        eq_count += 1;
                    }
                    if b == b'"' {
                        blk.quote |= bit;
                        quote_count += 1;
                    }
                    if b == b' ' {
                        blk.space |= bit;
                    }
                    if b == b',' {
                        blk.comma |= bit;
                        any_comma = true;
                    }
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_') {
                        blk.key |= bit;
                    }
                }
                out.push(blk);
            }
            Some((
                out,
                KvMarkSummary {
                    any_comma,
                    eq_count,
                    quote_count,
                },
            ))
        };

        for b in 0..=255u8 {
            for at in [0usize, 1, 31, 32, 63, 64, 65, 127, 130] {
                let mut buf = vec![b'!'; at + 7];
                buf[at] = b;
                let want = simple(&buf);
                let mut got = Vec::new();
                let res = mark_kv_blocks(&buf, &mut got);
                let mut wide_got = Vec::new();
                let wide_res = mark_kv_blocks_wide(&buf, &mut wide_got);
                match &want {
                    None => {
                        assert!(res.is_none(), "{b:#x} at {at}");
                        assert!(wide_res.is_none(), "wide {b:#x} at {at}");
                    }
                    Some((want_blocks, want_sum)) => {
                        assert_eq!(res, Some(*want_sum), "{b:#x} at {at}");
                        assert_eq!(&got, want_blocks, "{b:#x} at {at}");
                        assert_eq!(wide_res, Some(*want_sum), "wide {b:#x} at {at}");
                        assert_eq!(&wide_got, want_blocks, "wide {b:#x} at {at}");
                    }
                }
                #[cfg(target_arch = "x86_64")]
                if let Some(simd) = pulp::x86::V3::try_new() {
                    let mut v3_got = Vec::new();
                    let v3_res = simd.vectorize(wide_x86::Kv256 {
                        simd,
                        data: &buf,
                        out: &mut v3_got,
                    });
                    match want {
                        None => assert!(v3_res.is_none(), "avx2 {b:#x} at {at}"),
                        Some((want_blocks, want_sum)) => {
                            assert_eq!(v3_res, Some(want_sum), "avx2 {b:#x} at {at}");
                            assert_eq!(v3_got, want_blocks, "avx2 {b:#x} at {at}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn mark_json_blocks_matches_scalar_across_blocks_and_strings() {
        let simple = |data: &[u8], base: u32| -> (JsonMarkOutcome, Vec<u32>) {
            let mut in_str = false;
            let mut marks = Vec::new();
            let mut colon_count = 0u32;
            let mut comma_count = 0u32;
            let mut quote_count = 0u32;
            for (i, &b) in data.iter().enumerate() {
                if !b.is_ascii() || b == b'\\' {
                    return (JsonMarkOutcome::Fallback, Vec::new());
                }
                if b == b'"' {
                    in_str = !in_str;
                    quote_count += 1;
                    marks.push(base + u32::try_from(i).unwrap_or(u32::MAX));
                } else if in_str {
                    if b < 0x20 {
                        return (JsonMarkOutcome::Fallback, Vec::new());
                    }
                } else if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
                    if b == b':' {
                        colon_count += 1;
                    } else if b == b',' {
                        comma_count += 1;
                    }
                    marks.push(base + u32::try_from(i).unwrap_or(u32::MAX));
                }
            }
            if in_str {
                (JsonMarkOutcome::Invalid, Vec::new())
            } else {
                (
                    JsonMarkOutcome::Ok {
                        colon_count,
                        comma_count,
                        quote_count,
                    },
                    marks,
                )
            }
        };

        let samples: &[&[u8]] = &[
            b"{\"a\":1,\"b\":[2,3],\"c\":{\"d\":\"{[:,]}\"}}",
            b"{\n  \"id\" : [ 11169 ],\n  \"msg\" : \"hello, world: [ok]\"\n}",
            b"{\"long_str\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:{\",\"n\":42}",
            b"{\"escaped\":\"a\\nb\"}",
            b"{\"ctrl\":\"a\nb\"}",
            b"{\"utf8\":\"\xc3\xa9\"}",
            b"{\"unclosed\":\"abc}",
        ];
        for &sample in samples {
            for base in [0u32, 3, 64] {
                let (want_out, want_marks) = simple(sample, base);
                let mut got = Vec::new();
                let res = mark_json_blocks(sample, base, &mut got);
                assert_eq!(res, want_out);
                if matches!(want_out, JsonMarkOutcome::Ok { .. }) {
                    assert_eq!(got, want_marks);
                }
                let mut wide_got = Vec::new();
                let wide_res = mark_json_blocks_wide(sample, base, &mut wide_got);
                assert_eq!(wide_res, want_out);
                if matches!(want_out, JsonMarkOutcome::Ok { .. }) {
                    assert_eq!(wide_got, want_marks);
                }
                #[cfg(target_arch = "x86_64")]
                if let Some(simd) = pulp::x86::V3::try_new() {
                    let mut v3_got = Vec::new();
                    let v3_res = simd.vectorize(wide_x86::Json256 {
                        simd,
                        data: sample,
                        base_offset: base,
                        out: &mut v3_got,
                    });
                    assert_eq!(v3_res, want_out);
                    if matches!(want_out, JsonMarkOutcome::Ok { .. }) {
                        assert_eq!(v3_got, want_marks);
                    }
                }
            }
        }
    }
}
