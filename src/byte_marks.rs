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

#[derive(Debug, Default)]
pub(crate) struct ByteMarks {
    blocks: Vec<Block>,
}

impl ByteMarks {
    /// Mark `data`, of which the first `same` bytes have not changed since the last call.
    pub(crate) fn update(&mut self, data: &[u8], same: usize) {
        let first = (same / 64).min(self.blocks.len());
        self.blocks.truncate(first);
        let (whole, rest) = data[first * 64..].as_chunks::<64>();
        self.blocks.extend(whole.iter().map(mark_block));
        if !rest.is_empty() {
            let mut last = [b'a'; 64];
            last[..rest.len()].copy_from_slice(rest);
            self.blocks.push(mark_block(&last));
        }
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

    /// The `KIND` marks of the 128 bytes that start at `from`.
    #[inline]
    pub(crate) fn window<const KIND: usize>(&self, from: usize) -> u128 {
        let word = |i: usize| u128::from(self.blocks.get(from / 64 + i).map_or(0, |b| b[KIND]));
        let near = word(0) | (word(1) << 64);
        match from % 64 {
            0 => near,
            skip => (near >> skip) | (word(2) << (128 - skip)),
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
                assert_eq!(mark_block(&block), mark_block_simply(&block), "{b} at {at}");
            }
        }
    }

    #[test]
    fn next_and_window_find_marks_across_blocks() {
        let mut text: Vec<u8> = vec![b'a'; 400];
        for at in [0, 5, 63, 64, 130, 191, 192, 399] {
            text[at] = b' ';
        }
        let mut marks = ByteMarks::default();
        marks.update(&text[..100], 0);
        marks.update(&text, 100);
        for from in 0..400 {
            for end in from..=400 {
                let simple = text[from..end].iter().position(|&b| b == b' ');
                assert_eq!(
                    marks.next::<SEPARATOR>(from, end),
                    simple.map(|p| from + p),
                    "{from}..{end}"
                );
            }
            let window = text[from..]
                .iter()
                .take(128)
                .enumerate()
                .fold(0u128, |w, (i, &b)| w | (u128::from(b == b' ') << i));
            assert_eq!(marks.window::<SEPARATOR>(from), window, "{from}");
        }
    }
}
