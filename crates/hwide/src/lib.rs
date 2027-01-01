//! Work on text with the widest registers of a processor (AVX-512 with VBMI2): escaping it for JSON, and
//! finding the places where one of many words may start.

/// Copy `src` to `dst` with a backslash before each quote and backslash, up to the first byte that
/// is a control character or not ASCII, or until `dst` has less than 128 bytes left. With `EMAIL`, it
/// stops at `@` and `%` too, where an email address may be. The answer is how much was read and how
/// much was written. `None` when the processor cannot do it.
#[inline]
#[must_use]
pub fn escape<const EMAIL: bool>(src: &[u8], dst: &mut [u8]) -> Option<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    if x86::can() {
        // SAFETY: `can` found all features that `escape` needs, and `dst` has the bytes.
        return Some(unsafe { x86::escape::<EMAIL>(src, dst.as_mut_ptr(), dst.len()) });
    }
    let _ = (src, dst);
    None
}

/// The same to the end of `out`, which gets enough room. The answer is how much was read.
#[inline]
#[must_use]
pub fn escape_to(src: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    if x86::can() {
        out.reserve(src.len() * 2 + 128);
        let room = out.spare_capacity_mut();
        // SAFETY: `can` found all features that `escape` needs, and it only writes to the room.
        let (read, written) =
            unsafe { x86::escape::<false>(src, room.as_mut_ptr().cast::<u8>(), room.len()) };
        // SAFETY: the first `written` bytes of the room have values now.
        unsafe { out.set_len(out.len() + written) };
        return Some(read);
    }
    let _ = (src, out);
    None
}

/// How many bytes in a row [`Groups`] look at.
pub const WINDOW: usize = 5;
/// How many bytes of a text [`Groups::find`] takes at once.
pub const MOST_TEXT: usize = 1024;
/// Room for a place at each of them, and for 64 more.
pub type Places = [u16; MOST_TEXT + 64];

/// Few enough that the table stays in the fastest memory of a processor.
const HASH_BITS: u32 = 14;

/// 32 groups of windows of five bytes, to find where one of them may start.
#[derive(Debug)]
pub struct Groups {
    /// 1 for the hash of each window.
    hashes: Box<[u8; 1 << HASH_BITS]>,
    /// For the widest registers: the groups that have a byte at a place of some window, eight groups
    /// after the other. Bytes from 0x80 count as those without the highest bit.
    wide: Box<[[u8; 128]; 4 * WINDOW]>,
}

impl Default for Groups {
    fn default() -> Self {
        Self {
            hashes: Box::new([0; _]),
            wide: Box::new([[0; 128]; 4 * WINDOW]),
        }
    }
}

impl Groups {
    pub const COUNT: usize = 32;

    /// Add a window to a group.
    pub fn add(&mut self, group: usize, window: [u8; WINDOW]) {
        let mut bytes = [0; 8];
        bytes[..WINDOW].copy_from_slice(&window);
        self.hashes[hash_of(bytes)] = 1;
        for (at, byte) in window.into_iter().enumerate() {
            self.wide[group / 8 * WINDOW + at][usize::from(byte & 127)] |= 1 << (group % 8);
        }
    }

    /// Where a window may start, in the order of `text`. That is each place that has one, and a few
    /// others. They are before `end`, but the window may go on after it. The places go to `places`,
    /// and the answer is how many there are.
    ///
    /// # Panics
    /// When `end` is after the text or more than [`MOST_TEXT`].
    #[inline]
    pub fn find(&self, text: &[u8], end: usize, places: &mut Places) -> usize {
        assert!(end <= text.len() && end <= MOST_TEXT);
        #[cfg(target_arch = "x86_64")]
        if x86::can() {
            // SAFETY: `can` found all features that it needs, and `end` is small enough.
            return unsafe { x86::find(&self.wide, text, end, places) };
        }
        self.find_simply(text, end, places)
    }

    /// The same for any processor.
    #[allow(clippy::cast_possible_truncation)]
    fn find_simply(&self, text: &[u8], end: usize, places: &mut Places) -> usize {
        assert!(end <= text.len() && end <= MOST_TEXT);
        let mut count = 0;
        for (at, bytes) in text[..text.len().min(end + 7)].array_windows().enumerate() {
            // No jump for each place, because those are hard to foresee.
            // SAFETY: `count` is at most `at`, which is less than `end`.
            unsafe { *places.get_unchecked_mut(count) = at as u16 };
            count += usize::from(self.hashes[hash_of(*bytes)]);
        }
        // The last ones, with zeros after them.
        let start = text.len().saturating_sub(7);
        let mut last = [0; 15];
        last[..text.len() - start].copy_from_slice(&text[start..]);
        for (at, bytes) in (start..end).zip(last.array_windows()) {
            places[count] = at as u16;
            count += usize::from(self.hashes[hash_of(*bytes)]);
        }
        count
    }
}

/// The hash of the first five of these bytes.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn hash_of(bytes: [u8; 8]) -> usize {
    let five = u64::from_le_bytes(bytes) << 24;
    (five.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (u64::BITS - HASH_BITS)) as usize
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{Places, WINDOW};
    use std::arch::x86_64::{
        __m512i, _mm512_add_epi16, _mm512_castsi512_si256, _mm512_cmpeq_epi8_mask,
        _mm512_cmplt_epi8_mask, _mm512_cvtepu8_epi16, _mm512_extracti64x4_epi64,
        _mm512_loadu_si512, _mm512_mask_expand_epi8, _mm512_maskz_compress_epi8,
        _mm512_maskz_loadu_epi8, _mm512_permutex2var_epi8, _mm512_set1_epi8, _mm512_set1_epi16,
        _mm512_setzero_si512, _mm512_shuffle_i64x2, _mm512_storeu_si512, _mm512_ternarylogic_epi64,
        _mm512_test_epi8_mask, _pdep_u64, _pext_u64,
    };
    use std::sync::atomic::{AtomicU8, Ordering};

    /// 0 when nobody looked yet, 1 for no and 2 for yes.
    static CAN: AtomicU8 = AtomicU8::new(0);

    #[inline]
    pub(super) fn can() -> bool {
        match CAN.load(Ordering::Relaxed) {
            0 => look(),
            known => known == 2,
        }
    }

    #[cold]
    fn look() -> bool {
        let can = is_x86_feature_detected!("avx512f")
            && is_x86_feature_detected!("avx512bw")
            && is_x86_feature_detected!("avx512vl")
            && is_x86_feature_detected!("avx512vbmi")
            && is_x86_feature_detected!("avx512vbmi2")
            && is_x86_feature_detected!("bmi1")
            && is_x86_feature_detected!("bmi2")
            && is_x86_feature_detected!("popcnt");
        CAN.store(1 + u8::from(can), Ordering::Relaxed);
        can
    }

    /// 64 bytes of `text` from `at` on, with zeros for those that it does not have.
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,avx512vbmi2,bmi1,bmi2,popcnt")]
    fn block_at(text: &[u8], at: usize) -> __m512i {
        let rest = text.get(at..).unwrap_or_default();
        if rest.len() >= 64 {
            // SAFETY: there are 64 bytes to read.
            unsafe { _mm512_loadu_si512(rest.as_ptr().cast()) }
        } else {
            // SAFETY: only the bytes that `rest` has are read.
            unsafe { _mm512_maskz_loadu_epi8((1 << rest.len()) - 1, rest.as_ptr().cast()) }
        }
    }

    /// See [`super::Groups::find`].
    ///
    /// # Safety
    /// `end` must be at most [`super::MOST_TEXT`].
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,avx512vbmi2,bmi1,bmi2,popcnt")]
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub(super) unsafe fn find(
        groups: &[[u8; 128]; 4 * WINDOW],
        text: &[u8],
        end: usize,
        places: &mut Places,
    ) -> usize {
        let mut tables = [[_mm512_setzero_si512(); 2]; 4 * WINDOW];
        for (table, bytes) in tables.iter_mut().zip(groups) {
            // SAFETY: each half has 64 bytes.
            *table = unsafe {
                [
                    _mm512_loadu_si512(bytes.as_ptr().cast()),
                    _mm512_loadu_si512(bytes.as_ptr().add(64).cast()),
                ]
            };
        }
        // SAFETY: there are 64 bytes to read.
        let numbers = unsafe { _mm512_loadu_si512(NUMBERS.as_ptr().cast()) };
        let mut count = 0usize;
        for base in (0..end).step_by(64) {
            let bytes = [
                block_at(text, base),
                block_at(text, base + 1),
                block_at(text, base + 2),
                block_at(text, base + 3),
                block_at(text, base + 4),
            ];
            let mut found = 0u64;
            for eight in tables.as_chunks::<WINDOW>().0 {
                let mut of = [_mm512_setzero_si512(); WINDOW];
                for (of, (bytes, [low, high])) in of.iter_mut().zip(bytes.iter().zip(eight)) {
                    *of = _mm512_permutex2var_epi8(*low, *bytes, *high);
                }
                let first = _mm512_ternarylogic_epi64::<0x80>(of[0], of[1], of[2]);
                let all = _mm512_ternarylogic_epi64::<0x80>(first, of[3], of[4]);
                found |= _mm512_test_epi8_mask(all, all);
            }
            if end - base < 64 {
                found &= (1 << (end - base)) - 1;
            }
            let here = _mm512_maskz_compress_epi8(found, numbers);
            let base = _mm512_set1_epi16(base as i16);
            let low = _mm512_add_epi16(_mm512_cvtepu8_epi16(_mm512_castsi512_si256(here)), base);
            // SAFETY: there are at most as many places as bytes before these, and there is room for
            // 64 more.
            unsafe { _mm512_storeu_si512(places.as_mut_ptr().add(count).cast(), low) };
            let some = found.count_ones() as usize;
            if some > 32 {
                let high = _mm512_cvtepu8_epi16(_mm512_extracti64x4_epi64::<1>(here));
                let high = _mm512_add_epi16(high, base);
                // SAFETY: as before, with 32 of the 64.
                unsafe { _mm512_storeu_si512(places.as_mut_ptr().add(count + 32).cast(), high) };
            }
            count += some;
        }
        count
    }

    const NUMBERS: [u8; 64] = {
        let mut numbers = [0; 64];
        let mut n = 0;
        while n < 64 {
            numbers[n] = n as u8;
            n += 1;
        }
        numbers
    };

    /// Of the two places that each byte may take, the first is for its backslash and the second for
    /// the byte itself.
    const FIRST: u64 = 0x5555_5555_5555_5555;
    const SECOND: u64 = !FIRST;

    /// # Safety
    /// `dst` must have `room` bytes to write to.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi2,bmi1,bmi2,popcnt")]
    pub(super) unsafe fn escape<const EMAIL: bool>(
        src: &[u8],
        dst: *mut u8,
        room: usize,
    ) -> (usize, usize) {
        let is =
            |text, byte: u8| _mm512_cmpeq_epi8_mask(text, _mm512_set1_epi8(byte.cast_signed()));
        let backslashes = _mm512_set1_epi8(b'\\'.cast_signed());
        let (mut read, mut written) = (0usize, 0usize);
        while read < src.len() && written + 128 <= room {
            let rest = &src[read..];
            let (text, mut some) = if rest.len() >= 64 {
                // SAFETY: there are 64 bytes to read.
                (
                    unsafe { _mm512_loadu_si512(rest.as_ptr().cast()) },
                    u64::MAX,
                )
            } else {
                let some = (1u64 << rest.len()) - 1;
                // SAFETY: only the bytes in `some` are read, and `rest` has them.
                (
                    unsafe { _mm512_maskz_loadu_epi8(some, rest.as_ptr().cast()) },
                    some,
                )
            };
            // Bytes from 0x80 are negative here, so "less than" finds them too.
            let mut stop = _mm512_cmplt_epi8_mask(text, _mm512_set1_epi8(0x20));
            if EMAIL {
                stop |= is(text, b'@') | is(text, b'%');
            }
            let mut escaped = is(text, b'"') | is(text, b'\\');
            // SAFETY: there is room for 128 more bytes.
            let to = unsafe { dst.add(written) };
            // Most blocks are like this, and then the next one need not wait for what is in this one.
            if stop | escaped | !some == 0 {
                // SAFETY: as above.
                unsafe { _mm512_storeu_si512(to.cast(), text) };
                (read, written) = (read + 64, written + 64);
                continue;
            }
            stop &= some;
            if stop != 0 {
                some &= stop.wrapping_sub(1) & !stop;
            }
            escaped &= some;
            if escaped == 0 {
                // SAFETY: as above.
                unsafe { _mm512_storeu_si512(to.cast(), text) };
            } else {
                let (low, high) = (escaped & 0xFFFF_FFFF, escaped >> 32);
                let spread = |half, escaped| {
                    let places = _pdep_u64(escaped, FIRST) | SECOND;
                    _mm512_mask_expand_epi8(backslashes, _pext_u64(SECOND, places), half)
                };
                let first = spread(text, low);
                let second = spread(_mm512_shuffle_i64x2::<0b1110>(text, text), high);
                // SAFETY: as above, and the first half takes 64 bytes at most.
                unsafe {
                    _mm512_storeu_si512(to.cast(), first);
                    _mm512_storeu_si512(to.add(32 + low.count_ones() as usize).cast(), second);
                }
            }
            read += some.count_ones() as usize;
            written += (some.count_ones() + escaped.count_ones()) as usize;
            if stop != 0 {
                break;
            }
        }
        (read, written)
    }
}

#[cfg(test)]
mod tests {
    use super::{Groups, MOST_TEXT, escape, escape_to};
    use std::collections::HashSet;

    fn simply<const EMAIL: bool>(src: &[u8]) -> (usize, Vec<u8>) {
        let mut out = Vec::new();
        for (at, &byte) in src.iter().enumerate() {
            if byte < 0x20 || !byte.is_ascii() || EMAIL && matches!(byte, b'@' | b'%') {
                return (at, out);
            }
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        (src.len(), out)
    }

    #[test]
    fn it_escapes_like_one_byte_after_the_other() {
        let mut state = 11u64;
        let mut next = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut dst = vec![0xEEu8; 4096];
        for round in 0..100_000 {
            let len = usize::try_from(next(300)).unwrap();
            let few = 1 + next(40);
            let src: Vec<u8> = (0..len)
                .map(|_| match next(few * 2) {
                    0 => b'"',
                    1 => b'\\',
                    _ if round % 3 == 0 && next(200) == 0 => u8::try_from(next(256)).unwrap(),
                    _ => u8::try_from(0x20 + next(0x60)).unwrap(),
                })
                .collect();
            let Some((read, written)) = escape::<true>(&src, &mut dst) else {
                return;
            };
            assert_eq!((read, dst[..written].to_vec()), simply::<true>(&src));
            let (read, written) = escape::<false>(&src, &mut dst).unwrap();
            let (end, expected) = simply::<false>(&src);
            assert_eq!(read, end);
            assert_eq!(&dst[..written], expected.as_slice());
            let mut all = b"before".to_vec();
            assert_eq!(escape_to(&src, &mut all), Some(end));
            assert_eq!(all, [b"before", expected.as_slice()].concat());
        }
    }

    #[test]
    fn each_window_is_found_and_few_others() {
        let mut state = 7u64;
        let mut next = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state % n).unwrap()
        };
        for (letters, count) in [(4, 40), (20, 500), (128, 2000), (255, 300)] {
            let mut groups = Groups::default();
            let windows: HashSet<[u8; 5]> = (0..count)
                .map(|_| [(); 5].map(|()| next(letters)))
                .collect();
            for (n, window) in windows.iter().enumerate() {
                groups.add(n % Groups::COUNT, *window);
            }
            let mut text: Vec<u8> = (0..MOST_TEXT + 20).map(|_| next(letters)).collect();
            for (n, window) in windows.iter().take(50).enumerate() {
                text[n * 20..n * 20 + 5].copy_from_slice(window);
            }
            let (mut all, mut others) = (0, 0);
            for start in [0, 1, 7, 19] {
                for end in (0..MOST_TEXT).step_by(13).chain([MOST_TEXT]) {
                    for more in [0, 1, 4, 5, 8, 20 - start] {
                        let part = &text[start..(start + end + more).min(text.len())];
                        let is_one = |at: &u16| {
                            part[usize::from(*at)..]
                                .first_chunk()
                                .is_some_and(|w| windows.contains(w))
                        };
                        let wanted: Vec<u16> =
                            (0..u16::try_from(end).unwrap()).filter(is_one).collect();
                        let (mut wide, mut simple) = ([0; 1088], [0; 1088]);
                        let found = [
                            groups.find(part, end, &mut wide),
                            groups.find_simply(part, end, &mut simple),
                        ];
                        for places in [&wide[..found[0]], &simple[..found[1]]] {
                            assert!(places.is_sorted_by(|a, b| a < b));
                            assert!(places.iter().all(|at| usize::from(*at) < end));
                            assert!(
                                places
                                    .iter()
                                    .copied()
                                    .filter(is_one)
                                    .eq(wanted.iter().copied())
                            );
                        }
                        (all, others) = (all + end, others + found[1] - wanted.len());
                    }
                }
            }
            assert!(others * 5 < all, "{others} of {all}");
        }
    }

    #[test]
    fn it_stops_when_there_is_little_room() {
        let src = [b'"'; 500];
        for room in 0..700 {
            let mut dst = vec![0u8; room];
            let Some((read, written)) = escape::<false>(&src, &mut dst) else {
                return;
            };
            assert_eq!(written, read * 2);
            assert!(written <= room && (read == src.len() || written + 128 > room));
            assert_eq!(&dst[..written], simply::<false>(&src[..read]).1.as_slice());
        }
    }
}
