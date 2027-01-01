//! Escapes text for JSON on the widest registers of a processor (AVX-512 with VBMI2).

/// Copy `src` to `dst` with a backslash before each quote and backslash, up to the first byte that
/// is a control character or not ASCII, or until `dst` has less than 64 bytes left. The answer is
/// how much was read and how much was written. `None` when the processor cannot do it.
#[inline]
#[must_use]
pub fn escape(src: &[u8], dst: &mut [u8]) -> Option<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    if x86::can() {
        // SAFETY: `can` found all features that `escape` needs.
        return Some(unsafe { x86::escape(src, dst) });
    }
    let _ = (src, dst);
    None
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::{
        __mmask32, _mm256_cmpeq_epi8_mask, _mm256_cmplt_epi8_mask, _mm256_loadu_si256,
        _mm256_maskz_loadu_epi8, _mm256_set1_epi8, _mm512_castsi256_si512, _mm512_mask_expand_epi8,
        _mm512_set1_epi8, _mm512_storeu_si512, _pdep_u64, _pext_u64,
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
            && is_x86_feature_detected!("avx512vbmi2")
            && is_x86_feature_detected!("bmi1")
            && is_x86_feature_detected!("bmi2")
            && is_x86_feature_detected!("popcnt");
        CAN.store(1 + u8::from(can), Ordering::Relaxed);
        can
    }

    /// Of the two places that each byte may take, the first is for its backslash and the second for
    /// the byte itself.
    const FIRST: u64 = 0x5555_5555_5555_5555;
    const SECOND: u64 = !FIRST;

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi2,bmi1,bmi2,popcnt")]
    pub(super) fn escape(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let (first_plain, quote, backslash) = (
            _mm256_set1_epi8(0x20),
            _mm256_set1_epi8(b'"'.cast_signed()),
            _mm256_set1_epi8(b'\\'.cast_signed()),
        );
        let backslashes = _mm512_set1_epi8(b'\\'.cast_signed());
        let (mut read, mut written) = (0usize, 0usize);
        while read < src.len() {
            let Some(room) = dst.get_mut(written..written + 64) else {
                break;
            };
            let rest = &src[read..];
            let (text, mut some) = if rest.len() >= 32 {
                // SAFETY: there are 32 bytes to read.
                (
                    unsafe { _mm256_loadu_si256(rest.as_ptr().cast()) },
                    __mmask32::MAX,
                )
            } else {
                let some: __mmask32 = (1 << rest.len()) - 1;
                // SAFETY: only the bytes in `some` are read, and `rest` has them.
                (
                    unsafe { _mm256_maskz_loadu_epi8(some, rest.as_ptr().cast()) },
                    some,
                )
            };
            // Bytes from 0x80 are negative here, so "less than" finds them too.
            let stop = _mm256_cmplt_epi8_mask(text, first_plain) & some;
            if stop != 0 {
                some &= stop.wrapping_sub(1) & !stop;
            }
            let escaped = (_mm256_cmpeq_epi8_mask(text, quote)
                | _mm256_cmpeq_epi8_mask(text, backslash))
                & some;
            let places = _pdep_u64(u64::from(escaped), FIRST) | SECOND;
            let bytes = _pext_u64(SECOND, places);
            let out = _mm512_mask_expand_epi8(backslashes, bytes, _mm512_castsi256_si512(text));
            // SAFETY: `room` has 64 bytes.
            unsafe { _mm512_storeu_si512(room.as_mut_ptr().cast(), out) };
            let count = some.count_ones() as usize;
            read += count;
            written += count + escaped.count_ones() as usize;
            if stop != 0 {
                break;
            }
        }
        (read, written)
    }
}

#[cfg(test)]
mod tests {
    use super::escape;

    fn simply(src: &[u8]) -> (usize, Vec<u8>) {
        let mut out = Vec::new();
        for (at, &byte) in src.iter().enumerate() {
            if byte < 0x20 || !byte.is_ascii() {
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
            let Some((read, written)) = escape(&src, &mut dst) else {
                return;
            };
            let (end, expected) = simply(&src);
            assert_eq!(read, end);
            assert_eq!(&dst[..written], expected.as_slice());
        }
    }

    #[test]
    fn it_stops_when_there_is_little_room() {
        let src = [b'"'; 500];
        for room in 0..700 {
            let mut dst = vec![0u8; room];
            let Some((read, written)) = escape(&src, &mut dst) else {
                return;
            };
            assert_eq!(written, read * 2);
            assert!(written <= room && (read == src.len() || written + 64 > room));
            assert_eq!(&dst[..written], simply(&src[..read]).1.as_slice());
        }
    }
}
