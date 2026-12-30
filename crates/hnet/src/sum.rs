//! The checksum of the Internet, computed while bytes are copied.

fn add_all(data: &[u8]) -> u64 {
    let (blocks, rest) = data.as_chunks::<64>();
    let mut sums = [0u32; 32];
    // (a frame has less than 2^16 words, so 32 bits are enough for each sum)
    for block in blocks {
        for (sum, word) in sums.iter_mut().zip(block.as_chunks::<2>().0) {
            *sum += u32::from(u16::from_le_bytes(*word));
        }
    }
    let mut sum: u64 = sums.iter().map(|s| u64::from(*s)).sum();
    let (words, last) = rest.as_chunks::<2>();
    sum += words
        .iter()
        .map(|w| u64::from(u16::from_le_bytes(*w)))
        .sum::<u64>();
    sum + last.first().map_or(0, |b| u64::from(*b))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_all_avx2(data: &[u8]) -> u64 {
    use std::arch::x86_64::*;
    let (blocks, rest) = data.as_chunks::<64>();
    let zero = _mm256_setzero_si256();
    let mut sums = [zero; 4];
    for block in blocks {
        // SAFETY: the block has 64 bytes
        let (a, b) = unsafe {
            (
                _mm256_loadu_si256(block.as_ptr().cast()),
                _mm256_loadu_si256(block.as_ptr().add(32).cast()),
            )
        };
        sums[0] = _mm256_add_epi32(sums[0], _mm256_unpacklo_epi16(a, zero));
        sums[1] = _mm256_add_epi32(sums[1], _mm256_unpackhi_epi16(a, zero));
        sums[2] = _mm256_add_epi32(sums[2], _mm256_unpacklo_epi16(b, zero));
        sums[3] = _mm256_add_epi32(sums[3], _mm256_unpackhi_epi16(b, zero));
    }
    let all = _mm256_add_epi32(
        _mm256_add_epi32(sums[0], sums[1]),
        _mm256_add_epi32(sums[2], sums[3]),
    );
    let mut lanes = [0u32; 8];
    // SAFETY: lanes has 32 bytes
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast(), all) };
    lanes.iter().map(|s| u64::from(*s)).sum::<u64>() + add_all(rest)
}

/// The same with 64 bytes at a time: 32-bit words in 64-bit sums give the same result when folded.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
fn add_all_avx512(data: &[u8]) -> u64 {
    use std::arch::x86_64::*;
    let (blocks, rest) = data.as_chunks::<256>();
    let low = _mm512_set1_epi64(0xffff_ffff);
    let mut sums = [_mm512_setzero_si512(); 4];
    for block in blocks {
        for (n, sum) in sums.iter_mut().enumerate() {
            // SAFETY: the block has 4 * 64 bytes
            let a = unsafe { _mm512_loadu_si512(block.as_ptr().add(64 * n).cast()) };
            let both = _mm512_add_epi64(_mm512_and_si512(a, low), _mm512_srli_epi64::<32>(a));
            *sum = _mm512_add_epi64(*sum, both);
        }
    }
    let all = _mm512_add_epi64(
        _mm512_add_epi64(sums[0], sums[1]),
        _mm512_add_epi64(sums[2], sums[3]),
    );
    _mm512_reduce_add_epi64(all) as u64 + add_all(rest)
}

/// Of headers, which are short.
#[inline]
fn add_few(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    let sum: u64 = words
        .iter()
        .map(|w| u64::from(u32::from_le_bytes(*w)))
        .sum();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    sum + u64::from(u32::from_le_bytes(last))
}

/// The sum of 16-bit words in memory order, not folded yet.
#[inline]
pub fn sum(data: &[u8]) -> u64 {
    if data.len() <= 64 {
        return add_few(data);
    }
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 256 && std::arch::is_x86_feature_detected!("avx512f") {
        // SAFETY: the processor has it
        return unsafe { add_all_avx512(data) };
    }
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 128 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the processor has it
        return unsafe { add_all_avx2(data) };
    }
    add_all(data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
fn copy_all_avx512(to: &mut [u8], from: &[u8]) -> u64 {
    use std::arch::x86_64::*;
    let whole = from.len() / 128 * 128;
    let low = _mm512_set1_epi64(0xffff_ffff);
    let mut sums = [_mm512_setzero_si512(); 2];
    let mut at = 0;
    while at < whole {
        for (n, sum) in sums.iter_mut().enumerate() {
            // SAFETY: `at + 128 <= whole`, and both have at least that many bytes
            let a = unsafe {
                let a = _mm512_loadu_si512(from.as_ptr().add(at + 64 * n).cast());
                _mm512_storeu_si512(to.as_mut_ptr().add(at + 64 * n).cast(), a);
                a
            };
            let both = _mm512_add_epi64(_mm512_and_si512(a, low), _mm512_srli_epi64::<32>(a));
            *sum = _mm512_add_epi64(*sum, both);
        }
        at += 128;
    }
    to[whole..].copy_from_slice(&from[whole..]);
    _mm512_reduce_add_epi64(_mm512_add_epi64(sums[0], sums[1])) as u64 + add_all(&from[whole..])
}

/// Copy and give the sum of what was copied. Both are equally long.
pub fn copy(to: &mut [u8], from: &[u8]) -> u64 {
    assert_eq!(to.len(), from.len());
    #[cfg(target_arch = "x86_64")]
    if from.len() >= 256 && std::arch::is_x86_feature_detected!("avx512f") {
        // SAFETY: the processor has it, and the lengths are the same
        return unsafe { copy_all_avx512(to, from) };
    }
    to.copy_from_slice(from);
    sum(to)
}

/// Get bytes into the cache that are needed soon.
#[inline]
pub fn soon(data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    for line in data.chunks(64) {
        // SAFETY: a hint, and the address is valid
        unsafe {
            std::arch::x86_64::_mm_prefetch::<{ std::arch::x86_64::_MM_HINT_T0 }>(
                line.as_ptr().cast(),
            )
        };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = data;
}

pub const fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The sum of a piece that starts at an odd place.
pub const fn odd(sum: u64) -> u64 {
    fold(sum).swap_bytes() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ways_give_the_same_sum() {
        let data: Vec<u8> = (0..4000u32).map(|n| ((n * 7919) >> 3) as u8).collect();
        for len in (0..600).chain([1459, 3458, 3999, 4000]) {
            let slow = data[..len]
                .chunks(2)
                .map(|c| u64::from(c[0]) | c.get(1).map_or(0, |b| u64::from(*b) << 8))
                .sum();
            assert_eq!(fold(sum(&data[..len])), fold(slow), "{len}");
            let mut to = vec![0; len];
            assert_eq!(fold(copy(&mut to, &data[..len])), fold(slow), "{len}");
            assert_eq!(to, data[..len]);
            for cut in [0, 1, 2, 63, 64, 65, 129] {
                let cut = cut.min(len);
                let (a, b) = data[..len].split_at(cut);
                let both = sum(a) + if cut % 2 == 1 { odd(sum(b)) } else { sum(b) };
                assert_eq!(fold(both), fold(slow), "{len} {cut}");
            }
        }
    }
}
