//! Gzip with Intel ISA-L: about 1.7 times as fast as zlib at its fastest level, and smaller output.

use isal_sys::igzip_lib as isal;

const LEVEL: u32 = 1;
const LEVEL_BUF: u32 = isal::ISAL_DEF_LVL1_DEFAULT;
// (small numbers, only of another type)
#[allow(clippy::cast_possible_truncation)]
const GZIP: u16 = isal::IGZIP_GZIP as u16;
#[allow(clippy::cast_possible_truncation)]
const NO_FLUSH: u16 = isal::NO_FLUSH as u16;

/// Keeps its memory between calls.
pub struct Gzip {
    stream: Box<isal::isal_zstream>,
    level_buf: Box<[u8]>,
}

// SAFETY: the pointers in `stream` are only used inside `append`, which sets them first.
unsafe impl Send for Gzip {}

impl Default for Gzip {
    fn default() -> Self {
        Self {
            // SAFETY: a C struct of numbers and pointers, for which zero is a valid value.
            stream: unsafe { Box::<isal::isal_zstream>::new_zeroed().assume_init() },
            level_buf: vec![0; LEVEL_BUF as usize].into_boxed_slice(),
        }
    }
}

impl Gzip {
    /// Append `raw` to `out` as one gzip member. If that fails, `out` stays as it was.
    pub fn append(&mut self, raw: &[u8], out: &mut Vec<u8>) -> bool {
        // Logs get much smaller. What does not is stored in blocks with 5 bytes each.
        let most = raw.len() + (raw.len() / 65_535 + 1) * 5 + 64;
        [raw.len() / 3 + 1024, most]
            .into_iter()
            .any(|room| self.try_append(raw, out, room))
    }

    fn try_append(&mut self, raw: &[u8], out: &mut Vec<u8>, room: usize) -> bool {
        let Ok(raw_len) = u32::try_from(raw.len()) else {
            return false;
        };
        out.reserve(room);
        let free = out.spare_capacity_mut();
        let stream = &mut *self.stream;
        // SAFETY: the library reads `avail_in` bytes of `raw`, writes at most `avail_out` bytes to
        // the free room of `out`, and uses `level_buf` with the size it is told. All of them live
        // until it returns, and it says in `total_out` how many bytes it wrote.
        unsafe {
            isal::isal_deflate_stateless_init(stream);
            stream.level = LEVEL;
            stream.level_buf = self.level_buf.as_mut_ptr();
            stream.level_buf_size = LEVEL_BUF;
            stream.gzip_flag = GZIP;
            stream.flush = NO_FLUSH;
            stream.end_of_stream = 1;
            stream.next_in = raw.as_ptr().cast_mut();
            stream.avail_in = raw_len;
            stream.next_out = free.as_mut_ptr().cast();
            stream.avail_out = u32::try_from(free.len()).unwrap_or(u32::MAX);
            if isal::isal_deflate_stateless(stream) != isal::COMP_OK.cast_signed() {
                return false;
            }
            out.set_len(out.len() + stream.total_out as usize);
        }
        true
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::Gzip;
    use std::io::Read as _;

    /// Real zlib reads back what was written, also behind other bytes and with used memory.
    #[test]
    fn everything_comes_back() {
        let mut state = 88_172_645_463_325_252_u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut gzip = Gzip::default();
        let mut bodies = vec![Vec::new(), vec![7], vec![0; 1_000_000]];
        for n in 0..600_usize {
            let len = random() as usize % if n % 40 == 0 { 700_000 } else { 5_000 };
            let period = 1 + random() as usize % 700;
            let mut body: Vec<u8> = Vec::with_capacity(len);
            for i in 0..len {
                let r = random();
                body.push(match n % 4 {
                    0 => r as u8,
                    1 if i >= period && r % 20 != 0 => body[i - period],
                    2 => b"0123456789abcdef {}\":,"[r as usize % 22],
                    _ => (r % 3) as u8,
                });
            }
            bodies.push(body);
        }
        for body in bodies {
            let mut out = b"before".to_vec();
            assert!(gzip.append(&body, &mut out));
            let mut back = Vec::new();
            flate2::read::GzDecoder::new(&out[6..])
                .read_to_end(&mut back)
                .expect("gzip");
            assert!(back == body, "{} bytes", body.len());
        }
    }
}
