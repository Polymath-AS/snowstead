//! Runtime-dispatched multi-block SHA-256.
//!
//! On x86-64 hosts with SHA-NI + AVX2, keeps the SHA-256 state (`ABEF` / `CDGH`)
//! resident in two XMM registers across the entire multi-block buffer so every
//! 64-byte block runs without state-shuffling overhead. On other targets (or
//! when portable mode is explicitly requested), falls back to `sha2::Sha256`.

use sha2::Digest as _;

pub(crate) enum Sha256 {
    #[cfg(target_arch = "x86_64")]
    ShaNi(ShaNiState),
    Portable(sha2::Sha256),
}

impl Sha256 {
    #[inline]
    pub(crate) fn new() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("sha") && std::is_x86_feature_detected!("avx2") {
                return Self::ShaNi(ShaNiState::new());
            }
        }
        Self::Portable(sha2::Sha256::new())
    }

    #[inline]
    pub(crate) fn new_portable() -> Self {
        Self::Portable(sha2::Sha256::new())
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::ShaNi(state) => state.update(data),
            Self::Portable(hasher) => hasher.update(data),
        }
    }

    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::ShaNi(state) => state.finalize(),
            Self::Portable(hasher) => hasher.finalize().into(),
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) struct ShaNiState {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

#[cfg(target_arch = "x86_64")]
const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

#[cfg(target_arch = "x86_64")]
#[repr(align(16))]
struct AlignedK([[u32; 4]; 16]);

#[cfg(target_arch = "x86_64")]
const K: AlignedK = AlignedK([
    [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5],
    [0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5],
    [0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3],
    [0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174],
    [0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC],
    [0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA],
    [0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7],
    [0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967],
    [0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13],
    [0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85],
    [0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3],
    [0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070],
    [0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5],
    [0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3],
    [0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208],
    [0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2],
]);

#[cfg(target_arch = "x86_64")]
impl ShaNiState {
    #[inline]
    fn new() -> Self {
        Self {
            state: IV,
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.total_len += data.len() as u64;
        let mut off = 0usize;
        if self.buf_len != 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off = take;
            if self.buf_len < 64 {
                return;
            }
            // SAFETY: ShaNiState is only constructed after checking sha + avx2.
            unsafe { compress_shani(&mut self.state, &self.buf) };
            self.buf_len = 0;
        }
        let rem = &data[off..];
        let full = rem.len() & !63;
        if full > 0 {
            // SAFETY: ShaNiState is only constructed after checking sha + avx2.
            unsafe { compress_shani(&mut self.state, &rem[..full]) };
        }
        let tail = &rem[full..];
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.buf_len = tail.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf[self.buf_len + 1..].fill(0);
        if self.buf_len >= 56 {
            // SAFETY: ShaNiState is only constructed after checking sha + avx2.
            unsafe { compress_shani(&mut self.state, &self.buf) };
            self.buf.fill(0);
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        // SAFETY: ShaNiState is only constructed after checking sha + avx2.
        unsafe { compress_shani(&mut self.state, &self.buf) };
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,avx2")]
unsafe fn compress_shani(state: &mut [u32; 8], blocks: &[u8]) {
    use core::arch::x86_64::*;

    // Pack state into XMM registers matching Intel SHA-NI convention:
    // state0 = [A, B, E, F] (high to low lanes: 3=A, 2=B, 1=E, 0=F)
    // state1 = [C, D, G, H] (high to low lanes: 3=C, 2=D, 1=G, 0=H)
    let mut state0 = _mm_set_epi32(
        state[0] as i32,
        state[1] as i32,
        state[4] as i32,
        state[5] as i32,
    );
    let mut state1 = _mm_set_epi32(
        state[2] as i32,
        state[3] as i32,
        state[6] as i32,
        state[7] as i32,
    );

    let shuf_mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b_u64 as i64, 0x0405_0607_0001_0203);

    macro_rules! round4 {
        ($msg:expr, $k:expr) => {{
            let w = _mm_add_epi32($msg, unsafe { _mm_load_si128(K.0[$k].as_ptr().cast()) });
            state1 = _mm_sha256rnds2_epu32(state1, state0, w);
            let w_hi = _mm_shuffle_epi32::<0x0E>(w);
            state0 = _mm_sha256rnds2_epu32(state0, state1, w_hi);
        }};
    }

    macro_rules! schedule {
        ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
            let tmp = _mm_sha256msg1_epu32($m0, $m1);
            let aligned = _mm_alignr_epi8::<4>($m3, $m2);
            let sum = _mm_add_epi32(tmp, aligned);
            _mm_sha256msg2_epu32(sum, $m3)
        }};
    }

    let mut ptr = blocks.as_ptr();
    let end = unsafe { ptr.add(blocks.len()) };

    while ptr < end {
        let abef_save = state0;
        let cdgh_save = state1;

        let mut msg0 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.cast()) }, shuf_mask);
        let mut msg1 =
            _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(16).cast()) }, shuf_mask);
        let mut msg2 =
            _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(32).cast()) }, shuf_mask);
        let mut msg3 =
            _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(48).cast()) }, shuf_mask);

        round4!(msg0, 0);
        round4!(msg1, 1);
        round4!(msg2, 2);
        round4!(msg3, 3);

        msg0 = schedule!(msg0, msg1, msg2, msg3);
        round4!(msg0, 4);
        msg1 = schedule!(msg1, msg2, msg3, msg0);
        round4!(msg1, 5);
        msg2 = schedule!(msg2, msg3, msg0, msg1);
        round4!(msg2, 6);
        msg3 = schedule!(msg3, msg0, msg1, msg2);
        round4!(msg3, 7);

        msg0 = schedule!(msg0, msg1, msg2, msg3);
        round4!(msg0, 8);
        msg1 = schedule!(msg1, msg2, msg3, msg0);
        round4!(msg1, 9);
        msg2 = schedule!(msg2, msg3, msg0, msg1);
        round4!(msg2, 10);
        msg3 = schedule!(msg3, msg0, msg1, msg2);
        round4!(msg3, 11);

        msg0 = schedule!(msg0, msg1, msg2, msg3);
        round4!(msg0, 12);
        msg1 = schedule!(msg1, msg2, msg3, msg0);
        round4!(msg1, 13);
        msg2 = schedule!(msg2, msg3, msg0, msg1);
        round4!(msg2, 14);
        msg3 = schedule!(msg3, msg0, msg1, msg2);
        round4!(msg3, 15);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);

        ptr = unsafe { ptr.add(64) };
    }

    let mut s0 = [0u32; 4];
    let mut s1 = [0u32; 4];
    unsafe {
        _mm_storeu_si128(s0.as_mut_ptr().cast(), state0);
        _mm_storeu_si128(s1.as_mut_ptr().cast(), state1);
    }
    state[0] = s0[3];
    state[1] = s0[2];
    state[4] = s0[1];
    state[5] = s0[0];
    state[2] = s1[3];
    state[3] = s1[2];
    state[6] = s1[1];
    state[7] = s1[0];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shani_matches_portable_for_all_lengths_and_splits() {
        let mut data = [0u8; 1024];
        let mut s = 9u64;
        for b in &mut data {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (s >> 32) as u8;
        }
        for n in 0..=data.len() {
            let mut p = Sha256::new_portable();
            p.update(&data[..n]);
            let want = p.finalize();

            let mut f = Sha256::new();
            f.update(&data[..n]);
            assert_eq!(f.finalize(), want, "single-shot mismatch at len={n}");

            let mut f2 = Sha256::new();
            let mut off = 0;
            let mut step = 1;
            while off < n {
                let take = step.min(n - off);
                f2.update(&data[off..off + take]);
                off += take;
                step = (step * 7 + 13) % 151 + 1;
            }
            assert_eq!(f2.finalize(), want, "chunked mismatch at len={n}");
        }
    }
}
