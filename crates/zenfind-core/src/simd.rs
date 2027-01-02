//! Hardware-tiered ASCII case-folded SIMD substring and multi-needle matching.
//!
//! Inspired by ZenGrep's `simd_accel` engine:
//! - Runtime-detects AVX-512 BW (64 B/iter), AVX2 (32 B/iter), SSE2 or ARM64 NEON (16 B/iter), or Scalar.
//! - Uses rare-pair anchor bytes (`pos_a`, `pos_b`) with branchless `| 0x20` ASCII case folding
//!   inside vector registers so filename and path searches never allocate lowercased copies.

use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimdTier {
    Avx512Bw,
    Avx2,
    Sse2,
    Neon,
    Scalar,
}

impl SimdTier {
    /// Every tier, fastest first.
    const ALL: [Self; 5] = [
        Self::Avx512Bw,
        Self::Avx2,
        Self::Sse2,
        Self::Neon,
        Self::Scalar,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Avx512Bw => "AVX-512 BW",
            Self::Avx2 => "AVX2",
            Self::Sse2 => "SSE2",
            Self::Neon => "ARM64 NEON",
            Self::Scalar => "Scalar",
        }
    }

    /// True when this CPU can run the tier's kernels. Every x86 kernel may also use `popcnt`.
    fn is_supported(self) -> bool {
        match self {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Avx512Bw => {
                std::arch::is_x86_feature_detected!("avx512f")
                    && std::arch::is_x86_feature_detected!("avx512bw")
                    && std::arch::is_x86_feature_detected!("popcnt")
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Avx2 => {
                std::arch::is_x86_feature_detected!("avx2")
                    && std::arch::is_x86_feature_detected!("popcnt")
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Sse2 => std::arch::is_x86_feature_detected!("sse2"),
            #[cfg(target_arch = "aarch64")]
            Self::Neon => true,
            Self::Scalar => true,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Tiers this CPU can run, fastest first.
    pub(crate) fn supported() -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().filter(|t| t.is_supported())
    }
}

/// Fastest supported tier, or the one named by `ZENFIND_SIMD_TIER` (`avx512`, `avx2`, `sse2`, `neon`,
/// `scalar`) when this CPU has it.
pub fn detect_simd_tier() -> SimdTier {
    static TIER: OnceLock<SimdTier> = OnceLock::new();
    *TIER.get_or_init(|| {
        let forced = std::env::var("ZENFIND_SIMD_TIER").ok().and_then(|v| {
            match v.to_ascii_lowercase().as_str() {
                "avx512" | "avx512bw" => Some(SimdTier::Avx512Bw),
                "avx2" => Some(SimdTier::Avx2),
                "sse2" => Some(SimdTier::Sse2),
                "neon" => Some(SimdTier::Neon),
                "scalar" => Some(SimdTier::Scalar),
                _ => None,
            }
        });
        forced
            .filter(|t| t.is_supported())
            .or_else(|| SimdTier::supported().next())
            .unwrap_or(SimdTier::Scalar)
    })
}

/// Set bits in `mask`, using the hardware instruction even in builds that target baseline `x86-64`.
#[inline(always)]
pub(crate) fn popcount_u128(mask: u128) -> u32 {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(target_feature = "popcnt")
    ))]
    {
        #[target_feature(enable = "popcnt")]
        fn hw(mask: u128) -> u32 {
            mask.count_ones()
        }
        if matches!(detect_simd_tier(), SimdTier::Avx512Bw | SimdTier::Avx2) {
            // SAFETY: both tiers are only selected when the CPU reports `popcnt`.
            return unsafe { hw(mask) };
        }
    }
    mask.count_ones()
}

/// Rarity score for filename characters (lower = rarer, better anchor / trigram).
#[inline(always)]
pub fn byte_rarity(b_lower: u8) -> u16 {
    match b_lower {
        b'q' | b'z' | b'x' | b'j' => 4,
        b'k' | b'v' | b'#' | b'$' | b'@' | b'^' | b'~' | b'`' => 8,
        b'_' | b'-' | b'=' | b'+' | b'&' | b'%' => 14,
        b'0'..=b'9' => 18,
        b'b' | b'p' | b'y' | b'g' | b'f' | b'w' => 24,
        b'm' | b'u' | b'c' | b'd' => 36,
        b'l' | b'h' | b'r' | b'n' | b's' => 56,
        b'i' | b'o' | b'a' | b't' => 76,
        b'e' => 96,
        b'.' => 110,
        b'/' | b' ' => 180,
        _ => 20,
    }
}

#[inline(always)]
pub fn fold_mask_target(b_lower: u8) -> (u8, u8) {
    if b_lower.is_ascii_lowercase() {
        (0x20, b_lower)
    } else {
        (0x00, b_lower)
    }
}

/// ASCII-lowercase eight bytes at once; bytes `>= 0x80` pass through unchanged.
#[inline(always)]
fn swar_lower(x: u64) -> u64 {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let low7 = x & (ONES * 0x7F);
    let ge_a = low7 + ONES * (0x80 - b'A' as u64);
    let gt_z = low7 + ONES * (0x80 - (b'Z' as u64 + 1));
    let upper = (ge_a ^ gt_z) & !x & (ONES * 0x80);
    x | (upper >> 2)
}

#[inline(always)]
fn load_u64_le(s: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(s[at..at + 8].try_into().unwrap())
}

/// Hash a filename, ignoring ASCII case unless `match_case`. Equal names always hash alike.
#[inline]
pub(crate) fn hash_name(name: &[u8], match_case: bool) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let fold = |w: u64| if match_case { w } else { swar_lower(w) };
    let mix = |h: u64, w: u64| {
        let x = (h ^ w).wrapping_mul(K);
        x ^ (x >> 32)
    };
    let (words, tail) = name.as_chunks::<8>();
    let mut h = words.iter().fold(name.len() as u64, |h, w| {
        mix(h, fold(u64::from_le_bytes(*w)))
    });
    if !tail.is_empty() {
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        h = mix(h, fold(u64::from_le_bytes(last)));
    }
    h.wrapping_mul(K)
}

#[inline(always)]
pub fn eq_ascii_casefold(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let eq8 = |at: usize| swar_lower(load_u64_le(a, at)) == swar_lower(load_u64_le(b, at));
    if n < 8 {
        return a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y));
    }
    let mut i = 0usize;
    while i + 8 < n {
        if !eq8(i) {
            return false;
        }
        i += 8;
    }
    // The last eight bytes, overlapping the previous word when `n` is not a multiple of 8.
    eq8(n - 8)
}

#[inline]
pub fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let n = a.len().min(b.len());
    let mut i = 0usize;
    while i + 8 <= n {
        let (x, y) = (swar_lower(load_u64_le(a, i)), swar_lower(load_u64_le(b, i)));
        if x != y {
            return x.swap_bytes().cmp(&y.swap_bytes());
        }
        i += 8;
    }
    for (ca, cb) in a[i..n].iter().zip(&b[i..n]) {
        let ord = ca.to_ascii_lowercase().cmp(&cb.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

#[inline(always)]
pub fn starts_with_ascii_casefold(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    haystack.len() >= prefix_lower.len()
        && eq_ascii_casefold(&haystack[..prefix_lower.len()], prefix_lower)
}

/// Precompiled ASCII case-insensitive substring matcher with rare-pair SIMD anchors.
#[derive(Clone, Debug)]
pub struct CaseFoldNeedle {
    lower: Box<[u8]>,
    anchor_a: usize,
    anchor_b: usize,
    mask_a: u8,
    target_a: u8,
    mask_b: u8,
    target_b: u8,
    tier: SimdTier,
}

impl CaseFoldNeedle {
    #[inline]
    pub fn lower(&self) -> &[u8] {
        &self.lower
    }

    pub fn new(raw: &str) -> Self {
        let lower: Box<[u8]> = raw
            .as_bytes()
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect();
        let (anchor_a, anchor_b) = pick_rare_pair(&lower);
        let (mask_a, target_a) = if lower.is_empty() {
            (0, 0)
        } else {
            fold_mask_target(lower[anchor_a])
        };
        let (mask_b, target_b) = if lower.is_empty() {
            (0, 0)
        } else {
            fold_mask_target(lower[anchor_b])
        };
        Self {
            lower,
            anchor_a,
            anchor_b,
            mask_a,
            target_a,
            mask_b,
            target_b,
            tier: detect_simd_tier(),
        }
    }

    #[inline]
    pub fn find(&self, haystack: &[u8]) -> Option<usize> {
        let nlen = self.lower.len();
        if nlen == 0 {
            return Some(0);
        }
        if haystack.len() < nlen {
            return None;
        }
        if nlen == 1 {
            return find_single_byte_casefold(haystack, self.mask_a, self.target_a);
        }
        let max_start = haystack.len() - nlen;
        let _limit = max_start + 1;
        match self.tier {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            SimdTier::Avx512Bw if _limit >= 4 => unsafe { self.find_avx512(haystack) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            SimdTier::Avx2 if _limit >= 32 => unsafe { self.find_avx2(haystack) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            SimdTier::Avx2 | SimdTier::Sse2 if _limit >= 16 => unsafe { self.find_sse2(haystack) },
            #[cfg(target_arch = "aarch64")]
            SimdTier::Neon if _limit >= 16 => unsafe { self.find_neon(haystack) },
            _ => self.find_scalar(haystack, 0),
        }
    }

    #[inline]
    pub fn matches(&self, haystack: &[u8]) -> bool {
        self.find(haystack).is_some()
    }

    #[inline]
    fn verify_at(&self, haystack: &[u8], pos: usize) -> bool {
        eq_ascii_casefold(&haystack[pos..pos + self.lower.len()], &self.lower)
    }

    #[inline]
    fn find_scalar(&self, haystack: &[u8], start: usize) -> Option<usize> {
        let nlen = self.lower.len();
        let end = haystack.len() - nlen;
        let aa = self.anchor_a;
        let ab = self.anchor_b;
        let ma = self.mask_a;
        let ta = self.target_a;
        let mb = self.mask_b;
        let tb = self.target_b;
        let mut i = start;
        while i <= end {
            if (haystack[i + aa] | ma) == ta
                && (haystack[i + ab] | mb) == tb
                && self.verify_at(haystack, i)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[target_feature(enable = "avx512f", enable = "avx512bw")]
    unsafe fn find_avx512(&self, haystack: &[u8]) -> Option<usize> {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::*;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::*;

        let nlen = self.lower.len();
        let limit = haystack.len() - nlen + 1;
        let ptr = haystack.as_ptr();
        let v_ma = _mm512_set1_epi8(self.mask_a as i8);
        let v_ta = _mm512_set1_epi8(self.target_a as i8);
        let v_mb = _mm512_set1_epi8(self.mask_b as i8);
        let v_tb = _mm512_set1_epi8(self.target_b as i8);

        let mut i = 0usize;
        while i < limit {
            let rem = limit - i;
            let load_mask: u64 = if rem >= 64 {
                u64::MAX
            } else {
                (1u64 << rem) - 1
            };
            let va = unsafe {
                _mm512_maskz_loadu_epi8(load_mask, ptr.add(i + self.anchor_a) as *const i8)
            };
            let vb = unsafe {
                _mm512_maskz_loadu_epi8(load_mask, ptr.add(i + self.anchor_b) as *const i8)
            };
            let eq_a = _mm512_mask_cmpeq_epi8_mask(load_mask, _mm512_or_si512(va, v_ma), v_ta);
            let mut mask = _mm512_mask_cmpeq_epi8_mask(eq_a, _mm512_or_si512(vb, v_mb), v_tb);
            while mask != 0 {
                let tz = mask.trailing_zeros() as usize;
                if self.verify_at(haystack, i + tz) {
                    return Some(i + tz);
                }
                mask &= mask - 1;
            }
            if rem <= 64 {
                break;
            }
            i += 64;
        }
        None
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[target_feature(enable = "avx2")]
    unsafe fn find_avx2(&self, haystack: &[u8]) -> Option<usize> {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::*;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::*;

        let nlen = self.lower.len();
        let limit = haystack.len() - nlen + 1;
        let ptr = haystack.as_ptr();
        let v_ma = _mm256_set1_epi8(self.mask_a as i8);
        let v_ta = _mm256_set1_epi8(self.target_a as i8);
        let v_mb = _mm256_set1_epi8(self.mask_b as i8);
        let v_tb = _mm256_set1_epi8(self.target_b as i8);

        let mut i = 0usize;
        loop {
            let va = unsafe { _mm256_loadu_si256(ptr.add(i + self.anchor_a) as *const _) };
            let vb = unsafe { _mm256_loadu_si256(ptr.add(i + self.anchor_b) as *const _) };
            let eq_a = _mm256_cmpeq_epi8(_mm256_or_si256(va, v_ma), v_ta);
            let eq_b = _mm256_cmpeq_epi8(_mm256_or_si256(vb, v_mb), v_tb);
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_a, eq_b)) as u32;
            while mask != 0 {
                let tz = mask.trailing_zeros() as usize;
                if self.verify_at(haystack, i + tz) {
                    return Some(i + tz);
                }
                mask &= mask - 1;
            }
            if i + 32 >= limit {
                break;
            }
            i = (i + 32).min(limit - 32);
        }
        None
    }

    /// # Safety
    /// The CPU must support SSE2 and `haystack.len() - self.lower.len() + 1` must be at least 16.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[target_feature(enable = "sse2")]
    unsafe fn find_sse2(&self, haystack: &[u8]) -> Option<usize> {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::*;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::*;

        let limit = haystack.len() - self.lower.len() + 1;
        let ptr = haystack.as_ptr();
        let v_ma = _mm_set1_epi8(self.mask_a as i8);
        let v_ta = _mm_set1_epi8(self.target_a as i8);
        let v_mb = _mm_set1_epi8(self.mask_b as i8);
        let v_tb = _mm_set1_epi8(self.target_b as i8);

        let mut i = 0usize;
        loop {
            let va = unsafe { _mm_loadu_si128(ptr.add(i + self.anchor_a) as *const _) };
            let vb = unsafe { _mm_loadu_si128(ptr.add(i + self.anchor_b) as *const _) };
            let eq_a = _mm_cmpeq_epi8(_mm_or_si128(va, v_ma), v_ta);
            let eq_b = _mm_cmpeq_epi8(_mm_or_si128(vb, v_mb), v_tb);
            let mut mask = _mm_movemask_epi8(_mm_and_si128(eq_a, eq_b)) as u32;
            while mask != 0 {
                let tz = mask.trailing_zeros() as usize;
                if self.verify_at(haystack, i + tz) {
                    return Some(i + tz);
                }
                mask &= mask - 1;
            }
            if i + 16 >= limit {
                break;
            }
            i = (i + 16).min(limit - 16);
        }
        None
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn find_neon(&self, haystack: &[u8]) -> Option<usize> {
        use std::arch::aarch64::*;
        let nlen = self.lower.len();
        let limit = haystack.len() - nlen + 1;
        let ptr = haystack.as_ptr();
        let v_ma = vdupq_n_u8(self.mask_a);
        let v_ta = vdupq_n_u8(self.target_a);
        let v_mb = vdupq_n_u8(self.mask_b);
        let v_tb = vdupq_n_u8(self.target_b);

        let mut i = 0usize;
        while i + 16 <= limit {
            let va = unsafe { vld1q_u8(ptr.add(i + self.anchor_a)) };
            let vb = unsafe { vld1q_u8(ptr.add(i + self.anchor_b)) };
            let eq_a = vceqq_u8(vorrq_u8(va, v_ma), v_ta);
            let eq_b = vceqq_u8(vorrq_u8(vb, v_mb), v_tb);
            let both = vandq_u8(eq_a, eq_b);
            // Narrow each byte lane to a nibble, then keep one bit per nibble.
            let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(both));
            let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles)) & 0x8888_8888_8888_8888;
            while mask != 0 {
                let k = (mask.trailing_zeros() >> 2) as usize;
                if self.verify_at(haystack, i + k) {
                    return Some(i + k);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        self.find_scalar(haystack, i)
    }
}

fn pick_rare_pair(lower: &[u8]) -> (usize, usize) {
    if lower.len() <= 1 {
        return (0, 0);
    }
    let mut best_a = 0usize;
    let mut best_a_score = u16::MAX;
    for (idx, &b) in lower.iter().enumerate() {
        let s = byte_rarity(b);
        if s < best_a_score {
            best_a_score = s;
            best_a = idx;
        }
    }
    let mut best_b = if best_a == 0 { lower.len() - 1 } else { 0 };
    let mut best_b_score = u16::MAX;
    for (idx, &b) in lower.iter().enumerate() {
        if idx == best_a {
            continue;
        }
        let s = byte_rarity(b);
        if s < best_b_score || (s == best_b_score && idx.abs_diff(best_a) > best_b.abs_diff(best_a))
        {
            best_b_score = s;
            best_b = idx;
        }
    }
    (best_a, best_b)
}

#[inline]
fn find_single_byte_casefold(haystack: &[u8], mask: u8, target: u8) -> Option<usize> {
    if mask == 0 {
        return memchr::memchr(target, haystack);
    }
    let upper = target & !0x20;
    memchr::memchr2(target, upper, haystack)
}

/// Pack 3 ASCII-lowercased bytes into a 24-bit trigram key.
#[inline(always)]
pub fn pack_trigram(a: u8, b: u8, c: u8) -> u32 {
    ((a.to_ascii_lowercase() as u32) << 16)
        | ((b.to_ascii_lowercase() as u32) << 8)
        | (c.to_ascii_lowercase() as u32)
}

/// Extract deduplicated 24-bit case-folded trigrams from a slice in a single allocation.
pub fn extract_ranked_trigrams(bytes: &[u8]) -> Vec<u32> {
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(bytes.len() - 2);
    for w in bytes.windows(3) {
        let tri = pack_trigram(w[0], w[1], w[2]);
        if !out.contains(&tri) {
            out.push(tri);
        }
    }
    out
}

/// Per-lane `(low word, high word, right shift, left shift)` that pull `LANES` consecutive `BW`-bit
/// values out of a `LANES`-word vector whose first value starts at bit `phase`.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    test
))]
const fn make_unpack_tables<const BW: usize, const LANES: usize>(
    phase: usize,
) -> ([i32; LANES], [i32; LANES], [i32; LANES], [i32; LANES]) {
    let mut idx_lo = [0i32; LANES];
    let mut idx_hi = [0i32; LANES];
    let mut shr = [0i32; LANES];
    let mut shl = [0i32; LANES];
    let last = (LANES - 1) as i32;
    let mut k = 0usize;
    while k < LANES {
        let bit = phase + k * BW;
        let w = (bit >> 5) as i32;
        let s = (bit & 31) as i32;
        idx_lo[k] = w;
        idx_hi[k] = if w < last { w + 1 } else { last };
        shr[k] = s;
        shl[k] = 32 - s;
        k += 1;
    }
    (idx_lo, idx_hi, shr, shl)
}

/// `vqtbl1q_u8` control that moves whole `u32` words, from word indices.
#[cfg(any(target_arch = "aarch64", test))]
const fn word_shuffle_bytes(words: [i32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut k = 0usize;
    while k < 16 {
        out[k] = (words[k >> 2] * 4) as u8 + (k & 3) as u8;
        k += 1;
    }
    out
}

/// `[-x; 4]`: NEON shifts right when the per-lane count is negative.
#[cfg(any(target_arch = "aarch64", test))]
const fn negated(v: [i32; 4]) -> [i32; 4] {
    [-v[0], -v[1], -v[2], -v[3]]
}

/// Run `$body` once per 8 values with `$d` holding the unpacked `BW`-bit deltas of `$i..$i + 8`.
///
/// Needs AVX2, `$full % 8 == 0` and `$win.len() >= ((($full - 1) * BW) >> 3) + 8`. Never reads past
/// `$win`: loads that would cross its end come from a zero-padded copy of the last bytes.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! for_each_unpacked8_avx2 {
    ($bw:ident, $win:expr, $full:expr, |$i:ident, $d:ident| $body:block) => {{
        let (win, full): (&[u8], usize) = ($win, $full);
        let src = win.as_ptr();
        let mut $i = 0usize;
        if $bw == 32 {
            while $i < full {
                let $d = unsafe { _mm256_loadu_si256(src.add($i * 4) as *const _) };
                $body
                $i += 8;
            }
        } else if $bw == 16 {
            while $i < full {
                let v = unsafe { _mm_loadu_si128(src.add($i * 2) as *const _) };
                let $d = _mm256_cvtepu16_epi32(v);
                $body
                $i += 8;
            }
        } else if $bw == 8 {
            while $i < full {
                let v = unsafe { _mm_loadl_epi64(src.add($i) as *const _) };
                let $d = _mm256_cvtepu8_epi32(v);
                $body
                $i += 8;
            }
        } else {
            let (idx_lo, idx_hi, shr, shl) = const { make_unpack_tables::<$bw, 8>(0) };
            let v_idx_lo = unsafe { _mm256_loadu_si256(idx_lo.as_ptr() as *const _) };
            let v_idx_hi = unsafe { _mm256_loadu_si256(idx_hi.as_ptr() as *const _) };
            let v_shr = unsafe { _mm256_loadu_si256(shr.as_ptr() as *const _) };
            let v_shl = unsafe { _mm256_loadu_si256(shl.as_ptr() as *const _) };
            let v_mask = _mm256_set1_epi32(const { ((1u64 << $bw) - 1) as u32 as i32 });
            // Groups starting at or after `tail_at` have fewer than 32 readable bytes left.
            let tail_at = if win.len() < 32 {
                0
            } else {
                ((win.len() - 32) / $bw + 1) * $bw
            };
            let mut tail = [0u8; 64];
            if tail_at < (full >> 3) * $bw {
                let rest = &win[tail_at..];
                tail[..rest.len()].copy_from_slice(rest);
            }
            while $i < full {
                let off = ($i >> 3) * $bw;
                let from = if off < tail_at {
                    unsafe { src.add(off) }
                } else {
                    // `off - tail_at < 32`, so all 32 bytes lie inside the 64-byte copy.
                    unsafe { tail.as_ptr().add(off - tail_at) }
                };
                let raw = unsafe { _mm256_loadu_si256(from as *const _) };
                let lo = _mm256_srlv_epi32(_mm256_permutevar8x32_epi32(raw, v_idx_lo), v_shr);
                let merged = if const { 32 % $bw != 0 } {
                    let hi = _mm256_sllv_epi32(_mm256_permutevar8x32_epi32(raw, v_idx_hi), v_shl);
                    _mm256_or_si256(lo, hi)
                } else {
                    lo
                };
                let $d = _mm256_and_si256(merged, v_mask);
                $body
                $i += 8;
            }
        }
    }};
}

/// Unpack `out[..full]` from `BW`-bit deltas, 8 values per iteration.
///
/// # Safety
/// The CPU must support AVX2, `1 <= BW <= 32`, `full <= COL_BLOCK_SIZE`, `full % 8 == 0`, and when
/// `full > 0`, `win.len() >= (((full - 1) * BW) >> 3) + 8`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn unpack_col_block_avx2<const BW: usize>(
    min_val: u32,
    win: &[u8],
    full: usize,
    out: &mut [u32; crate::format::COL_BLOCK_SIZE],
) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let dst = out.as_mut_ptr();
    let v_min = _mm256_set1_epi32(min_val as i32);
    for_each_unpacked8_avx2!(BW, win, full, |i, d| {
        unsafe { _mm256_storeu_si256(dst.add(i) as *mut _, _mm256_add_epi32(d, v_min)) };
    });
}

/// # Safety
/// Same requirements as [`unpack_col_block_avx2`].
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn unpack_and_range_mask_avx2<const BW: usize>(
    win: &[u8],
    full: usize,
    d_lo: u32,
    d_hi: u32,
    check_lo: bool,
    check_hi: bool,
) -> u128 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let v_lo = _mm256_set1_epi32(d_lo as i32);
    let v_hi = _mm256_set1_epi32(d_hi as i32);
    let mut words = [0u64; 2];
    for_each_unpacked8_avx2!(BW, win, full, |i, d| {
        let ok = if !check_lo {
            _mm256_cmpeq_epi32(_mm256_min_epu32(d, v_hi), d)
        } else if !check_hi {
            _mm256_cmpeq_epi32(_mm256_max_epu32(d, v_lo), d)
        } else {
            _mm256_and_si256(
                _mm256_cmpeq_epi32(_mm256_max_epu32(d, v_lo), d),
                _mm256_cmpeq_epi32(_mm256_min_epu32(d, v_hi), d),
            )
        };
        let m = _mm256_movemask_ps(_mm256_castsi256_ps(ok)) as u8;
        words[i >> 6] |= (m as u64) << (i & 63);
    });
    (words[0] as u128) | ((words[1] as u128) << 64)
}

/// Run `$body` once per 4 values with `$d` holding the unpacked `BW`-bit deltas of `$i..$i + 4`.
///
/// Needs NEON, `$full % 4 == 0` and `$win.len() >= ((($full - 1) * BW) >> 3) + 8`. Never reads past
/// `$win`: loads that would cross its end come from a zero-padded copy of the last bytes.
#[cfg(target_arch = "aarch64")]
macro_rules! for_each_unpacked4_neon {
    ($bw:ident, $win:expr, $full:expr, |$i:ident, $d:ident| $body:block) => {{
        let (win, full): (&[u8], usize) = ($win, $full);
        let src = win.as_ptr();
        let mut $i = 0usize;
        if $bw == 32 {
            while $i < full {
                let $d = vreinterpretq_u32_u8(unsafe { vld1q_u8(src.add($i * 4)) });
                $body
                $i += 4;
            }
        } else if $bw == 16 {
            while $i < full {
                let v = vreinterpret_u16_u8(unsafe { vld1_u8(src.add($i * 2)) });
                let $d = vmovl_u16(v);
                $body
                $i += 4;
            }
        } else if $bw == 8 {
            while $i < full {
                let four = unsafe { (src.add($i) as *const u32).read_unaligned() };
                let v = vmovl_u8(vcreate_u8(four as u64));
                let $d = vmovl_u16(vget_low_u16(v));
                $body
                $i += 4;
            }
        } else {
            // Four odd-width values end half-way through a byte, so every other group starts at bit 4.
            let tables = const {
                let (a_lo, a_hi, a_shr, a_shl) = make_unpack_tables::<$bw, 4>(0);
                let (b_lo, b_hi, b_shr, b_shl) = make_unpack_tables::<$bw, 4>(4);
                [
                    (
                        word_shuffle_bytes(a_lo),
                        word_shuffle_bytes(a_hi),
                        negated(a_shr),
                        a_shl,
                    ),
                    (
                        word_shuffle_bytes(b_lo),
                        word_shuffle_bytes(b_hi),
                        negated(b_shr),
                        b_shl,
                    ),
                ]
            };
            let v = tables.each_ref().map(|(lo, hi, shr, shl)| unsafe {
                (
                    vld1q_u8(lo.as_ptr()),
                    vld1q_u8(hi.as_ptr()),
                    vld1q_s32(shr.as_ptr()),
                    vld1q_s32(shl.as_ptr()),
                )
            });
            let v_mask = vdupq_n_u32(const { ((1u64 << $bw) - 1) as u32 });
            // Byte offsets from `tail_at` on have fewer than 16 readable bytes left.
            let tail_at = (win.len() + 1).saturating_sub(16);
            let mut tail = [0u8; 32];
            let rest = &win[tail_at..];
            tail[..rest.len()].copy_from_slice(rest);
            while $i < full {
                let bit = $i * $bw;
                let off = bit >> 3;
                let from = if off < tail_at {
                    unsafe { src.add(off) }
                } else {
                    // `off - tail_at < 16`, so all 16 bytes lie inside the 32-byte copy.
                    unsafe { tail.as_ptr().add(off - tail_at) }
                };
                let (idx_lo, idx_hi, shr, shl) = v[(bit >> 2) & 1];
                let raw = unsafe { vld1q_u8(from) };
                let lo = vshlq_u32(vreinterpretq_u32_u8(vqtbl1q_u8(raw, idx_lo)), shr);
                let hi = vshlq_u32(vreinterpretq_u32_u8(vqtbl1q_u8(raw, idx_hi)), shl);
                let $d = vandq_u32(vorrq_u32(lo, hi), v_mask);
                $body
                $i += 4;
            }
        }
    }};
}

/// Unpack `out[..full]` from `BW`-bit deltas, 4 values per iteration.
///
/// # Safety
/// `1 <= BW <= 32`, `full <= COL_BLOCK_SIZE`, `full % 4 == 0`, and when `full > 0`,
/// `win.len() >= (((full - 1) * BW) >> 3) + 8`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn unpack_col_block_neon<const BW: usize>(
    min_val: u32,
    win: &[u8],
    full: usize,
    out: &mut [u32; crate::format::COL_BLOCK_SIZE],
) {
    use std::arch::aarch64::*;
    let dst = out.as_mut_ptr();
    let v_min = vdupq_n_u32(min_val);
    for_each_unpacked4_neon!(BW, win, full, |i, d| {
        unsafe { vst1q_u32(dst.add(i), vaddq_u32(d, v_min)) };
    });
}

/// One bit per lane of an all-ones / all-zeros `u32x4` comparison result.
#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "neon")]
fn movemask_u32x4_neon(m: std::arch::aarch64::uint32x4_t) -> u64 {
    use std::arch::aarch64::*;
    const LANE_BITS: [u32; 4] = [1, 2, 4, 8];
    let bits = unsafe { vld1q_u32(LANE_BITS.as_ptr()) };
    vaddvq_u32(vandq_u32(m, bits)) as u64
}

/// # Safety
/// Same requirements as [`unpack_col_block_neon`].
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn unpack_and_range_mask_neon<const BW: usize>(
    win: &[u8],
    full: usize,
    d_lo: u32,
    d_hi: u32,
    check_lo: bool,
    check_hi: bool,
) -> u128 {
    use std::arch::aarch64::*;
    let v_lo = vdupq_n_u32(d_lo);
    let v_hi = vdupq_n_u32(d_hi);
    let mut words = [0u64; 2];
    for_each_unpacked4_neon!(BW, win, full, |i, d| {
        let ok = if !check_lo {
            vcleq_u32(d, v_hi)
        } else if !check_hi {
            vcgeq_u32(d, v_lo)
        } else {
            vandq_u32(vcgeq_u32(d, v_lo), vcleq_u32(d, v_hi))
        };
        words[i >> 6] |= movemask_u32x4_neon(ok) << (i & 63);
    });
    (words[0] as u128) | ((words[1] as u128) << 64)
}

/// Unpack `full_groups_end` (a multiple of 16, `<= COL_BLOCK_SIZE`) bit-packed `BW`-bit deltas
/// (`1..=32`) into `out[..full_groups_end]` using AVX-512F + AVX-512BW (16 values per ZMM iter).
///
/// # Safety
/// Caller must ensure CPU supports `avx512f` + `avx512bw`, `1 <= BW <= 32`,
/// `full_groups_end <= COL_BLOCK_SIZE` with `full_groups_end % 16 == 0`, and when
/// `full_groups_end > 0`, `win.len() >= (((full_groups_end - 1) * BW) >> 3) + 8`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn unpack_col_block_avx512<const BW: usize>(
    min_val: u32,
    win: &[u8],
    full_groups_end: usize,
    out: &mut [u32; crate::format::COL_BLOCK_SIZE],
) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let src = win.as_ptr();
    let dst = out.as_mut_ptr();
    let v_min = _mm512_set1_epi32(min_val as i32);

    if BW == 32 {
        let mut i = 0usize;
        while i < full_groups_end {
            let v = unsafe { _mm512_loadu_si512(src.add(i * 4) as *const _) };
            unsafe { _mm512_storeu_si512(dst.add(i) as *mut _, _mm512_add_epi32(v, v_min)) };
            i += 16;
        }
        return;
    }
    if BW == 16 {
        let mut i = 0usize;
        while i < full_groups_end {
            let v16 = unsafe { _mm256_loadu_si256(src.add(i * 2) as *const _) };
            let v32 = _mm512_cvtepu16_epi32(v16);
            unsafe { _mm512_storeu_si512(dst.add(i) as *mut _, _mm512_add_epi32(v32, v_min)) };
            i += 16;
        }
        return;
    }
    if BW == 8 {
        let mut i = 0usize;
        while i < full_groups_end {
            let v8 = unsafe { _mm_loadu_si128(src.add(i) as *const _) };
            let v32 = _mm512_cvtepu8_epi32(v8);
            unsafe { _mm512_storeu_si512(dst.add(i) as *mut _, _mm512_add_epi32(v32, v_min)) };
            i += 16;
        }
        return;
    }

    let mask_u32: u32 = const { if BW >= 32 { u32::MAX } else { (1u32 << BW) - 1 } };
    let load_mask: u64 = const {
        if BW >= 32 {
            u64::MAX
        } else {
            (1u64 << (2 * BW)) - 1
        }
    };
    let crosses_u32: bool = const { (32 % BW) != 0 };

    let (idx_lo_arr, idx_hi_arr, shr_arr, shl_arr) = const { make_unpack_tables::<BW, 16>(0) };
    let v_idx_lo = unsafe { _mm512_loadu_si512(idx_lo_arr.as_ptr() as *const _) };
    let v_shr = unsafe { _mm512_loadu_si512(shr_arr.as_ptr() as *const _) };
    let v_idx_hi = unsafe { _mm512_loadu_si512(idx_hi_arr.as_ptr() as *const _) };
    let v_shl = unsafe { _mm512_loadu_si512(shl_arr.as_ptr() as *const _) };
    let v_mask = _mm512_set1_epi32(mask_u32 as i32);
    let win_len = win.len();

    let mut i = 0usize;
    while i < full_groups_end {
        let off = (i >> 3) * BW;
        let raw = if off + 64 <= win_len {
            unsafe { _mm512_loadu_si512(src.add(off) as *const _) }
        } else {
            unsafe { _mm512_maskz_loadu_epi8(load_mask, src.add(off) as *const i8) }
        };
        let lo = _mm512_srlv_epi32(_mm512_permutexvar_epi32(v_idx_lo, raw), v_shr);
        let merged = if crosses_u32 {
            let hi = _mm512_sllv_epi32(_mm512_permutexvar_epi32(v_idx_hi, raw), v_shl);
            _mm512_or_si512(lo, hi)
        } else {
            lo
        };
        let vals = _mm512_add_epi32(_mm512_and_si512(merged, v_mask), v_min);
        unsafe { _mm512_storeu_si512(dst.add(i) as *mut _, vals) };
        i += 16;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn unpack_and_range_mask_avx512<const BW: usize>(
    win: &[u8],
    full_groups_end: usize,
    d_lo: u32,
    d_hi: u32,
    check_lo: bool,
    check_hi: bool,
) -> u128 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let src = win.as_ptr();
    let v_lo = _mm512_set1_epi32(d_lo as i32);
    let v_hi = _mm512_set1_epi32(d_hi as i32);
    let mut lo64 = 0u64;
    let mut hi64 = 0u64;

    macro_rules! cmp16 {
        ($deltas:expr, $i:expr) => {{
            let m: u16 = if !check_lo {
                _mm512_cmple_epu32_mask($deltas, v_hi)
            } else if !check_hi {
                _mm512_cmpge_epu32_mask($deltas, v_lo)
            } else {
                let ge = _mm512_cmpge_epu32_mask($deltas, v_lo);
                _mm512_mask_cmple_epu32_mask(ge, $deltas, v_hi)
            };
            if $i < 64 {
                lo64 |= (m as u64) << $i;
            } else {
                hi64 |= (m as u64) << ($i - 64);
            }
        }};
    }

    if BW == 32 {
        let mut i = 0usize;
        while i < full_groups_end {
            let d = unsafe { _mm512_loadu_si512(src.add(i * 4) as *const _) };
            cmp16!(d, i);
            i += 16;
        }
        return (lo64 as u128) | ((hi64 as u128) << 64);
    }
    if BW == 16 {
        let mut i = 0usize;
        while i < full_groups_end {
            let v16 = unsafe { _mm256_loadu_si256(src.add(i * 2) as *const _) };
            let d = _mm512_cvtepu16_epi32(v16);
            cmp16!(d, i);
            i += 16;
        }
        return (lo64 as u128) | ((hi64 as u128) << 64);
    }
    if BW == 8 {
        let mut i = 0usize;
        while i < full_groups_end {
            let v8 = unsafe { _mm_loadu_si128(src.add(i) as *const _) };
            let d = _mm512_cvtepu8_epi32(v8);
            cmp16!(d, i);
            i += 16;
        }
        return (lo64 as u128) | ((hi64 as u128) << 64);
    }

    let mask_u32: u32 = const { if BW >= 32 { u32::MAX } else { (1u32 << BW) - 1 } };
    let load_mask: u64 = const {
        if BW >= 32 {
            u64::MAX
        } else {
            (1u64 << (2 * BW)) - 1
        }
    };
    let crosses_u32: bool = const { (32 % BW) != 0 };

    let (idx_lo_arr, idx_hi_arr, shr_arr, shl_arr) = const { make_unpack_tables::<BW, 16>(0) };
    let v_idx_lo = unsafe { _mm512_loadu_si512(idx_lo_arr.as_ptr() as *const _) };
    let v_shr = unsafe { _mm512_loadu_si512(shr_arr.as_ptr() as *const _) };
    let v_idx_hi = unsafe { _mm512_loadu_si512(idx_hi_arr.as_ptr() as *const _) };
    let v_shl = unsafe { _mm512_loadu_si512(shl_arr.as_ptr() as *const _) };
    let v_mask = _mm512_set1_epi32(mask_u32 as i32);
    let win_len = win.len();

    let mut i = 0usize;
    while i < full_groups_end {
        let off = (i >> 3) * BW;
        let raw = if off + 64 <= win_len {
            unsafe { _mm512_loadu_si512(src.add(off) as *const _) }
        } else {
            unsafe { _mm512_maskz_loadu_epi8(load_mask, src.add(off) as *const i8) }
        };
        let lo = _mm512_srlv_epi32(_mm512_permutexvar_epi32(v_idx_lo, raw), v_shr);
        let merged = if crosses_u32 {
            let hi = _mm512_sllv_epi32(_mm512_permutexvar_epi32(v_idx_hi, raw), v_shl);
            _mm512_or_si512(lo, hi)
        } else {
            lo
        };
        let d = _mm512_and_si512(merged, v_mask);
        cmp16!(d, i);
        i += 16;
    }
    (lo64 as u128) | ((hi64 as u128) << 64)
}

#[inline(always)]
fn unpack_and_range_mask_scalar<const BW: usize>(
    win: &[u8],
    start: usize,
    count: usize,
    d_lo: u32,
    d_hi: u32,
) -> u128 {
    let ptr = win.as_ptr();
    let mut lo64 = 0u64;
    let mut hi64 = 0u64;
    let mask_u32: u32 = if BW == 32 { u32::MAX } else { (1u32 << BW) - 1 };
    for idx in start..count {
        let d = if BW == 8 {
            unsafe { *ptr.add(idx) as u32 }
        } else if BW == 16 {
            unsafe { (ptr.add(idx * 2) as *const u16).read_unaligned() }.to_le() as u32
        } else if BW == 32 {
            unsafe { (ptr.add(idx * 4) as *const u32).read_unaligned() }.to_le()
        } else {
            let bit_pos = idx * BW;
            let word = unsafe { (ptr.add(bit_pos >> 3) as *const u64).read_unaligned() }.to_le();
            ((word >> (bit_pos & 7)) as u32) & mask_u32
        };
        if d >= d_lo && d <= d_hi {
            if idx < 64 {
                lo64 |= 1u64 << idx;
            } else {
                hi64 |= 1u64 << (idx - 64);
            }
        }
    }
    (lo64 as u128) | ((hi64 as u128) << 64)
}

#[inline(always)]
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")),
    allow(unused_variables)
)]
fn unpack_and_range_mask_const<const BW: usize>(
    tier: SimdTier,
    win: &[u8],
    count: usize,
    d_lo: u32,
    d_hi: u32,
    check_lo: bool,
    check_hi: bool,
) -> u128 {
    assert!((((count - 1) * BW) >> 3) + 8 <= win.len());
    let (start, mask) = match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx512Bw if count >= 16 => {
            let full = count & !15;
            (full, unsafe {
                unpack_and_range_mask_avx512::<BW>(win, full, d_lo, d_hi, check_lo, check_hi)
            })
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx2 if count >= 8 => {
            let full = count & !7;
            (full, unsafe {
                unpack_and_range_mask_avx2::<BW>(win, full, d_lo, d_hi, check_lo, check_hi)
            })
        }
        #[cfg(target_arch = "aarch64")]
        SimdTier::Neon if count >= 4 => {
            let full = count & !3;
            (full, unsafe {
                unpack_and_range_mask_neon::<BW>(win, full, d_lo, d_hi, check_lo, check_hi)
            })
        }
        _ => (0, 0),
    };
    if start == count {
        return mask;
    }
    mask | unpack_and_range_mask_scalar::<BW>(win, start, count, d_lo, d_hi)
}

/// Fused in-register bit-unpack and unsigned range mask over one 128-entry bit-packed column block.
///
/// Compares unpacked deltas directly against `(lo.saturating_sub(min_val), hi.saturating_sub(min_val))`
/// inside vector registers (AVX-512 BW, AVX2, NEON) without materializing `[u32; 128]` on the stack.
/// Bits `>= count.min(128)` are guaranteed to be `0`.
#[inline]
pub fn unpack_and_range_mask_u32_block128(
    min_val: u32,
    max_val: u32,
    win: &[u8],
    count: usize,
    lo: u32,
    hi: u32,
) -> u128 {
    unpack_and_range_mask_on(detect_simd_tier(), min_val, max_val, win, count, lo, hi)
}

/// [`unpack_and_range_mask_u32_block128`] on a given `tier`, which this CPU must support.
#[inline(always)]
fn unpack_and_range_mask_on(
    tier: SimdTier,
    min_val: u32,
    max_val: u32,
    win: &[u8],
    count: usize,
    lo: u32,
    hi: u32,
) -> u128 {
    let n = count.min(crate::format::COL_BLOCK_SIZE);
    if n == 0 || lo > hi || max_val < lo || min_val > hi {
        return 0;
    }
    let valid_mask: u128 = if n == 128 {
        u128::MAX
    } else {
        (1u128 << n) - 1
    };
    if min_val >= lo && max_val <= hi {
        return valid_mask;
    }
    if max_val <= min_val {
        return 0;
    }
    let span = max_val - min_val;
    let (bw, _) = crate::format::col_bw_mask(span);
    let d_lo = lo.saturating_sub(min_val);
    let d_hi = hi.saturating_sub(min_val);
    let check_lo = d_lo > 0;
    let check_hi = d_hi < span;
    macro_rules! dispatch_bw {
        ($($w:literal),+ $(,)?) => {
            match bw {
                $($w => unpack_and_range_mask_const::<$w>(
                    tier, win, n, d_lo, d_hi, check_lo, check_hi,
                ),)+
                _ => 0,
            }
        };
    }
    dispatch_bw!(
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32
    )
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx512f")]
unsafe fn range_mask_u32_block128_avx512(vals: &[u32; 128], lo: u32, hi: u32) -> u128 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let ptr = vals.as_ptr();
    if hi == u32::MAX {
        let v_lo = _mm512_set1_epi32(lo as i32);
        macro_rules! ge16 {
            ($off:expr) => {{
                let v = unsafe { _mm512_loadu_si512(ptr.add($off) as *const _) };
                _mm512_cmpge_epu32_mask(v, v_lo) as u64
            }};
        }
        let lo64 = ge16!(0) | (ge16!(16) << 16) | (ge16!(32) << 32) | (ge16!(48) << 48);
        let hi64 = ge16!(64) | (ge16!(80) << 16) | (ge16!(96) << 32) | (ge16!(112) << 48);
        return (lo64 as u128) | ((hi64 as u128) << 64);
    }
    if lo == 0 {
        let v_hi = _mm512_set1_epi32(hi as i32);
        macro_rules! le16 {
            ($off:expr) => {{
                let v = unsafe { _mm512_loadu_si512(ptr.add($off) as *const _) };
                _mm512_cmple_epu32_mask(v, v_hi) as u64
            }};
        }
        let lo64 = le16!(0) | (le16!(16) << 16) | (le16!(32) << 32) | (le16!(48) << 48);
        let hi64 = le16!(64) | (le16!(80) << 16) | (le16!(96) << 32) | (le16!(112) << 48);
        return (lo64 as u128) | ((hi64 as u128) << 64);
    }

    let v_lo = _mm512_set1_epi32(lo as i32);
    let v_hi = _mm512_set1_epi32(hi as i32);
    macro_rules! range16 {
        ($off:expr) => {{
            let v = unsafe { _mm512_loadu_si512(ptr.add($off) as *const _) };
            let ge = _mm512_cmpge_epu32_mask(v, v_lo);
            _mm512_mask_cmple_epu32_mask(ge, v, v_hi) as u64
        }};
    }
    let lo64 = range16!(0) | (range16!(16) << 16) | (range16!(32) << 32) | (range16!(48) << 48);
    let hi64 = range16!(64) | (range16!(80) << 16) | (range16!(96) << 32) | (range16!(112) << 48);
    (lo64 as u128) | ((hi64 as u128) << 64)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn range_mask_u32_block128_avx2(vals: &[u32; 128], lo: u32, hi: u32) -> u128 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let ptr = vals.as_ptr();
    let v_lo = _mm256_set1_epi32(lo as i32);
    let v_hi = _mm256_set1_epi32(hi as i32);

    macro_rules! mask128 {
        (|$v:ident| $ok:expr) => {{
            let mut words = [0u64; 2];
            let mut i = 0usize;
            while i < 128 {
                let $v = unsafe { _mm256_loadu_si256(ptr.add(i) as *const _) };
                let m = _mm256_movemask_ps(_mm256_castsi256_ps($ok)) as u8;
                words[i >> 6] |= (m as u64) << (i & 63);
                i += 8;
            }
            (words[0] as u128) | ((words[1] as u128) << 64)
        }};
    }

    // `max(v, lo) == v` is an unsigned `v >= lo`, and `min(v, hi) == v` an unsigned `v <= hi`.
    if hi == u32::MAX {
        return mask128!(|v| _mm256_cmpeq_epi32(_mm256_max_epu32(v, v_lo), v));
    }
    if lo == 0 {
        return mask128!(|v| _mm256_cmpeq_epi32(_mm256_min_epu32(v, v_hi), v));
    }
    mask128!(|v| _mm256_and_si256(
        _mm256_cmpeq_epi32(_mm256_max_epu32(v, v_lo), v),
        _mm256_cmpeq_epi32(_mm256_min_epu32(v, v_hi), v),
    ))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
unsafe fn range_mask_u32_block128_sse2(vals: &[u32; 128], lo: u32, hi: u32) -> u128 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    // SSE2 compares only signed values: flipping the sign bit keeps the unsigned order.
    let ptr = vals.as_ptr();
    let v_bias = _mm_set1_epi32(i32::MIN);
    let v_lo = _mm_set1_epi32((lo ^ 0x8000_0000) as i32);
    let v_hi = _mm_set1_epi32((hi ^ 0x8000_0000) as i32);

    macro_rules! mask128 {
        (|$v:ident| $bad:expr) => {{
            let bad4 = |at: usize| {
                let $v = _mm_xor_si128(unsafe { _mm_loadu_si128(ptr.add(at) as *const _) }, v_bias);
                $bad
            };
            let mut words = [0u64; 2];
            let mut i = 0usize;
            while i < 128 {
                let a = _mm_packs_epi32(bad4(i), bad4(i + 4));
                let b = _mm_packs_epi32(bad4(i + 8), bad4(i + 12));
                let ok = !(_mm_movemask_epi8(_mm_packs_epi16(a, b)) as u16);
                words[i >> 6] |= (ok as u64) << (i & 63);
                i += 16;
            }
            (words[0] as u128) | ((words[1] as u128) << 64)
        }};
    }

    if hi == u32::MAX {
        return mask128!(|v| _mm_cmpgt_epi32(v_lo, v));
    }
    if lo == 0 {
        return mask128!(|v| _mm_cmpgt_epi32(v, v_hi));
    }
    mask128!(|v| _mm_or_si128(_mm_cmpgt_epi32(v_lo, v), _mm_cmpgt_epi32(v, v_hi)))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn range_mask_u32_block128_neon(vals: &[u32; 128], lo: u32, hi: u32) -> u128 {
    use std::arch::aarch64::*;
    let ptr = vals.as_ptr();
    let v_lo = vdupq_n_u32(lo);
    let v_hi = vdupq_n_u32(hi);

    macro_rules! mask128 {
        (|$v:ident| $ok:expr) => {{
            let mut words = [0u64; 2];
            let mut i = 0usize;
            while i < 128 {
                let $v = unsafe { vld1q_u32(ptr.add(i)) };
                words[i >> 6] |= movemask_u32x4_neon($ok) << (i & 63);
                i += 4;
            }
            (words[0] as u128) | ((words[1] as u128) << 64)
        }};
    }

    if hi == u32::MAX {
        return mask128!(|v| vcgeq_u32(v, v_lo));
    }
    if lo == 0 {
        return mask128!(|v| vcleq_u32(v, v_hi));
    }
    mask128!(|v| vandq_u32(vcgeq_u32(v, v_lo), vcleq_u32(v, v_hi)))
}

#[inline]
fn range_mask_u32_block128_scalar(vals: &[u32; 128], n: usize, lo: u32, hi: u32) -> u128 {
    let mut lo64 = 0u64;
    let end_lo = n.min(64);
    for (i, &v) in vals[..end_lo].iter().enumerate() {
        if v >= lo && v <= hi {
            lo64 |= 1u64 << i;
        }
    }
    let mut hi64 = 0u64;
    if n > 64 {
        for (i, &v) in vals[64..n].iter().enumerate() {
            if v >= lo && v <= hi {
                hi64 |= 1u64 << i;
            }
        }
    }
    (lo64 as u128) | ((hi64 as u128) << 64)
}

/// Return a 128-bit mask whose bit `i` (`0 <= i < count.min(128)`) is `1` iff `lo <= vals[i] <= hi`.
/// Bits `>= count.min(128)` are guaranteed to be `0`.
#[inline]
pub fn range_mask_u32_block128(vals: &[u32; 128], count: usize, lo: u32, hi: u32) -> u128 {
    range_mask_on(detect_simd_tier(), vals, count, lo, hi)
}

/// [`range_mask_u32_block128`] on a given `tier`, which this CPU must support.
#[inline(always)]
fn range_mask_on(tier: SimdTier, vals: &[u32; 128], count: usize, lo: u32, hi: u32) -> u128 {
    let n = count.min(128);
    if n == 0 || lo > hi {
        return 0;
    }
    let valid_mask: u128 = if n == 128 {
        u128::MAX
    } else {
        (1u128 << n) - 1
    };
    if lo == 0 && hi == u32::MAX {
        return valid_mask;
    }
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx512Bw => unsafe { range_mask_u32_block128_avx512(vals, lo, hi) & valid_mask },
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx2 => unsafe { range_mask_u32_block128_avx2(vals, lo, hi) & valid_mask },
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Sse2 => unsafe { range_mask_u32_block128_sse2(vals, lo, hi) & valid_mask },
        #[cfg(target_arch = "aarch64")]
        SimdTier::Neon => unsafe { range_mask_u32_block128_neon(vals, lo, hi) & valid_mask },
        _ => range_mask_u32_block128_scalar(vals, n, lo, hi),
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    /// Bytes that end exactly at an unreadable page, so reading even one byte past them crashes.
    #[cfg(unix)]
    pub(crate) struct GuardedBytes {
        map: *mut libc::c_void,
        page: usize,
        len: usize,
    }

    #[cfg(unix)]
    impl GuardedBytes {
        pub(crate) fn new(bytes: &[u8]) -> Self {
            let len = bytes.len();
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                assert!(len <= page);
                let map = libc::mmap(
                    std::ptr::null_mut(),
                    2 * page,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                assert_ne!(map, libc::MAP_FAILED);
                assert_eq!(libc::mprotect(map.add(page), page, libc::PROT_NONE), 0);
                let dst = (map as *mut u8).add(page - len);
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len);
                Self { map, page, len }
            }
        }

        pub(crate) fn get(&self) -> &[u8] {
            unsafe {
                std::slice::from_raw_parts(
                    (self.map as *const u8).add(self.page - self.len),
                    self.len,
                )
            }
        }
    }

    #[cfg(unix)]
    impl Drop for GuardedBytes {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.map, 2 * self.page) };
        }
    }

    #[cfg(not(unix))]
    pub(crate) struct GuardedBytes(Box<[u8]>);

    #[cfg(not(unix))]
    impl GuardedBytes {
        pub(crate) fn new(bytes: &[u8]) -> Self {
            Self(bytes.into())
        }

        pub(crate) fn get(&self) -> &[u8] {
            &self.0
        }
    }

    pub(crate) fn next_u32(rng: &mut u64) -> u32 {
        *rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*rng >> 32) as u32
    }

    /// `count` deltas that need exactly `bw` bits, and their packed form in the shortest buffer the
    /// kernels accept.
    pub(crate) fn packed_deltas(
        bw: usize,
        count: usize,
        rng: &mut u64,
    ) -> (Vec<u32>, GuardedBytes) {
        let max = ((1u64 << bw) - 1) as u32;
        let mut deltas: Vec<u32> = (0..count).map(|_| next_u32(rng) & max).collect();
        deltas[0] = 0;
        deltas[count - 1] = max;
        let mut win = vec![0u8; (((count - 1) * bw) >> 3) + 8];
        for (i, &d) in deltas.iter().enumerate() {
            let bit = i * bw;
            let at = bit >> 3;
            let word = u64::from_le_bytes(win[at..at + 8].try_into().unwrap());
            let word = word | ((d as u64) << (bit & 7));
            win[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        (deltas, GuardedBytes::new(&win))
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::{GuardedBytes, next_u32, packed_deltas};
    use super::*;

    #[test]
    fn fused_range_mask_matches_on_every_tier_width_count_and_bound() {
        let tiers: Vec<SimdTier> = SimdTier::supported().collect();
        let mut rng = 0x517C_C1B7_2722_0A95u64;
        for bw in 1usize..=32 {
            let span = ((1u64 << bw) - 1) as u32;
            for count in 1usize..=128 {
                let (deltas, win) = packed_deltas(bw, count, &mut rng);
                // The lowest base, one straddling the sign bit, and the highest that fits.
                for min_val in [0, 0x8000_0000u32.saturating_sub(span / 2), u32::MAX - span] {
                    let Some(max_val) = min_val.checked_add(span) else {
                        continue;
                    };
                    let q = min_val + span / 3;
                    let bounds = [
                        0,
                        1,
                        i32::MAX as u32,
                        0x8000_0000,
                        u32::MAX - 1,
                        u32::MAX,
                        min_val,
                        q,
                        max_val,
                    ];
                    for lo in bounds {
                        for hi in bounds {
                            let mut want = 0u128;
                            for (i, &d) in deltas.iter().enumerate() {
                                want |= u128::from((lo..=hi).contains(&(min_val + d))) << i;
                            }
                            for &tier in &tiers {
                                let got = unpack_and_range_mask_on(
                                    tier,
                                    min_val,
                                    max_val,
                                    win.get(),
                                    count,
                                    lo,
                                    hi,
                                );
                                assert_eq!(
                                    got, want,
                                    "{tier:?} bw={bw} count={count} min={min_val:#x} lo={lo:#x} hi={hi:#x}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// The NEON kernels cannot run on x86, but their shuffle and shift tables can be checked here.
    #[test]
    fn neon_unpack_tables_extract_every_width_at_both_bit_phases() {
        fn check<const BW: usize>(rng: &mut u64) {
            for phase in [0usize, 4] {
                if (BW % 2 == 0 && phase == 4) || phase + 4 * BW > 128 {
                    continue;
                }
                let bytes: [u8; 16] = std::array::from_fn(|_| next_u32(rng) as u8);
                let raw = u128::from_le_bytes(bytes);
                let (lo, hi, shr, shl) = make_unpack_tables::<BW, 4>(phase);
                let (lo, hi, shr) = (word_shuffle_bytes(lo), word_shuffle_bytes(hi), negated(shr));
                let mask = ((1u64 << BW) - 1) as u32;
                for k in 0..4 {
                    let word = |t: &[u8; 16]| {
                        u32::from_le_bytes(std::array::from_fn(|b| bytes[t[k * 4 + b] as usize]))
                    };
                    let low = word(&lo) >> -shr[k];
                    let high = word(&hi).checked_shl(shl[k] as u32).unwrap_or(0);
                    let want = (raw >> (phase + k * BW)) as u32 & mask;
                    assert_eq!((low | high) & mask, want, "bw={BW} phase={phase} lane={k}");
                }
            }
        }
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        macro_rules! all {
            ($($w:literal)+) => { $(check::<$w>(&mut rng);)+ };
        }
        for _ in 0..16 {
            all!(1 2 3 4 5 6 7 9 10 11 12 13 14 15 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        }
    }

    #[test]
    fn casefold_find_matches_a_naive_search_on_every_tier() {
        let naive = |hay: &[u8], needle: &[u8]| {
            hay.windows(needle.len())
                .position(|w| w.eq_ignore_ascii_case(needle))
        };
        // Bytes that differ only in bit 0x20 (`@`/backtick, `[`/`{`) must not count as case variants.
        let alphabet = b"abAB@`[{_.\xC3\xE3";
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        for hay_len in 2usize..=100 {
            for needle_len in [2usize, 3, 5, 12] {
                if needle_len > hay_len {
                    continue;
                }
                for round in 0..24 {
                    let hay: Vec<u8> = (0..hay_len)
                        .map(|_| alphabet[next_u32(&mut rng) as usize % alphabet.len()])
                        .collect();
                    let hay = GuardedBytes::new(&hay);
                    // Half the needles are cut from the text, so both outcomes are covered.
                    let at = next_u32(&mut rng) as usize % (hay_len - needle_len + 1);
                    let text: String = if round % 2 == 0 {
                        hay.get()[at..at + needle_len]
                            .iter()
                            .map(|&b| if b.is_ascii() { b as char } else { 'b' })
                            .collect()
                    } else {
                        (0..needle_len)
                            .map(|_| alphabet[next_u32(&mut rng) as usize % 10] as char)
                            .collect()
                    };
                    let mut needle = CaseFoldNeedle::new(&text);
                    let want = naive(hay.get(), text.as_bytes());
                    for tier in SimdTier::supported() {
                        needle.tier = tier;
                        assert_eq!(needle.find(hay.get()), want, "{tier:?} {text:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn swar_comparisons_match_the_bytewise_definition() {
        let bytewise = |a: &[u8], b: &[u8]| {
            a.iter()
                .map(u8::to_ascii_lowercase)
                .cmp(b.iter().map(u8::to_ascii_lowercase))
        };
        for x in 0..=255u8 {
            let mut word = [b'Q'; 8];
            word[(x & 7) as usize] = x;
            let want = word.map(|b| b.to_ascii_lowercase());
            assert_eq!(swar_lower(u64::from_le_bytes(word)).to_le_bytes(), want);
        }
        let mut rng = 0xA076_1D64_78BD_642Fu64;
        for len in 0usize..=40 {
            for _ in 0..64 {
                let a: Vec<u8> = (0..len).map(|_| next_u32(&mut rng) as u8).collect();
                let mut b: Vec<u8> = a
                    .iter()
                    .map(|c| {
                        if next_u32(&mut rng) & 1 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            *c
                        }
                    })
                    .collect();
                assert!(eq_ascii_casefold(&a, &b));
                assert_eq!(cmp_ascii_ci(&a, &b), std::cmp::Ordering::Equal);
                if len > 0 {
                    b[next_u32(&mut rng) as usize % len] = next_u32(&mut rng) as u8;
                    b.truncate(len - (next_u32(&mut rng) as usize % 2));
                }
                assert_eq!(eq_ascii_casefold(&a, &b), a.eq_ignore_ascii_case(&b));
                assert_eq!(cmp_ascii_ci(&a, &b), bytewise(&a, &b));
                assert_eq!(cmp_ascii_ci(&b, &a), bytewise(&b, &a));
            }
        }
    }

    #[test]
    fn casefold_needle_matches_across_lengths() {
        let needle = CaseFoldNeedle::new("ZenGrep_16");
        assert_eq!(needle.find(b"my_zengrep_16.tar.gz"), Some(3));
        assert_eq!(needle.find(b"MY_ZENGREP_16_RELEASE"), Some(3));
        assert_eq!(needle.find(b"no_match_here"), None);

        let mut long = vec![b'a'; 200];
        long.extend_from_slice(b"Prefix_zEnGrEp_16_Suffix");
        assert_eq!(needle.find(&long), Some(207));
    }

    #[test]
    fn single_byte_and_empty() {
        assert_eq!(CaseFoldNeedle::new("").find(b"abc"), Some(0));
        assert_eq!(CaseFoldNeedle::new("Z").find(b"abz"), Some(2));
        assert_eq!(CaseFoldNeedle::new("z").find(b"abZ"), Some(2));
        assert_eq!(CaseFoldNeedle::new("z").find(b"abc"), None);
    }

    #[test]
    fn range_mask_u32_block128_exhaustive_parity() {
        let boundary_vals: [u32; 10] = [
            0,
            1,
            2,
            42,
            0x7FFF_FFFE,
            0x7FFF_FFFF,
            0x8000_0000,
            0x8000_0001,
            u32::MAX - 1,
            u32::MAX,
        ];
        let mut vals = [0u32; 128];
        let mut rng = 0x517C_C1B7_2722_0A95u64;
        for (i, slot) in vals.iter_mut().enumerate() {
            if i < boundary_vals.len() {
                *slot = boundary_vals[i];
            } else if i % 7 == 0 {
                *slot = boundary_vals[i % boundary_vals.len()];
            } else {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *slot = (rng >> 32) as u32;
            }
        }

        let ranges: &[(u32, u32)] = &[
            (0, 0),
            (0, 1),
            (1, u32::MAX),
            (0, u32::MAX),
            (u32::MAX, u32::MAX),
            (0x7FFF_FFFF, 0x8000_0000),
            (0x8000_0000, u32::MAX),
            (0, 0x7FFF_FFFF),
            (10, 5), // inverted lo > hi
            (42, 42),
            (100, 0x9000_0000),
            (0x7FFF_FFFE, 0x8000_0001),
            (u32::MAX - 1, u32::MAX),
            (1, u32::MAX - 1),
        ];
        let counts = [0usize, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 200];

        for &count in &counts {
            let n = count.min(128);
            for &(lo, hi) in ranges {
                let want = if n == 0 || lo > hi {
                    0
                } else {
                    range_mask_u32_block128_scalar(&vals, n, lo, hi)
                };
                for tier in SimdTier::supported() {
                    assert_eq!(
                        range_mask_on(tier, &vals, count, lo, hi),
                        want,
                        "{tier:?} count={count} lo={lo:#x} hi={hi:#x}"
                    );
                }
            }
        }
    }
}
