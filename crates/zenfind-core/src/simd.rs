//! Hardware-tiered ASCII case-folded SIMD substring and multi-needle matching.
//!
//! Inspired by ZenGrep's `simd_accel` engine:
//! - Runtime-detects AVX-512 BW (64 B/iter), AVX2 (32 B/iter), ARM64 NEON (16 B/iter), or Scalar.
//! - Uses rare-pair anchor bytes (`pos_a`, `pos_b`) with branchless `| 0x20` ASCII case folding
//!   inside vector registers so filename and path searches never allocate lowercased copies.

use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimdTier {
    Avx512Bw,
    Avx2,
    Neon,
    Scalar,
}

impl SimdTier {
    pub fn name(self) -> &'static str {
        match self {
            Self::Avx512Bw => "AVX-512 BW",
            Self::Avx2 => "AVX2",
            Self::Neon => "ARM64 NEON",
            Self::Scalar => "Scalar",
        }
    }
}

pub fn detect_simd_tier() -> SimdTier {
    static TIER: OnceLock<SimdTier> = OnceLock::new();
    *TIER.get_or_init(|| {
        if let Ok(override_str) = std::env::var("ZENFIND_SIMD_TIER") {
            match override_str.to_ascii_lowercase().as_str() {
                "scalar" => return SimdTier::Scalar,
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                "avx2" if std::arch::is_x86_feature_detected!("avx2") => return SimdTier::Avx2,
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                "avx512" | "avx512bw"
                    if std::arch::is_x86_feature_detected!("avx512f")
                        && std::arch::is_x86_feature_detected!("avx512bw") =>
                {
                    return SimdTier::Avx512Bw;
                }
                _ => {}
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
            {
                return SimdTier::Avx512Bw;
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return SimdTier::Avx2;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            return SimdTier::Neon;
        }
        SimdTier::Scalar
    })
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

#[inline(always)]
pub fn eq_ascii_casefold(a: &[u8], b_lower: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b_lower)
}

#[inline]
pub fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    for (&ca, &cb) in a.iter().zip(b.iter()) {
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
    pub lower: Vec<u8>,
    anchor_a: usize,
    anchor_b: usize,
    mask_a: u8,
    target_a: u8,
    mask_b: u8,
    target_b: u8,
    tier: SimdTier,
}

impl CaseFoldNeedle {
    pub fn new(raw: &str) -> Self {
        let lower: Vec<u8> = raw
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
            return find_single_byte_casefold(haystack, self.mask_a, self.target_a, self.tier);
        }
        let max_start = haystack.len() - nlen;
        let limit = max_start + 1;
        match self.tier {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            SimdTier::Avx512Bw if limit >= 4 => unsafe { self.find_avx512(haystack) },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            SimdTier::Avx512Bw | SimdTier::Avx2 if limit >= 32 => unsafe {
                self.find_avx2(haystack)
            },
            #[cfg(target_arch = "aarch64")]
            SimdTier::Neon if limit >= 16 => unsafe { self.find_neon(haystack) },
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
            if vmaxvq_u8(both) != 0 {
                let mut lanes = [0u8; 16];
                unsafe { vst1q_u8(lanes.as_mut_ptr(), both) };
                for (k, &lane) in lanes.iter().enumerate() {
                    if lane != 0 && self.verify_at(haystack, i + k) {
                        return Some(i + k);
                    }
                }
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
fn find_single_byte_casefold(
    haystack: &[u8],
    mask: u8,
    target: u8,
    _tier: SimdTier,
) -> Option<usize> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
