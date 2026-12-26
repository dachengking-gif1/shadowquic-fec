//! GF(256) arithmetic with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1).
//!
//! Uses compact 4-bit nibble multiplication tables (8 KiB total) so inner loops
//! stay resident in L1 cache on small ARM64 routers.

use std::sync::OnceLock;

const POLY: u16 = 0x11d;

struct Tables {
    mul_lo: [[u8; 16]; 256],
    mul_hi: [[u8; 16]; 256],
    inv: [u8; 256],
}

fn mul_slow(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= (POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    p
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut mul_lo = [[0u8; 16]; 256];
        let mut mul_hi = [[0u8; 16]; 256];
        let mut inv = [0u8; 256];

        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for i in 0..255usize {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= POLY;
            }
        }
        inv[0] = 0;
        for a in 1..=255usize {
            inv[a] = exp[255 - log[a] as usize];
        }

        for a in 0..=255usize {
            for nibble in 0..16usize {
                mul_lo[a][nibble] = mul_slow(a as u8, nibble as u8);
                mul_hi[a][nibble] = mul_slow(a as u8, (nibble << 4) as u8);
            }
        }

        Tables {
            mul_lo,
            mul_hi,
            inv,
        }
    })
}

/// Multiply two elements in GF(256).
#[inline]
pub(super) fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.mul_lo[a as usize][(b & 0x0f) as usize] ^ t.mul_hi[a as usize][(b >> 4) as usize]
}

/// Multiplicative inverse in GF(256). Panics if `a == 0`.
#[inline]
pub(super) fn inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0, "cannot invert zero in GF(256)");
    tables().inv[a as usize]
}

/// Compute `dst[i] ^= coeff * src[i]` for `i in 0..src.len()`.
#[inline]
pub(super) fn mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert!(dst.len() >= src.len());
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let t = tables();
    let lo = &t.mul_lo[coeff as usize];
    let hi = &t.mul_hi[coeff as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= lo[(s & 0x0f) as usize] ^ hi[(s >> 4) as usize];
    }
}

/// Compute `dst[i] *= coeff` in place.
#[inline]
pub(super) fn scale_slice(dst: &mut [u8], coeff: u8) {
    if coeff == 1 {
        return;
    }
    if coeff == 0 {
        dst.fill(0);
        return;
    }
    let t = tables();
    let lo = &t.mul_lo[coeff as usize];
    let hi = &t.mul_hi[coeff as usize];
    for d in dst.iter_mut() {
        let s = *d;
        *d = lo[(s & 0x0f) as usize] ^ hi[(s >> 4) as usize];
    }
}

/// Deterministic Cauchy matrix coefficient `1 / (x_seed XOR y_id)` over GF(256).
///
/// Row indices `x = 0x80 | (seed & 0x7f)` and column indices `y = id & 0x7f` are
/// strictly disjoint, guaranteeing that `x ^ y != 0` and that any square submatrix
/// over up to 128 distinct seeds and 128 consecutive source IDs is invertible.
#[inline]
pub(super) fn coeff(seed: u16, source_id: u64) -> u8 {
    let x = 0x80u8 | ((seed & 0x7f) as u8);
    let y = (source_id & 0x7f) as u8;
    inv(x ^ y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_identities_hold_for_all_elements() {
        for a in 1u8..=255 {
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
            assert_eq!(mul(a, inv(a)), 1, "inv failed for {a}");
            assert_eq!(mul(inv(a), a), 1);
        }
        for a in (0u8..=255).step_by(17) {
            for b in (0u8..=255).step_by(19) {
                for c in (0u8..=255).step_by(23) {
                    assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
                    assert_eq!(mul(a, b), mul(b, a));
                }
            }
        }
    }

    #[test]
    fn slice_ops_match_scalar_reference() {
        let src: Vec<u8> = (0u8..137).collect();
        for &c in &[0u8, 1, 2, 0x53, 0xca, 0xff] {
            let mut dst: Vec<u8> = (0u8..137).map(|i| i.wrapping_mul(3)).collect();
            let mut expected = dst.clone();
            for (d, &s) in expected.iter_mut().zip(src.iter()) {
                *d ^= mul_slow(s, c);
            }
            mul_add_slice(&mut dst, &src, c);
            assert_eq!(dst, expected);

            let mut scaled = src.clone();
            let expected_scaled: Vec<u8> = src.iter().map(|&s| mul_slow(s, c)).collect();
            scale_slice(&mut scaled, c);
            assert_eq!(scaled, expected_scaled);
        }
    }

    #[test]
    fn cauchy_3x3_submatrix_is_invertible() {
        let seeds = [0u16, 1, 2];
        let ids = [5u64, 7, 11];
        let mut m = [[0u8; 3]; 3];
        for (r, &s) in seeds.iter().enumerate() {
            for (c, &id) in ids.iter().enumerate() {
                m[r][c] = coeff(s, id);
            }
        }
        // Determinant over GF(256)
        let det = mul(m[0][0], mul(m[1][1], m[2][2]) ^ mul(m[1][2], m[2][1]))
            ^ mul(m[0][1], mul(m[1][0], m[2][2]) ^ mul(m[1][2], m[2][0]))
            ^ mul(m[0][2], mul(m[1][0], m[2][1]) ^ mul(m[1][1], m[2][0]));
        assert_ne!(det, 0);
    }
}
