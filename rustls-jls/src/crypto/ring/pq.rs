use alloc::boxed::Box;
use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::kx::X25519;
use super::ring_like::rand::{SecureRandom, SystemRandom};
use crate::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use crate::error::{Error, PeerMisbehaved};
use crate::ffdhe_groups::FfdheGroup;
use crate::msgs::enums::NamedGroup;
use crate::rand::GetRandomFailed;
use crate::ProtocolVersion;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const Q: u32 = 3329;
const N: usize = 256;
const K: usize = 3;
const EK_LEN: usize = 384 * K + 32; // 1184
const CT_LEN: usize = 32 * (10 * K + 4); // 1088
const X25519_LEN: usize = 32;

/// Hybrid [X25519MLKEM768] key exchange backed by *ring* X25519 and pure-Rust FIPS 203 ML-KEM-768.
///
/// [X25519MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
pub static X25519MLKEM768: &dyn SupportedKxGroup = &HybridX25519MlKem768;

#[derive(Debug)]
struct HybridX25519MlKem768;

impl SupportedKxGroup for HybridX25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let pq = MlKem768::keygen()?;

        let mut combined_pub_key = Vec::with_capacity(EK_LEN + X25519_LEN);
        combined_pub_key.extend_from_slice(&pq.ek);
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveHybridX25519MlKem768 {
            classical,
            pq: Box::new(pq),
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != EK_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_share, classical_share) = client_share.split_at(EK_LEN);

        let cl = X25519.start_and_complete(classical_share)?;
        let (pq_ct, mut pq_ss) = MlKem768::encaps(pq_share)?;

        let mut pub_key = Vec::with_capacity(CT_LEN + X25519_LEN);
        pub_key.extend_from_slice(&pq_ct);
        pub_key.extend_from_slice(&cl.pub_key);

        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(&pq_ss);
        secret.extend_from_slice(cl.secret.secret_bytes());
        pq_ss.zeroize();

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybridX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    pq: Box<MlKem768DecapsKey>,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybridX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != CT_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ct, classical_share) = peer_pub_key.split_at(CT_LEN);

        let cl = self.classical.complete(classical_share)?;
        let mut pq_ss = self.pq.decaps(pq_ct)?;

        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(&pq_ss);
        secret.extend_from_slice(cl.secret_bytes());
        pq_ss.zeroize();

        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

// --- Pure-Rust FIPS 203 ML-KEM-768 ---

type Poly = [u16; N];

struct MlKem768DecapsKey {
    s_hat: [Poly; K],
    ek: [u8; EK_LEN],
    h_ek: [u8; 32],
    z: [u8; 32],
}

impl Drop for MlKem768DecapsKey {
    fn drop(&mut self) {
        for poly in &mut self.s_hat {
            poly.zeroize();
        }
        self.z.zeroize();
    }
}

struct MlKem768;

impl MlKem768 {
    fn keygen() -> Result<MlKem768DecapsKey, Error> {
        let rng = SystemRandom::new();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill(&mut d).map_err(|_| GetRandomFailed)?;
        rng.fill(&mut z).map_err(|_| GetRandomFailed)?;
        let dk = Self::keygen_internal(&d, &z);
        d.zeroize();
        z.zeroize();
        Ok(dk)
    }

    pub(crate) fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> MlKem768DecapsKey {
        let mut g_in = [0u8; 33];
        g_in[..32].copy_from_slice(d);
        g_in[32] = K as u8;
        let g_out = sha3_512(&g_in);
        g_in.zeroize();

        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&g_out[..32]);
        sigma.copy_from_slice(&g_out[32..]);

        let mut a_hat = [[[0u16; N]; K]; K];
        for (i, row) in a_hat.iter_mut().enumerate() {
            for (j, entry) in row.iter_mut().enumerate() {
                *entry = sample_ntt(&rho, j as u8, i as u8);
            }
        }

        let mut s_hat = [[0u16; N]; K];
        let mut e_hat = [[0u16; N]; K];
        for (idx, poly) in s_hat.iter_mut().enumerate() {
            *poly = sample_cbd2(&prf_eta2(&sigma, idx as u8));
            ntt(poly);
        }
        for (idx, poly) in e_hat.iter_mut().enumerate() {
            *poly = sample_cbd2(&prf_eta2(&sigma, (K + idx) as u8));
            ntt(poly);
        }
        sigma.zeroize();

        let mut ek = [0u8; EK_LEN];
        for i in 0..K {
            let mut t_i = e_hat[i];
            for j in 0..K {
                let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
                poly_add_assign(&mut t_i, &prod);
            }
            byte_encode_12(&t_i, &mut ek[i * 384..(i + 1) * 384]);
        }
        ek[384 * K..].copy_from_slice(&rho);
        e_hat.zeroize();

        let h_ek = sha3_256(&ek);
        MlKem768DecapsKey {
            s_hat,
            ek,
            h_ek,
            z: *z,
        }
    }

    fn encaps(ek: &[u8]) -> Result<([u8; CT_LEN], [u8; 32]), Error> {
        if ek.len() != EK_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let ek_arr: &[u8; EK_LEN] = ek.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let rng = SystemRandom::new();
        let mut m = [0u8; 32];
        rng.fill(&mut m).map_err(|_| GetRandomFailed)?;
        let res = Self::encaps_internal(ek_arr, &m);
        m.zeroize();
        res
    }

    pub(crate) fn encaps_internal(
        ek: &[u8; EK_LEN],
        m: &[u8; 32],
    ) -> Result<([u8; CT_LEN], [u8; 32]), Error> {
        let t_hat = decode_and_check_ek(ek)?;
        let h_ek = sha3_256(ek);

        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(m);
        g_in[32..].copy_from_slice(&h_ek);
        let kr = sha3_512(&g_in);
        g_in.zeroize();

        let mut shared_key = [0u8; 32];
        let mut r = [0u8; 32];
        shared_key.copy_from_slice(&kr[..32]);
        r.copy_from_slice(&kr[32..]);

        let ct = kpke_encrypt(&t_hat, &ek[384 * K..], m, &r);
        r.zeroize();
        Ok((ct, shared_key))
    }
}

impl MlKem768DecapsKey {
    pub(crate) fn decaps(&self, ct: &[u8]) -> Result<[u8; 32], Error> {
        let ct: &[u8; CT_LEN] = ct.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let t_hat = decode_and_check_ek(&self.ek)?;

        let mut m_prime = kpke_decrypt(&self.s_hat, ct);

        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(&m_prime);
        g_in[32..].copy_from_slice(&self.h_ek);
        let kr = sha3_512(&g_in);
        g_in.zeroize();

        let mut k_prime = [0u8; 32];
        let mut r_prime = [0u8; 32];
        k_prime.copy_from_slice(&kr[..32]);
        r_prime.copy_from_slice(&kr[32..]);

        let k_bar = shake256_j(&self.z, ct);
        let ct_prime = kpke_encrypt(&t_hat, &self.ek[384 * K..], &m_prime, &r_prime);
        m_prime.zeroize();
        r_prime.zeroize();

        let valid: Choice = ct.ct_eq(&ct_prime);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::conditional_select(&k_bar[i], &k_prime[i], valid);
        }
        k_prime.zeroize();
        Ok(out)
    }
}

fn decode_and_check_ek(ek: &[u8; EK_LEN]) -> Result<[Poly; K], Error> {
    let mut t_hat = [[0u16; N]; K];
    let mut reencoded = [0u8; 384];
    let mut ok = Choice::from(1u8);
    for i in 0..K {
        let chunk = &ek[i * 384..(i + 1) * 384];
        t_hat[i] = byte_decode_12(chunk);
        byte_encode_12(&t_hat[i], &mut reencoded);
        ok &= chunk.ct_eq(&reencoded);
    }
    if bool::from(ok) {
        Ok(t_hat)
    } else {
        Err(INVALID_KEY_SHARE)
    }
}

fn kpke_encrypt(t_hat: &[Poly; K], rho: &[u8], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_LEN] {
    let mut a_hat = [[[0u16; N]; K]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, entry) in row.iter_mut().enumerate() {
            *entry = sample_ntt(rho, j as u8, i as u8);
        }
    }

    let mut y_hat = [[0u16; N]; K];
    let mut e1 = [[0u16; N]; K];
    for (idx, poly) in y_hat.iter_mut().enumerate() {
        *poly = sample_cbd2(&prf_eta2(r, idx as u8));
        ntt(poly);
    }
    for (idx, poly) in e1.iter_mut().enumerate() {
        *poly = sample_cbd2(&prf_eta2(r, (K + idx) as u8));
    }
    let e2 = sample_cbd2(&prf_eta2(r, (2 * K) as u8));

    let mut ct = [0u8; CT_LEN];
    for j in 0..K {
        let mut u_j = [0u16; N];
        for i in 0..K {
            let prod = multiply_ntts(&a_hat[i][j], &y_hat[i]);
            poly_add_assign(&mut u_j, &prod);
        }
        inv_ntt(&mut u_j);
        poly_add_assign(&mut u_j, &e1[j]);
        encode_compressed_10(&u_j, &mut ct[j * 320..(j + 1) * 320]);
    }

    let mut v = [0u16; N];
    for j in 0..K {
        let prod = multiply_ntts(&t_hat[j], &y_hat[j]);
        poly_add_assign(&mut v, &prod);
    }
    inv_ntt(&mut v);
    poly_add_assign(&mut v, &e2);
    let mu = decode_msg(m);
    poly_add_assign(&mut v, &mu);
    encode_compressed_4(&v, &mut ct[960..1088]);

    y_hat.zeroize();
    e1.zeroize();
    ct
}

fn kpke_decrypt(s_hat: &[Poly; K], ct: &[u8; CT_LEN]) -> [u8; 32] {
    let mut u_hat = [[0u16; N]; K];
    for j in 0..K {
        u_hat[j] = decode_decompressed_10(&ct[j * 320..(j + 1) * 320]);
        ntt(&mut u_hat[j]);
    }
    let v = decode_decompressed_4(&ct[960..1088]);

    let mut s_dot_u = [0u16; N];
    for j in 0..K {
        let prod = multiply_ntts(&s_hat[j], &u_hat[j]);
        poly_add_assign(&mut s_dot_u, &prod);
    }
    inv_ntt(&mut s_dot_u);

    let mut w = [0u16; N];
    for i in 0..N {
        w[i] = ((v[i] as u32 + Q - s_dot_u[i] as u32) % Q) as u16;
    }
    let out = encode_msg(&w);
    w.zeroize();
    out
}

const fn bitrev7(mut x: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn mod_pow_17(mut exp: u8) -> u16 {
    let mut acc = 1u32;
    while exp > 0 {
        acc = (acc * 17) % Q;
        exp -= 1;
    }
    acc as u16
}

const ZETAS: [u16; 128] = {
    let mut arr = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        arr[i] = mod_pow_17(bitrev7(i as u8));
        i += 1;
    }
    arr
};

const GAMMAS: [u16; 128] = {
    let mut arr = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        arr[i] = mod_pow_17(2 * bitrev7(i as u8) + 1);
        i += 1;
    }
    arr
};

#[inline]
fn barrett_mod_q(x: u32) -> u16 {
    let q_quot = (((x as u64) * 20_642_679) >> 36) as u32;
    (x - q_quot * Q) as u16
}

fn ntt(f: &mut Poly) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k] as u32;
            k += 1;
            for j in start..(start + len) {
                let t = barrett_mod_q(zeta * (f[j + len] as u32)) as u32;
                f[j + len] = barrett_mod_q(f[j] as u32 + Q - t);
                f[j] = barrett_mod_q(f[j] as u32 + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

fn inv_ntt(f: &mut Poly) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k] as u32;
            k = k.wrapping_sub(1);
            for j in start..(start + len) {
                let t = f[j] as u32;
                f[j] = barrett_mod_q(t + f[j + len] as u32);
                let diff = f[j + len] as u32 + Q - t;
                f[j + len] = barrett_mod_q(zeta * diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = barrett_mod_q((*coeff as u32) * 3303);
    }
}

fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        let a0 = f[2 * i] as u32;
        let a1 = f[2 * i + 1] as u32;
        let b0 = g[2 * i] as u32;
        let b1 = g[2 * i + 1] as u32;
        let gamma = GAMMAS[i] as u32;
        let a1b1 = barrett_mod_q(a1 * b1) as u32;
        h[2 * i] = barrett_mod_q(a0 * b0 + a1b1 * gamma);
        h[2 * i + 1] = barrett_mod_q(a0 * b1 + a1 * b0);
    }
    h
}

fn poly_add_assign(dst: &mut Poly, src: &Poly) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = barrett_mod_q(*d as u32 + *s as u32);
    }
}

fn sample_cbd2(bytes: &[u8; 128]) -> Poly {
    let mut f = [0u16; N];
    for i in 0..32 {
        let t = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
        let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
        for j in 0..8 {
            let a = (d >> (4 * j)) & 0x3;
            let b = (d >> (4 * j + 2)) & 0x3;
            f[8 * i + j] = barrett_mod_q(a + Q - b);
        }
    }
    f
}

fn byte_encode_12(f: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let a = f[2 * i];
        let b = f[2 * i + 1];
        out[3 * i] = a as u8;
        out[3 * i + 1] = ((a >> 8) as u8) | ((b as u8) << 4);
        out[3 * i + 2] = (b >> 4) as u8;
    }
}

fn byte_decode_12(bytes: &[u8]) -> Poly {
    let mut f = [0u16; N];
    for i in 0..128 {
        let d0 = bytes[3 * i] as u16;
        let d1 = bytes[3 * i + 1] as u16;
        let d2 = bytes[3 * i + 2] as u16;
        f[2 * i] = (d0 | ((d1 & 0x0f) << 8)) % (Q as u16);
        f[2 * i + 1] = ((d1 >> 4) | (d2 << 4)) % (Q as u16);
    }
    f
}

#[inline]
fn compress_coeff<const D: u32>(x: u16) -> u16 {
    let num = ((x as u64) << D) + (Q as u64 / 2);
    let quot = (num * 20_642_679) >> 36;
    (quot as u16) & ((1u16 << D) - 1)
}

#[inline]
fn decompress_coeff<const D: u32>(y: u16) -> u16 {
    (((y as u32) * Q + (1u32 << (D - 1))) >> D) as u16
}

fn encode_compressed_10(f: &Poly, out: &mut [u8]) {
    for i in 0..64 {
        let c0 = compress_coeff::<10>(f[4 * i]) as u64;
        let c1 = compress_coeff::<10>(f[4 * i + 1]) as u64;
        let c2 = compress_coeff::<10>(f[4 * i + 2]) as u64;
        let c3 = compress_coeff::<10>(f[4 * i + 3]) as u64;
        let packed = c0 | (c1 << 10) | (c2 << 20) | (c3 << 30);
        out[5 * i] = packed as u8;
        out[5 * i + 1] = (packed >> 8) as u8;
        out[5 * i + 2] = (packed >> 16) as u8;
        out[5 * i + 3] = (packed >> 24) as u8;
        out[5 * i + 4] = (packed >> 32) as u8;
    }
}

fn decode_decompressed_10(bytes: &[u8]) -> Poly {
    let mut f = [0u16; N];
    for i in 0..64 {
        let packed = (bytes[5 * i] as u64)
            | ((bytes[5 * i + 1] as u64) << 8)
            | ((bytes[5 * i + 2] as u64) << 16)
            | ((bytes[5 * i + 3] as u64) << 24)
            | ((bytes[5 * i + 4] as u64) << 32);
        f[4 * i] = decompress_coeff::<10>((packed & 0x3ff) as u16);
        f[4 * i + 1] = decompress_coeff::<10>(((packed >> 10) & 0x3ff) as u16);
        f[4 * i + 2] = decompress_coeff::<10>(((packed >> 20) & 0x3ff) as u16);
        f[4 * i + 3] = decompress_coeff::<10>(((packed >> 30) & 0x3ff) as u16);
    }
    f
}

fn encode_compressed_4(f: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let c0 = compress_coeff::<4>(f[2 * i]) as u8;
        let c1 = compress_coeff::<4>(f[2 * i + 1]) as u8;
        out[i] = c0 | (c1 << 4);
    }
}

fn decode_decompressed_4(bytes: &[u8]) -> Poly {
    let mut f = [0u16; N];
    for i in 0..128 {
        f[2 * i] = decompress_coeff::<4>((bytes[i] & 0x0f) as u16);
        f[2 * i + 1] = decompress_coeff::<4>((bytes[i] >> 4) as u16);
    }
    f
}

fn decode_msg(m: &[u8; 32]) -> Poly {
    let mut f = [0u16; N];
    for i in 0..32 {
        for j in 0..8 {
            let bit = ((m[i] >> j) & 1) as u16;
            // Constant-time mask: 0 -> 0, 1 -> ceil(3329 / 2) = 1665
            let mask = 0u16.wrapping_sub(bit);
            f[8 * i + j] = mask & 1665;
        }
    }
    f
}

fn encode_msg(f: &Poly) -> [u8; 32] {
    let mut m = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for j in 0..8 {
            let bit = compress_coeff::<1>(f[8 * i + j]) as u8;
            byte |= bit << j;
        }
        m[i] = byte;
    }
    m
}

// --- Minimal FIPS 202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256) ---

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= d;
            }
        }
        let mut cur = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = st[j];
            st[j] = cur.rotate_left(KECCAK_ROT[i]);
            cur = tmp;
        }
        for y in (0..25).step_by(5) {
            let row = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            for x in 0..5 {
                st[y + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

struct Sponge<const RATE: usize> {
    state: [u64; 25],
    pos: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.state[self.pos / 8] ^= (b as u64) << ((self.pos % 8) * 8);
            self.pos += 1;
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self, pad: u8) {
        self.state[self.pos / 8] ^= (pad as u64) << ((self.pos % 8) * 8);
        self.state[(RATE - 1) / 8] ^= 0x80u64 << (((RATE - 1) % 8) * 8);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for dst in out.iter_mut() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *dst = (self.state[self.pos / 8] >> ((self.pos % 8) * 8)) as u8;
            self.pos += 1;
        }
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::<136>::new();
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = Sponge::<72>::new();
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

fn prf_eta2(sigma: &[u8; 32], nonce: u8) -> [u8; 128] {
    let mut s = Sponge::<136>::new();
    s.absorb(sigma);
    s.absorb(&[nonce]);
    s.finalize(0x1f);
    let mut out = [0u8; 128];
    s.squeeze(&mut out);
    out
}

fn shake256_j(z: &[u8; 32], ct: &[u8; CT_LEN]) -> [u8; 32] {
    let mut s = Sponge::<136>::new();
    s.absorb(z);
    s.absorb(ct);
    s.finalize(0x1f);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

fn sample_ntt(rho: &[u8], j: u8, i: u8) -> Poly {
    let mut s = Sponge::<168>::new();
    s.absorb(rho);
    s.absorb(&[j, i]);
    s.finalize(0x1f);

    let mut a = [0u16; N];
    let mut idx = 0usize;
    let mut buf = [0u8; 3];
    while idx < N {
        s.squeeze(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0f) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if d1 < Q as u16 {
            a[idx] = d1;
            idx += 1;
        }
        if d2 < Q as u16 && idx < N {
            a[idx] = d2;
            idx += 1;
        }
    }
    a
}
