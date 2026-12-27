//! Encrypted persistent TLS 1.3 0-RTT session ticket and warm RTT/loss cache.

use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use quinn::rustls::{
    NamedGroup,
    client::{
        ClientSessionStore, ResolvesClientCert, Tls12ClientSessionValue, Tls13ClientSessionValue,
        danger::ServerCertVerifier,
    },
    crypto::CryptoProvider,
    pki_types::ServerName,
};
use tracing::{debug, trace, warn};

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};

const MAGIC: &[u8; 8] = b"SQSC0001";
const MAX_TICKETS_PER_SERVER: usize = 8;
const MAX_CACHE_FILE_BYTES: usize = 1024 * 1024;
/// Half-life for cached physical loss estimates. A stale high-loss estimate decays
/// quickly after an idle period, while short reconnect gaps still warm-start FEC.
const WARM_LOSS_HALF_LIFE_SECS: u64 = 15 * 60;
/// Loss estimates below this floor (0.1%) are treated as clean after decay.
const WARM_LOSS_MIN_PPM: u32 = 1_000;

/// Decay a persisted physical-loss estimate exponentially with idle time.
///
/// The estimate halves every [`WARM_LOSS_HALF_LIFE_SECS`] seconds of idle time.
fn decay_warm_loss_ppm(loss_ppm: u32, idle_secs: u64) -> u32 {
    if loss_ppm == 0 || idle_secs == 0 {
        return loss_ppm;
    }
    let factor = 0.5f64.powf(idle_secs as f64 / WARM_LOSS_HALF_LIFE_SECS as f64);
    let decayed = (f64::from(loss_ppm) * factor).round() as u32;
    if decayed < WARM_LOSS_MIN_PPM {
        0
    } else {
        decayed
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn derive_key(username: &str, password: &str, server_name: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(64 + username.len() + password.len() + server_name.len());
    input.extend_from_slice(b"shadowquic-session-cache-v1");
    for field in [username, password, server_name] {
        input.extend_from_slice(&(field.len() as u32).to_be_bytes());
        input.extend_from_slice(field.as_bytes());
    }
    let d = digest(&SHA256, &input);
    let mut key = [0u8; 32];
    key.copy_from_slice(d.as_ref());
    key
}

fn encrypt_blob(key_bytes: &[u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).ok()?);
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes).ok()?;
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(MAGIC),
        &mut in_out,
    )
    .ok()?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + in_out.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Some(out)
}

fn decrypt_blob(key_bytes: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < MAGIC.len() + NONCE_LEN + 16 || raw.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    if &raw[..MAGIC.len()] != MAGIC {
        return None;
    }
    let nonce_bytes: [u8; NONCE_LEN] = raw[MAGIC.len()..MAGIC.len() + NONCE_LEN].try_into().ok()?;
    let mut buf = raw[MAGIC.len() + NONCE_LEN..].to_vec();
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).ok()?);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(MAGIC),
            &mut buf,
        )
        .ok()?;
    Some(plain.to_vec())
}

fn write_file_atomic(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        warn!(path = %path.display(), %err, "failed to create session cache directory");
        return;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if let Err(err) = std::fs::write(&tmp, bytes) {
        warn!(path = %tmp.display(), %err, "failed to write session cache temp file");
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        warn!(path = %path.display(), %err, "failed to rename session cache file");
    }
}

#[derive(Default)]
struct StoreState {
    kx_hints: HashMap<String, NamedGroup>,
    tls12: HashMap<String, Tls12ClientSessionValue>,
    tls13: HashMap<String, VecDeque<(Tls13ClientSessionValue, Instant)>>,
    cached_rtt_us: u64,
    cached_loss_ppm: u32,
}

/// Encrypted on-disk `ClientSessionStore` preserving TLS 1.3 0-RTT tickets,
/// KX group hints, and warm RTT/loss estimates across client restarts.
#[derive(Debug)]
pub struct PersistentClientSessionStore {
    path: PathBuf,
    key: [u8; 32],
    state: Mutex<StoreState>,
}

impl PersistentClientSessionStore {
    /// Load an existing encrypted cache file if present and valid; otherwise start empty.
    ///
    /// Returns `(store, restored_rtt_us, restored_loss_ppm)`.
    pub fn load_or_new(
        path: PathBuf,
        username: &str,
        password: &str,
        server_name: &str,
        provider: &CryptoProvider,
        verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> (Arc<Self>, u64, u32) {
        let key = derive_key(username, password, server_name);
        let mut st = StoreState::default();
        let mut restored_rtt_us = 0u64;
        let mut restored_loss_ppm = 0u32;

        if let Ok(raw) = std::fs::read(&path) {
            if let Some(plain) = decrypt_blob(&key, &raw) {
                if let Some((rtt_us, loss_ppm)) =
                    Self::decode_into(&plain, &mut st, provider, verifier, client_creds)
                {
                    restored_rtt_us = rtt_us;
                    restored_loss_ppm = loss_ppm;
                    st.cached_rtt_us = rtt_us;
                    st.cached_loss_ppm = loss_ppm;
                    debug!(
                        path = %path.display(),
                        tickets = st.tls13.values().map(VecDeque::len).sum::<usize>(),
                        rtt_us,
                        loss_ppm,
                        "restored persistent 0-RTT session cache"
                    );
                } else {
                    debug!(path = %path.display(), "ignoring malformed session cache payload");
                }
            } else {
                debug!(path = %path.display(), "ignoring unreadable/key-mismatched session cache");
            }
        }

        let store = Arc::new(Self {
            path,
            key,
            state: Mutex::new(st),
        });
        (store, restored_rtt_us, restored_loss_ppm)
    }

    fn decode_into(
        plain: &[u8],
        st: &mut StoreState,
        provider: &CryptoProvider,
        verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> Option<(u64, u32)> {
        fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
            let end = pos.checked_add(len)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some(slice)
        }
        let mut pos = 0usize;
        let saved_at = u64::from_be_bytes(read_bytes(plain, &mut pos, 8)?.try_into().ok()?);
        let rtt_us = u64::from_be_bytes(read_bytes(plain, &mut pos, 8)?.try_into().ok()?);
        let loss_ppm = u32::from_be_bytes(read_bytes(plain, &mut pos, 4)?.try_into().ok()?);
        let kx_hint_code = u16::from_be_bytes(read_bytes(plain, &mut pos, 2)?.try_into().ok()?);
        let ticket_count =
            u16::from_be_bytes(read_bytes(plain, &mut pos, 2)?.try_into().ok()?) as usize;
        if ticket_count > 64 {
            return None;
        }
        let now = now_unix_secs();
        let warm_loss = decay_warm_loss_ppm(loss_ppm, now.saturating_sub(saved_at));
        let _ = kx_hint_code;
        for _ in 0..ticket_count {
            let sni_len =
                u16::from_be_bytes(read_bytes(plain, &mut pos, 2)?.try_into().ok()?) as usize;
            let sni = std::str::from_utf8(read_bytes(plain, &mut pos, sni_len)?).ok()?;
            let blob_len =
                u32::from_be_bytes(read_bytes(plain, &mut pos, 4)?.try_into().ok()?) as usize;
            if blob_len > 128 * 1024 {
                return None;
            }
            let blob = read_bytes(plain, &mut pos, blob_len)?;
            if let Some(val) =
                Tls13ClientSessionValue::from_persist_bytes(blob, provider, verifier, client_creds)
            {
                let q = st.tls13.entry(sni.to_string()).or_default();
                if q.len() < MAX_TICKETS_PER_SERVER {
                    q.push_back((val, Instant::now()));
                }
            }
        }
        if pos != plain.len() {
            return None;
        }
        Some((rtt_us, warm_loss))
    }

    fn persist_locked(&self, st: &StoreState) {
        let mut plain = Vec::with_capacity(256);
        plain.extend_from_slice(&now_unix_secs().to_be_bytes());
        plain.extend_from_slice(&st.cached_rtt_us.to_be_bytes());
        plain.extend_from_slice(&st.cached_loss_ppm.to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes()); // reserved kx hint slot

        let mut encoded_tickets: Vec<(&str, Vec<u8>)> = Vec::new();
        for (sni, queue) in &st.tls13 {
            for (ticket, _) in queue {
                encoded_tickets.push((sni.as_str(), ticket.to_persist_bytes()));
            }
        }
        plain.extend_from_slice(&(encoded_tickets.len().min(64) as u16).to_be_bytes());
        for (sni, blob) in encoded_tickets.into_iter().take(64) {
            plain.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            plain.extend_from_slice(sni.as_bytes());
            plain.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            plain.extend_from_slice(&blob);
        }

        if let Some(cipher) = encrypt_blob(&self.key, &plain) {
            write_file_atomic(&self.path, &cipher);
        } else {
            trace!("failed to encrypt session cache payload");
        }
    }

    /// Persist updated warm RTT and physical loss estimate alongside any cached tickets.
    pub fn save_warm_state(&self, rtt_us: u64, loss_ppm: u32) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if rtt_us > 0 {
            st.cached_rtt_us = rtt_us;
        }
        st.cached_loss_ppm = loss_ppm;
        self.persist_locked(&st);
    }

    /// Evict cached TLS 1.3 tickets for `server_name` recorded before `cutoff`,
    /// preserving any fresher tickets issued during a 1-RTT fallback handshake.
    pub fn evict_tickets_before(&self, server_name: &str, cutoff: Instant) -> usize {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = st.tls13.get_mut(server_name) else {
            return 0;
        };
        let before = q.len();
        q.retain(|(_, recorded_at)| *recorded_at >= cutoff);
        let removed = before - q.len();
        if removed > 0 {
            self.persist_locked(&st);
        }
        removed
    }
}

impl std::fmt::Debug for StoreState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreState")
            .field("kx_hints", &self.kx_hints.len())
            .field("tls13_servers", &self.tls13.len())
            .field("cached_rtt_us", &self.cached_rtt_us)
            .field("cached_loss_ppm", &self.cached_loss_ppm)
            .finish()
    }
}

impl ClientSessionStore for PersistentClientSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.kx_hints.insert(server_name.to_str().into_owned(), group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .kx_hints
            .get(server_name.to_str().as_ref())
            .copied()
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tls12
            .insert(server_name.to_str().into_owned(), value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tls12
            .get(server_name.to_str().as_ref())
            .cloned()
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tls12
            .remove(server_name.to_str().as_ref());
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let q = st
            .tls13
            .entry(server_name.to_str().into_owned())
            .or_default();
        if q.len() >= MAX_TICKETS_PER_SERVER {
            q.pop_front();
        }
        q.push_back((value, Instant::now()));
        self.persist_locked(&st);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let val = st
            .tls13
            .get_mut(server_name.to_str().as_ref())?
            .pop_back()
            .map(|(val, _)| val);
        if val.is_some() {
            self.persist_locked(&st);
        }
        val
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_blob_round_trip_and_wrong_key_rejected() {
        let k1 = derive_key("user1", "pass1", "gateway.icloud.com");
        let k2 = derive_key("user1", "wrong-pass", "gateway.icloud.com");
        let plain = b"hello-0rtt-ticket-bytes";
        let ct = encrypt_blob(&k1, plain).expect("encrypt");
        assert_eq!(decrypt_blob(&k1, &ct).as_deref(), Some(&plain[..]));
        assert!(decrypt_blob(&k2, &ct).is_none());

        let mut tampered = ct;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_blob(&k1, &tampered).is_none());
    }

    #[test]
    fn warm_loss_decays_by_half_every_fifteen_minutes() {
        assert_eq!(decay_warm_loss_ppm(180_000, 0), 180_000);
        assert_eq!(decay_warm_loss_ppm(180_000, 15 * 60), 90_000);
        assert_eq!(decay_warm_loss_ppm(180_000, 30 * 60), 45_000);
        assert_eq!(decay_warm_loss_ppm(180_000, 45 * 60), 22_500);
        // Below the 0.1% floor after a long idle period, the estimate is cleared.
        assert_eq!(decay_warm_loss_ppm(180_000, 3 * 60 * 60), 0);
        assert_eq!(decay_warm_loss_ppm(0, 10), 0);
    }

    #[test]
    fn warm_loss_decays_on_load_with_idle_time() {
        let provider = {
            #[cfg(feature = "aws-lc-rs")]
            {
                quinn::rustls::crypto::aws_lc_rs::default_provider()
            }
            #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
            {
                quinn::rustls::crypto::ring::default_provider()
            }
        };
        let verifier = quinn::rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(quinn::rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.into(),
            }),
            Arc::new(provider.clone()),
        )
        .build()
        .unwrap();
        let verifier_dyn: Arc<dyn ServerCertVerifier> = verifier;
        #[derive(Debug)]
        struct NoCreds;
        impl ResolvesClientCert for NoCreds {
            fn resolve(
                &self,
                _: &[&[u8]],
                _: &[quinn::rustls::SignatureScheme],
            ) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
                None
            }
            fn has_certs(&self) -> bool {
                false
            }
        }
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.bin");
        let (store, rtt, loss) = PersistentClientSessionStore::load_or_new(
            path.clone(),
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier_dyn,
            &creds,
        );
        assert_eq!((rtt, loss), (0, 0));
        store.save_warm_state(245_000, 180_000);

        let (_store2, rtt2, loss2) = PersistentClientSessionStore::load_or_new(
            path.clone(),
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier_dyn,
            &creds,
        );
        assert_eq!((rtt2, loss2), (245_000, 180_000));

        // A payload saved 30 minutes ago keeps half the loss estimate twice over.
        let key = derive_key("u", "p", "gateway.icloud.com");
        let mut stale = Vec::new();
        stale.extend_from_slice(&(now_unix_secs().saturating_sub(1_800)).to_be_bytes());
        stale.extend_from_slice(&245_000u64.to_be_bytes());
        stale.extend_from_slice(&180_000u32.to_be_bytes());
        stale.extend_from_slice(&0u16.to_be_bytes());
        stale.extend_from_slice(&0u16.to_be_bytes());
        std::fs::write(&path, encrypt_blob(&key, &stale).unwrap()).unwrap();

        let (_store3, rtt3, loss3) = PersistentClientSessionStore::load_or_new(
            path.clone(),
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier_dyn,
            &creds,
        );
        assert_eq!((rtt3, loss3), (245_000, 45_000));

        // Craft a payload saved 3 hours ago: far below the floor, so loss clears while RTT stays.
        stale[..8].copy_from_slice(&now_unix_secs().saturating_sub(10_800).to_be_bytes());
        std::fs::write(&path, encrypt_blob(&key, &stale).unwrap()).unwrap();
        let (_store4, rtt4, loss4) = PersistentClientSessionStore::load_or_new(
            path,
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier_dyn,
            &creds,
        );
        assert_eq!((rtt4, loss4), (245_000, 0));
    }

    #[test]
    fn take_tls13_ticket_is_lifo_and_evict_tickets_before_preserves_fresher() {
        let provider = {
            #[cfg(feature = "aws-lc-rs")]
            {
                quinn::rustls::crypto::aws_lc_rs::default_provider()
            }
            #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
            {
                quinn::rustls::crypto::ring::default_provider()
            }
        };
        let verifier: Arc<dyn ServerCertVerifier> =
            quinn::rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(quinn::rustls::RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.into(),
                }),
                Arc::new(provider.clone()),
            )
            .build()
            .unwrap();
        #[derive(Debug)]
        struct NoCreds;
        impl ResolvesClientCert for NoCreds {
            fn resolve(
                &self,
                _: &[&[u8]],
                _: &[quinn::rustls::SignatureScheme],
            ) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
                None
            }
            fn has_certs(&self) -> bool {
                false
            }
        }
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);

        let make_ticket = |tag: u8| -> Tls13ClientSessionValue {
            let suite = provider
                .cipher_suites
                .iter()
                .find_map(|cs| cs.tls13())
                .unwrap();
            let mut probe = Vec::new();
            probe.push(1u8); // version
            probe.extend_from_slice(&u16::from(suite.common.suite).to_be_bytes());
            probe.extend_from_slice(&u32::from(tag).to_be_bytes()); // age_add identifies ticket
            probe.extend_from_slice(&u32::MAX.to_be_bytes()); // max_early_data_size
            probe.extend_from_slice(&now_unix_secs().to_be_bytes()); // epoch
            probe.extend_from_slice(&3600u32.to_be_bytes()); // lifetime_secs
            probe.extend_from_slice(&4u32.to_be_bytes()); // ticket len
            probe.extend_from_slice(&[tag; 4]);
            probe.extend_from_slice(&32u32.to_be_bytes()); // secret len
            probe.extend_from_slice(&[tag; 32]);
            probe.extend_from_slice(&0u32.to_be_bytes()); // quic_params len
            probe.extend_from_slice(&0u16.to_be_bytes()); // cert count
            Tls13ClientSessionValue::from_persist_bytes(&probe, &provider, &verifier, &creds)
                .expect("valid synthetic ticket")
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tickets.bin");
        let (store, _, _) = PersistentClientSessionStore::load_or_new(
            path.clone(),
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier,
            &creds,
        );
        let sni = ServerName::try_from("gateway.icloud.com")
            .unwrap()
            .to_owned();

        // Insert stale tickets before cutoff, then a fresh ticket after cutoff.
        store.insert_tls13_ticket(sni.clone(), make_ticket(1));
        store.insert_tls13_ticket(sni.clone(), make_ticket(2));
        std::thread::sleep(std::time::Duration::from_millis(20));
        let cutoff = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        store.insert_tls13_ticket(sni.clone(), make_ticket(3));
        store.insert_tls13_ticket(sni.clone(), make_ticket(4));

        // LIFO: freshest ticket (4) is returned first.
        let t4 = store.take_tls13_ticket(&sni).expect("ticket 4");
        assert!(t4.to_persist_bytes().windows(4).any(|w| w == [4u8; 4]));

        // Evict stale tickets (1, 2) while keeping fresher ticket (3).
        assert_eq!(store.evict_tickets_before("gateway.icloud.com", cutoff), 2);

        // Reload from disk and verify only ticket 3 remains.
        let (reloaded, _, _) = PersistentClientSessionStore::load_or_new(
            path,
            "u",
            "p",
            "gateway.icloud.com",
            &provider,
            &verifier,
            &creds,
        );
        let t3 = reloaded.take_tls13_ticket(&sni).expect("ticket 3");
        assert!(t3.to_persist_bytes().windows(4).any(|w| w == [3u8; 4]));
        assert!(reloaded.take_tls13_ticket(&sni).is_none());
    }
}
