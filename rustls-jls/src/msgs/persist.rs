use alloc::vec::Vec;
use core::cmp;

use pki_types::{DnsName, UnixTime};
use zeroize::Zeroizing;

use crate::client::ResolvesClientCert;
use crate::enums::{CipherSuite, ProtocolVersion};
use crate::error::InvalidMessage;
use crate::msgs::base::{MaybeEmpty, PayloadU8, PayloadU16};
use crate::msgs::codec::{Codec, Reader};
#[cfg(feature = "tls12")]
use crate::msgs::handshake::SessionId;
use crate::msgs::handshake::{CertificateChain, ProtocolName};
use crate::sync::{Arc, Weak};
#[cfg(feature = "tls12")]
use crate::tls12::Tls12CipherSuite;
use crate::tls13::Tls13CipherSuite;
use crate::verify::ServerCertVerifier;

pub(crate) struct Retrieved<T> {
    pub(crate) value: T,
    retrieved_at: UnixTime,
}

impl<T> Retrieved<T> {
    pub(crate) fn new(value: T, retrieved_at: UnixTime) -> Self {
        Self {
            value,
            retrieved_at,
        }
    }

    pub(crate) fn map<M>(&self, f: impl FnOnce(&T) -> Option<&M>) -> Option<Retrieved<&M>> {
        Some(Retrieved {
            value: f(&self.value)?,
            retrieved_at: self.retrieved_at,
        })
    }
}

impl Retrieved<&Tls13ClientSessionValue> {
    pub(crate) fn obfuscated_ticket_age(&self) -> u32 {
        let age_secs = self
            .retrieved_at
            .as_secs()
            .saturating_sub(self.value.common.epoch);
        let age_millis = age_secs as u32 * 1000;
        age_millis.wrapping_add(self.value.age_add)
    }
}

impl<T: core::ops::Deref<Target = ClientSessionCommon>> Retrieved<T> {
    pub(crate) fn has_expired(&self) -> bool {
        let common = &*self.value;
        common.lifetime_secs != 0
            && common
                .epoch
                .saturating_add(u64::from(common.lifetime_secs))
                < self.retrieved_at.as_secs()
    }
}

impl<T> core::ops::Deref for Retrieved<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

#[derive(Debug)]
pub struct Tls13ClientSessionValue {
    suite: &'static Tls13CipherSuite,
    age_add: u32,
    max_early_data_size: u32,
    pub(crate) common: ClientSessionCommon,
    quic_params: PayloadU16,
}

impl Tls13ClientSessionValue {
    pub(crate) fn new(
        suite: &'static Tls13CipherSuite,
        ticket: Arc<PayloadU16>,
        secret: &[u8],
        server_cert_chain: CertificateChain<'static>,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
        time_now: UnixTime,
        lifetime_secs: u32,
        age_add: u32,
        max_early_data_size: u32,
    ) -> Self {
        Self {
            suite,
            age_add,
            max_early_data_size,
            common: ClientSessionCommon::new(
                ticket,
                secret,
                time_now,
                lifetime_secs,
                server_cert_chain,
                server_cert_verifier,
                client_creds,
            ),
            quic_params: PayloadU16::new(Vec::new()),
        }
    }

    pub fn max_early_data_size(&self) -> u32 {
        self.max_early_data_size
    }

    pub fn suite(&self) -> &'static Tls13CipherSuite {
        self.suite
    }

    #[doc(hidden)]
    /// Test only: rewind epoch by `delta` seconds.
    pub fn rewind_epoch(&mut self, delta: u32) {
        self.common.epoch -= delta as u64;
    }

    #[doc(hidden)]
    /// Test only: replace `max_early_data_size` with `new`
    pub fn _private_set_max_early_data_size(&mut self, new: u32) {
        self.max_early_data_size = new;
    }

    pub fn set_quic_params(&mut self, quic_params: &[u8]) {
        self.quic_params = PayloadU16::new(quic_params.to_vec());
    }

    pub fn quic_params(&self) -> Vec<u8> {
        self.quic_params.0.clone()
    }

    /// Serialize this TLS 1.3 client session ticket (including QUIC params and cert chain)
    /// into a compact versioned byte buffer suitable for encrypted disk persistence.
    pub fn to_persist_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1u8); // format version
        out.extend_from_slice(&u16::from(self.suite.common.suite).to_be_bytes());
        out.extend_from_slice(&self.age_add.to_be_bytes());
        out.extend_from_slice(&self.max_early_data_size.to_be_bytes());
        out.extend_from_slice(&self.common.epoch.to_be_bytes());
        out.extend_from_slice(&self.common.lifetime_secs.to_be_bytes());

        let ticket = self.common.ticket.0.as_slice();
        out.extend_from_slice(&(ticket.len() as u32).to_be_bytes());
        out.extend_from_slice(ticket);

        let secret = self.common.secret.0.as_slice();
        out.extend_from_slice(&(secret.len() as u32).to_be_bytes());
        out.extend_from_slice(secret);

        let qp = self.quic_params.0.as_slice();
        out.extend_from_slice(&(qp.len() as u32).to_be_bytes());
        out.extend_from_slice(qp);

        let certs = &self.common.server_cert_chain;
        out.extend_from_slice(&(certs.len().min(u16::MAX as usize) as u16).to_be_bytes());
        for cert in certs.iter().take(u16::MAX as usize) {
            let der = cert.as_ref();
            out.extend_from_slice(&(der.len() as u32).to_be_bytes());
            out.extend_from_slice(der);
        }
        out
    }

    /// Deserialize a TLS 1.3 client session ticket previously encoded with [`Self::to_persist_bytes`],
    /// binding it to the caller's active `provider`, `server_cert_verifier`, and `client_creds`.
    pub fn from_persist_bytes(
        bytes: &[u8],
        provider: &crate::crypto::CryptoProvider,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> Option<Self> {
        let mut pos = 0usize;
        fn read_slice<'a>(buf: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
            let end = p.checked_add(n)?;
            let s = buf.get(*p..end)?;
            *p = end;
            Some(s)
        }
        let read_u8 = |buf: &[u8], p: &mut usize| -> Option<u8> {
            Some(read_slice(buf, p, 1)?[0])
        };
        let read_u16 = |buf: &[u8], p: &mut usize| -> Option<u16> {
            let s = read_slice(buf, p, 2)?;
            Some(u16::from_be_bytes([s[0], s[1]]))
        };
        let read_u32 = |buf: &[u8], p: &mut usize| -> Option<u32> {
            let s = read_slice(buf, p, 4)?;
            Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        };
        let read_u64 = |buf: &[u8], p: &mut usize| -> Option<u64> {
            let s = read_slice(buf, p, 8)?;
            Some(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        };
        let read_vec = |buf: &[u8], p: &mut usize, max: usize| -> Option<Vec<u8>> {
            let len = read_u32(buf, p)? as usize;
            if len > max {
                return None;
            }
            Some(read_slice(buf, p, len)?.to_vec())
        };

        if read_u8(bytes, &mut pos)? != 1 {
            return None;
        }
        let suite_code = CipherSuite::from(read_u16(bytes, &mut pos)?);
        let suite = provider
            .cipher_suites
            .iter()
            .filter_map(|cs| cs.tls13())
            .find(|cs| cs.common.suite == suite_code)?;
        let age_add = read_u32(bytes, &mut pos)?;
        let max_early_data_size = read_u32(bytes, &mut pos)?;
        let epoch = read_u64(bytes, &mut pos)?;
        let lifetime_secs = read_u32(bytes, &mut pos)?;

        let ticket = read_vec(bytes, &mut pos, u16::MAX as usize)?;
        let secret = read_vec(bytes, &mut pos, 255)?;
        let quic_params = read_vec(bytes, &mut pos, u16::MAX as usize)?;

        let cert_count = read_u16(bytes, &mut pos)? as usize;
        if cert_count > 16 {
            return None;
        }
        let mut certs = Vec::with_capacity(cert_count);
        for _ in 0..cert_count {
            let der = read_vec(bytes, &mut pos, 64 * 1024)?;
            certs.push(pki_types::CertificateDer::from(der));
        }
        if pos != bytes.len() {
            return None;
        }

        let mut val = Self::new(
            suite,
            Arc::new(PayloadU16::new(ticket)),
            &secret,
            CertificateChain(certs),
            server_cert_verifier,
            client_creds,
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(epoch)),
            lifetime_secs,
            age_add,
            max_early_data_size,
        );
        val.set_quic_params(&quic_params);
        Some(val)
    }
}

impl core::ops::Deref for Tls13ClientSessionValue {
    type Target = ClientSessionCommon;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

#[derive(Debug, Clone)]
pub struct Tls12ClientSessionValue {
    #[cfg(feature = "tls12")]
    suite: &'static Tls12CipherSuite,
    #[cfg(feature = "tls12")]
    pub(crate) session_id: SessionId,
    #[cfg(feature = "tls12")]
    extended_ms: bool,
    #[doc(hidden)]
    #[cfg(feature = "tls12")]
    pub(crate) common: ClientSessionCommon,
}

#[cfg(feature = "tls12")]
impl Tls12ClientSessionValue {
    pub(crate) fn new(
        suite: &'static Tls12CipherSuite,
        session_id: SessionId,
        ticket: Arc<PayloadU16>,
        master_secret: &[u8],
        server_cert_chain: CertificateChain<'static>,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
        time_now: UnixTime,
        lifetime_secs: u32,
        extended_ms: bool,
    ) -> Self {
        Self {
            suite,
            session_id,
            extended_ms,
            common: ClientSessionCommon::new(
                ticket,
                master_secret,
                time_now,
                lifetime_secs,
                server_cert_chain,
                server_cert_verifier,
                client_creds,
            ),
        }
    }

    pub(crate) fn ticket(&mut self) -> Arc<PayloadU16> {
        self.common.ticket.clone()
    }

    pub(crate) fn extended_ms(&self) -> bool {
        self.extended_ms
    }

    pub(crate) fn suite(&self) -> &'static Tls12CipherSuite {
        self.suite
    }

    #[doc(hidden)]
    /// Test only: rewind epoch by `delta` seconds.
    pub fn rewind_epoch(&mut self, delta: u32) {
        self.common.epoch -= delta as u64;
    }
}

#[cfg(feature = "tls12")]
impl core::ops::Deref for Tls12ClientSessionValue {
    type Target = ClientSessionCommon;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

#[derive(Debug, Clone)]
pub struct ClientSessionCommon {
    ticket: Arc<PayloadU16>,
    secret: Zeroizing<PayloadU8>,
    epoch: u64,
    lifetime_secs: u32,
    server_cert_chain: Arc<CertificateChain<'static>>,
    server_cert_verifier: Weak<dyn ServerCertVerifier>,
    client_creds: Weak<dyn ResolvesClientCert>,
}

impl ClientSessionCommon {
    fn new(
        ticket: Arc<PayloadU16>,
        secret: &[u8],
        time_now: UnixTime,
        lifetime_secs: u32,
        server_cert_chain: CertificateChain<'static>,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> Self {
        Self {
            ticket,
            secret: Zeroizing::new(PayloadU8::new(secret.to_vec())),
            epoch: time_now.as_secs(),
            lifetime_secs: cmp::min(lifetime_secs, MAX_TICKET_LIFETIME),
            server_cert_chain: Arc::new(server_cert_chain),
            server_cert_verifier: Arc::downgrade(server_cert_verifier),
            client_creds: Arc::downgrade(client_creds),
        }
    }

    pub(crate) fn compatible_config(
        &self,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> bool {
        let same_verifier = Weak::ptr_eq(
            &Arc::downgrade(server_cert_verifier),
            &self.server_cert_verifier,
        );
        let same_creds = Weak::ptr_eq(&Arc::downgrade(client_creds), &self.client_creds);

        match (same_verifier, same_creds) {
            (true, true) => true,
            (false, _) => {
                crate::log::trace!("resumption not allowed between different ServerCertVerifiers");
                false
            }
            (_, _) => {
                crate::log::trace!(
                    "resumption not allowed between different ResolvesClientCert values"
                );
                false
            }
        }
    }

    pub(crate) fn server_cert_chain(&self) -> &CertificateChain<'static> {
        &self.server_cert_chain
    }

    pub(crate) fn secret(&self) -> &[u8] {
        self.secret.0.as_ref()
    }

    pub(crate) fn ticket(&self) -> &[u8] {
        self.ticket.0.as_ref()
    }
}

static MAX_TICKET_LIFETIME: u32 = 7 * 24 * 60 * 60;

/// This is the maximum allowed skew between server and client clocks, over
/// the maximum ticket lifetime period.  This encompasses TCP retransmission
/// times in case packet loss occurs when the client sends the ClientHello
/// or receives the NewSessionTicket, _and_ actual clock skew over this period.
static MAX_FRESHNESS_SKEW_MS: u32 = 60 * 1000;

// --- Server types ---
#[derive(Debug)]
pub struct ServerSessionValue {
    pub(crate) sni: Option<DnsName<'static>>,
    pub(crate) version: ProtocolVersion,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) master_secret: Zeroizing<PayloadU8>,
    pub(crate) extended_ms: bool,
    pub(crate) client_cert_chain: Option<CertificateChain<'static>>,
    pub(crate) alpn: Option<PayloadU8>,
    pub(crate) application_data: PayloadU16,
    pub creation_time_sec: u64,
    pub(crate) age_obfuscation_offset: u32,
    freshness: Option<bool>,
}

impl Codec<'_> for ServerSessionValue {
    fn encode(&self, bytes: &mut Vec<u8>) {
        if let Some(sni) = &self.sni {
            1u8.encode(bytes);
            let sni_bytes: &str = sni.as_ref();
            PayloadU8::<MaybeEmpty>::encode_slice(sni_bytes.as_bytes(), bytes);
        } else {
            0u8.encode(bytes);
        }
        self.version.encode(bytes);
        self.cipher_suite.encode(bytes);
        self.master_secret.encode(bytes);
        (u8::from(self.extended_ms)).encode(bytes);
        if let Some(chain) = &self.client_cert_chain {
            1u8.encode(bytes);
            chain.encode(bytes);
        } else {
            0u8.encode(bytes);
        }
        if let Some(alpn) = &self.alpn {
            1u8.encode(bytes);
            alpn.encode(bytes);
        } else {
            0u8.encode(bytes);
        }
        self.application_data.encode(bytes);
        self.creation_time_sec.encode(bytes);
        self.age_obfuscation_offset
            .encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let has_sni = u8::read(r)?;
        let sni = if has_sni == 1 {
            let dns_name = PayloadU8::<MaybeEmpty>::read(r)?;
            let dns_name = match DnsName::try_from(dns_name.0.as_slice()) {
                Ok(dns_name) => dns_name.to_owned(),
                Err(_) => return Err(InvalidMessage::InvalidServerName),
            };

            Some(dns_name)
        } else {
            None
        };

        let v = ProtocolVersion::read(r)?;
        let cs = CipherSuite::read(r)?;
        let ms = Zeroizing::new(PayloadU8::read(r)?);
        let ems = u8::read(r)?;
        let has_ccert = u8::read(r)? == 1;
        let ccert = if has_ccert {
            Some(CertificateChain::read(r)?.into_owned())
        } else {
            None
        };
        let has_alpn = u8::read(r)? == 1;
        let alpn = if has_alpn {
            Some(PayloadU8::read(r)?)
        } else {
            None
        };
        let application_data = PayloadU16::read(r)?;
        let creation_time_sec = u64::read(r)?;
        let age_obfuscation_offset = u32::read(r)?;

        Ok(Self {
            sni,
            version: v,
            cipher_suite: cs,
            master_secret: ms,
            extended_ms: ems == 1u8,
            client_cert_chain: ccert,
            alpn,
            application_data,
            creation_time_sec,
            age_obfuscation_offset,
            freshness: None,
        })
    }
}

impl ServerSessionValue {
    pub(crate) fn new(
        sni: Option<&DnsName<'_>>,
        v: ProtocolVersion,
        cs: CipherSuite,
        ms: &[u8],
        client_cert_chain: Option<CertificateChain<'static>>,
        alpn: Option<ProtocolName>,
        application_data: Vec<u8>,
        creation_time: UnixTime,
        age_obfuscation_offset: u32,
    ) -> Self {
        Self {
            sni: sni.map(|dns| dns.to_owned()),
            version: v,
            cipher_suite: cs,
            master_secret: Zeroizing::new(PayloadU8::new(ms.to_vec())),
            extended_ms: false,
            client_cert_chain,
            alpn: alpn.map(|p| PayloadU8::new(p.as_ref().to_vec())),
            application_data: PayloadU16::new(application_data),
            creation_time_sec: creation_time.as_secs(),
            age_obfuscation_offset,
            freshness: None,
        }
    }

    #[cfg(feature = "tls12")]
    pub(crate) fn set_extended_ms_used(&mut self) {
        self.extended_ms = true;
    }

    pub(crate) fn set_freshness(
        mut self,
        obfuscated_client_age_ms: u32,
        time_now: UnixTime,
    ) -> Self {
        let client_age_ms = obfuscated_client_age_ms.wrapping_sub(self.age_obfuscation_offset);
        let server_age_ms = (time_now
            .as_secs()
            .saturating_sub(self.creation_time_sec) as u32)
            .saturating_mul(1000);

        let age_difference = server_age_ms.abs_diff(client_age_ms);

        self.freshness = Some(age_difference <= MAX_FRESHNESS_SKEW_MS);
        self
    }

    pub(crate) fn is_fresh(&self) -> bool {
        self.freshness.unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "std")] // for UnixTime::now
    #[test]
    fn serversessionvalue_is_debug() {
        use std::{println, vec};
        let ssv = ServerSessionValue::new(
            None,
            ProtocolVersion::TLSv1_3,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            &[1, 2, 3],
            None,
            None,
            vec![4, 5, 6],
            UnixTime::now(),
            0x12345678,
        );
        println!("{ssv:?}");
    }

    #[test]
    fn serversessionvalue_no_sni() {
        let bytes = [
            0x00, 0x03, 0x03, 0xc0, 0x23, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0xfe, 0xed, 0xf0, 0x0d,
        ];
        let mut rd = Reader::init(&bytes);
        let ssv = ServerSessionValue::read(&mut rd).unwrap();
        assert_eq!(ssv.get_encoding(), bytes);
    }

    #[test]
    fn serversessionvalue_with_cert() {
        let bytes = [
            0x00, 0x03, 0x03, 0xc0, 0x23, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0xfe, 0xed, 0xf0, 0x0d,
        ];
        let mut rd = Reader::init(&bytes);
        let ssv = ServerSessionValue::read(&mut rd).unwrap();
        assert_eq!(ssv.get_encoding(), bytes);
    }

    #[cfg(any(feature = "aws_lc_rs", feature = "ring"))]
    #[test]
    fn tls13_client_session_value_persist_round_trip() {
        use std::vec;

        #[derive(Debug)]
        struct DummyVerifier;
        impl ServerCertVerifier for DummyVerifier {
            fn verify_server_cert(
                &self,
                _: &pki_types::CertificateDer<'_>,
                _: &[pki_types::CertificateDer<'_>],
                _: &pki_types::ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<crate::client::danger::ServerCertVerified, crate::Error> {
                Ok(crate::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &pki_types::CertificateDer<'_>,
                _: &crate::DigitallySignedStruct,
            ) -> Result<crate::client::danger::HandshakeSignatureValid, crate::Error> {
                Ok(crate::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &pki_types::CertificateDer<'_>,
                _: &crate::DigitallySignedStruct,
            ) -> Result<crate::client::danger::HandshakeSignatureValid, crate::Error> {
                Ok(crate::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<crate::SignatureScheme> {
                vec![]
            }
        }

        #[derive(Debug)]
        struct DummyCreds;
        impl ResolvesClientCert for DummyCreds {
            fn resolve(
                &self,
                _: &[&[u8]],
                _: &[crate::SignatureScheme],
            ) -> Option<Arc<crate::sign::CertifiedKey>> {
                None
            }
            fn has_certs(&self) -> bool {
                false
            }
        }

        #[cfg(all(feature = "aws_lc_rs", not(feature = "ring")))]
        let provider = crate::crypto::aws_lc_rs::default_provider();
        #[cfg(feature = "ring")]
        let provider = crate::crypto::ring::default_provider();

        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|cs| cs.tls13())
            .unwrap();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(DummyVerifier);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(DummyCreds);
        let now = UnixTime::since_unix_epoch(core::time::Duration::from_secs(1_700_000_000));

        let mut original = Tls13ClientSessionValue::new(
            suite,
            Arc::new(PayloadU16::new(vec![1, 2, 3, 4, 5])),
            &[9u8; 32],
            CertificateChain(vec![pki_types::CertificateDer::from(vec![0x30, 0x82, 0x01])]),
            &verifier,
            &creds,
            now,
            3600,
            0xdead_beef,
            u32::MAX,
        );
        original.set_quic_params(&[0xaa, 0xbb, 0xcc]);

        let encoded = original.to_persist_bytes();
        let decoded =
            Tls13ClientSessionValue::from_persist_bytes(&encoded, &provider, &verifier, &creds)
                .expect("round-trip decode");
        assert_eq!(decoded.suite().common.suite, suite.common.suite);
        assert_eq!(decoded.max_early_data_size(), u32::MAX);
        assert_eq!(decoded.age_add, 0xdead_beef);
        assert_eq!(decoded.quic_params(), vec![0xaa, 0xbb, 0xcc]);
        assert_eq!(decoded.common.epoch, 1_700_000_000);
        assert_eq!(decoded.common.lifetime_secs, 3600);
        assert_eq!(decoded.common.ticket.0, vec![1, 2, 3, 4, 5]);
        assert_eq!(decoded.common.secret.0, vec![9u8; 32]);
        assert!(decoded.common.compatible_config(&verifier, &creds));

        // Corrupt version byte must fail cleanly.
        let mut corrupt = encoded;
        corrupt[0] = 0xff;
        assert!(
            Tls13ClientSessionValue::from_persist_bytes(&corrupt, &provider, &verifier, &creds)
                .is_none()
        );
    }
}
