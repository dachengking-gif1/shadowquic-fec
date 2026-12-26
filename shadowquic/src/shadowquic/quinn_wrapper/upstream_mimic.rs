use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{
            AtomicUsize,
            Ordering::{AcqRel, Acquire},
        },
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use quinn::rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    compress::{BROTLI_COMPRESSOR, BROTLI_DECOMPRESSOR, CompressionLevel},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use tracing::{debug, trace, warn};

#[cfg(feature = "aws-lc-rs")]
use quinn::rustls::crypto::aws_lc_rs as crypto_provider;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use quinn::rustls::crypto::ring as crypto_provider;

/// Maximum QUIC connection ID length defined by RFC 9000.
pub(super) const QUIC_MAX_CID_LEN: usize = 20;
/// Default server connection ID length matching `quinn_proto::RandomConnectionIdGenerator::default()`.
pub(super) const DEFAULT_SERVER_CID_LEN: usize = 8;

const MIN_TARGET_BROTLI_LEN: usize = 512;
const MAX_TARGET_BROTLI_LEN: usize = 12_288;
const MAX_INTERMEDIATES: usize = 4;
const MAX_INTERMEDIATES_DER_BYTES: usize = 10_240;
const SCT_LIST_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];

/// Fingerprint attributes learned by probing `jls-upstream` over QUIC.
#[derive(Debug, Clone, Default)]
pub(super) struct UpstreamFingerprint {
    pub(super) start_pn: Option<u64>,
    pub(super) scid_len: Option<usize>,
    pub(super) cert_chain: Vec<CertificateDer<'static>>,
    pub(super) transport_params: Option<quinn_proto::UpstreamServerTpMimic>,
}

/// Server CID generator whose length adopts the probed upstream SCID length before
/// the first connection arrives, then freezes permanently so short-header routing
/// in `quinn_proto::Endpoint::handle` stays consistent.
pub(super) struct DynamicInitialCidGenerator {
    desired_len: Arc<AtomicUsize>,
    locked_len: AtomicUsize,
}

impl DynamicInitialCidGenerator {
    pub(super) fn new(desired_len: Arc<AtomicUsize>) -> Self {
        Self {
            desired_len,
            locked_len: AtomicUsize::new(0),
        }
    }

    fn effective_len(&self) -> usize {
        let locked = self.locked_len.load(Acquire);
        if locked != 0 {
            locked
        } else {
            self.desired_len.load(Acquire).clamp(1, QUIC_MAX_CID_LEN)
        }
    }
}

impl quinn_proto::ConnectionIdGenerator for DynamicInitialCidGenerator {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        let len = if self.locked_len.load(Acquire) == 0 {
            let target = self.desired_len.load(Acquire).clamp(1, QUIC_MAX_CID_LEN);
            match self.locked_len.compare_exchange(0, target, AcqRel, Acquire) {
                Ok(_) => target,
                Err(prev) => prev,
            }
        } else {
            self.locked_len.load(Acquire)
        };
        quinn_proto::RandomConnectionIdGenerator::new(len).generate_cid()
    }

    fn cid_len(&self) -> usize {
        self.effective_len()
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Resolves the certificate Common Name / SAN and SNI host from `server_name`
/// or `jls_upstream.addr`.
pub(super) fn effective_cert_server_name(server_name: Option<&str>, upstream_addr: &str) -> String {
    if let Some(name) = server_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    if let Some((host, _)) = upstream_addr.rsplit_once(':') {
        let host = host.trim().trim_matches(['[', ']']);
        if !host.is_empty() {
            return host.to_string();
        }
    }
    "localhost".to_string()
}

fn der_octet_string(payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(len + 5);
    out.push(0x04);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let be = (len as u32).to_be_bytes();
        out.extend_from_slice(&be[1..4]);
    }
    out.extend_from_slice(payload);
    out
}

/// Encodes a certificate chain as an RFC 8446 §4.4.2 TLS 1.3 `Certificate`
/// message and returns its Brotli-compressed byte length.
pub(super) fn encoded_tls13_cert_brotli_len(chain: &[CertificateDer<'_>]) -> usize {
    let entries_len: usize = chain.iter().map(|c| 3 + c.as_ref().len() + 2).sum();
    let mut buf = Vec::with_capacity(1 + 3 + entries_len);
    // certificate_request_context (empty)
    buf.push(0x00);
    // certificate_list length (24-bit big-endian)
    let list_be = (entries_len as u32).to_be_bytes();
    buf.extend_from_slice(&list_be[1..4]);
    for cert in chain {
        let cert_bytes = cert.as_ref();
        let len_be = (cert_bytes.len() as u32).to_be_bytes();
        buf.extend_from_slice(&len_be[1..4]);
        buf.extend_from_slice(cert_bytes);
        // CertificateEntry.extensions (empty)
        buf.extend_from_slice(&[0x00, 0x00]);
    }
    let raw_len = buf.len();
    BROTLI_COMPRESSOR
        .compress(buf, CompressionLevel::Amortized)
        .map(|compressed| compressed.len())
        .unwrap_or(raw_len)
}

fn fill_random_bytes(buf: &mut [u8]) {
    crypto_provider::default_provider()
        .secure_random
        .fill(buf)
        .expect("CSPRNG failure");
}

fn generate_leaf_cert(
    server_name: &str,
    leaf_key: &KeyPair,
    issuer: Option<&Issuer<'_, &KeyPair>>,
    sct_padding: &[u8],
) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(vec![server_name.to_string()])
        .unwrap_or_else(|_| CertificateParams::default());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, server_name);
    dn.push(DnType::OrganizationName, "Cloud Services");
    dn.push(DnType::CountryName, "US");
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    if !sct_padding.is_empty() {
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                SCT_LIST_OID,
                der_octet_string(sct_padding),
            ));
    }

    let cert = match issuer {
        Some(iss) => params.signed_by(leaf_key, iss),
        None => params.self_signed(leaf_key),
    }
    .expect("failed to generate server leaf certificate");
    CertificateDer::from(cert)
}

/// Builds a realistic 2-certificate fallback chain (leaf + intermediate CA)
/// when `jls-upstream` cannot be reached at startup.
pub(super) fn build_fallback_cert_chain(
    server_name: &str,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let ca_key = KeyPair::generate().expect("failed to generate fallback CA keypair");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Intermediate Server CA");
    ca_dn.push(DnType::OrganizationName, "Public Trust Services");
    ca_dn.push(DnType::CountryName, "US");
    ca_params.distinguished_name = ca_dn;

    let mut ca_padding = [0u8; 550];
    fill_random_bytes(&mut ca_padding);
    ca_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            SCT_LIST_OID,
            der_octet_string(&ca_padding),
        ));

    let ca_cert = ca_params
        .self_signed(&ca_key)
        .expect("failed to self-sign fallback intermediate CA");
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = KeyPair::generate().expect("failed to generate fallback leaf keypair");
    let mut leaf_padding = [0u8; 750];
    fill_random_bytes(&mut leaf_padding);
    let leaf_der = generate_leaf_cert(server_name, &leaf_key, Some(&issuer), &leaf_padding);

    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    (vec![leaf_der, CertificateDer::from(ca_cert)], priv_key)
}

/// Builds a replacement server certificate chain calibrated so its Brotli-compressed
/// TLS 1.3 `Certificate` payload matches `upstream_chain`'s wire length, reusing the
/// upstream's real intermediate CA certificates.
pub(super) fn build_calibrated_cert_chain(
    server_name: &str,
    upstream_chain: &[CertificateDer<'static>],
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    if upstream_chain.is_empty() {
        return build_fallback_cert_chain(server_name);
    }

    let target_brotli_len = encoded_tls13_cert_brotli_len(upstream_chain)
        .clamp(MIN_TARGET_BROTLI_LEN, MAX_TARGET_BROTLI_LEN);

    let mut intermediates = Vec::new();
    let mut intermediates_bytes = 0usize;
    for cert in upstream_chain.iter().skip(1).take(MAX_INTERMEDIATES) {
        let len = cert.as_ref().len();
        if intermediates_bytes + len > MAX_INTERMEDIATES_DER_BYTES {
            break;
        }
        intermediates_bytes += len;
        intermediates.push(cert.clone());
    }

    let leaf_key = KeyPair::generate().expect("failed to generate calibrated leaf keypair");
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let make_chain = |pad_slice: &[u8]| -> Vec<CertificateDer<'static>> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(generate_leaf_cert(server_name, &leaf_key, None, pad_slice));
        chain.extend(intermediates.iter().cloned());
        chain
    };

    let base_chain = make_chain(&[]);
    let base_len = encoded_tls13_cert_brotli_len(&base_chain);
    if base_len >= target_brotli_len {
        return (base_chain, priv_key);
    }

    let mut pad_pool = vec![0u8; target_brotli_len + 512];
    fill_random_bytes(&mut pad_pool);

    let mut lo = 0usize;
    let mut hi = pad_pool.len();
    let mut best_diff = target_brotli_len.abs_diff(base_len);
    let mut best_chain = base_chain;

    for _ in 0..15 {
        if lo > hi {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        let candidate = make_chain(&pad_pool[..mid]);
        let cur_len = encoded_tls13_cert_brotli_len(&candidate);
        let diff = cur_len.abs_diff(target_brotli_len);
        if diff < best_diff {
            best_diff = diff;
            best_chain = candidate;
        }
        if diff <= 4 {
            break;
        }
        if cur_len < target_brotli_len {
            lo = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            hi = mid - 1;
        }
    }

    (best_chain, priv_key)
}

#[derive(Debug)]
struct CertCaptureVerifier {
    captured: Arc<Mutex<Option<Vec<CertificateDer<'static>>>>>,
    supported_schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(CertificateDer::from(end_entity.as_ref().to_vec()));
        for cert in intermediates {
            chain.push(CertificateDer::from(cert.as_ref().to_vec()));
        }
        *self.captured.lock().unwrap_or_else(|e| e.into_inner()) = Some(chain);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some(
        bytes[1..]
            .iter()
            .fold(usize::from(first & 0x3f), |acc, &x| {
                (acc << 8) | usize::from(x)
            }),
    )
}

fn inspect_upstream_initial(
    dat: &[u8],
    orig_dcid: &mut Vec<u8>,
    observed_scid_len: &mut Option<usize>,
    observed_start_pn: &mut Option<u64>,
) {
    // Handle QUIC v1 Retry packet: update orig_dcid to Retry SCID so subsequent
    // Server Initial header protection decrypts with the post-Retry Initial keys.
    if dat.len() >= 14 && (dat[0] & 0xb0) == 0xb0 && dat[1..5] == [0, 0, 0, 1] {
        let r_dcid_len = dat[5] as usize;
        if let Some(&r_scid_len_u8) = dat.get(6 + r_dcid_len) {
            let r_scid_len = r_scid_len_u8 as usize;
            if r_scid_len <= QUIC_MAX_CID_LEN && 7 + r_dcid_len + r_scid_len <= dat.len() {
                *orig_dcid = dat[7 + r_dcid_len..7 + r_dcid_len + r_scid_len].to_vec();
            }
        }
        return;
    }

    if observed_start_pn.is_some() && observed_scid_len.is_some() {
        return;
    }
    if dat.len() < 28 || (dat[0] & 0xb0) != 0x80 || dat[1..5] != [0, 0, 0, 1] {
        return;
    }

    let s_dcid_len = dat[5] as usize;
    let Some(&s_scid_len_u8) = dat.get(6 + s_dcid_len) else {
        return;
    };
    let s_scid_len = s_scid_len_u8 as usize;
    if observed_scid_len.is_none() && (1..=QUIC_MAX_CID_LEN).contains(&s_scid_len) {
        *observed_scid_len = Some(s_scid_len);
    }

    if observed_start_pn.is_some() {
        return;
    }

    let mut pos = 7 + s_dcid_len + s_scid_len;
    let Some(tok_len) = read_quic_varint(dat, &mut pos) else {
        return;
    };
    pos = pos.saturating_add(tok_len);
    if read_quic_varint(dat, &mut pos).is_none() || pos + 20 > dat.len() {
        return;
    }
    let pn_offset = pos;

    let Some(suite) = crypto_provider::default_provider()
        .cipher_suites
        .iter()
        .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        .and_then(|s| s.tls13())
        .and_then(|s| s.quic_suite())
    else {
        return;
    };
    let server_keys = suite
        .keys(
            orig_dcid,
            quinn::rustls::Side::Client,
            quinn::rustls::quic::Version::V1,
        )
        .remote;
    let mut first = dat[0];
    let Ok(mut pn_bytes) = <[u8; 4]>::try_from(&dat[pn_offset..pn_offset + 4]) else {
        return;
    };
    if server_keys
        .header
        .decrypt_in_place(
            &dat[pn_offset + 4..pn_offset + 20],
            &mut first,
            &mut pn_bytes,
        )
        .is_err()
    {
        return;
    }
    let pn_len = ((first & 0x03) + 1) as usize;
    let pn = pn_bytes[..pn_len]
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    if pn <= 4 {
        *observed_start_pn = Some(pn);
    }
}

/// Outcome of a single upstream fingerprint probe attempt.
#[derive(Debug, Clone)]
pub(super) enum ProbeOutcome {
    Learned(UpstreamFingerprint),
    SkipLoopback,
    RetryableFailure,
}

/// Performs a single lightweight QUIC handshake against `jls-upstream` to learn its
/// Server Initial packet number, SCID length, and TLS certificate chain.
pub(super) async fn probe_upstream_fingerprint_once(
    upstream_addr: String,
    server_name: Option<String>,
    alpn: Vec<String>,
    allow_loopback: bool,
) -> ProbeOutcome {
    let Ok(addrs) = tokio::net::lookup_host(&upstream_addr).await else {
        return ProbeOutcome::RetryableFailure;
    };
    let Some(remote_addr) = addrs.into_iter().next() else {
        return ProbeOutcome::RetryableFailure;
    };
    if !allow_loopback && remote_addr.ip().is_loopback() {
        return ProbeOutcome::SkipLoopback;
    }

    let sni = effective_cert_server_name(server_name.as_deref(), &upstream_addr);
    let bind_any: SocketAddr = if remote_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let Ok(sock) = tokio::net::UdpSocket::bind(bind_any).await else {
        return ProbeOutcome::RetryableFailure;
    };

    let captured = Arc::new(Mutex::new(None));
    let provider = crypto_provider::default_provider();
    let verifier = Arc::new(CertCaptureVerifier {
        captured: captured.clone(),
        supported_schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let Ok(builder) = RustlsClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
    else {
        return ProbeOutcome::RetryableFailure;
    };
    let mut crypto = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    crypto.alpn_protocols = if alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn.into_iter().map(String::into_bytes).collect()
    };
    crypto.cert_decompressors = vec![BROTLI_DECOMPRESSOR];

    let Ok(quic_crypto) = quinn_proto::crypto::rustls::QuicClientConfig::try_from(crypto) else {
        return ProbeOutcome::RetryableFailure;
    };
    let client_cfg = quinn_proto::ClientConfig::new(Arc::new(quic_crypto));

    let mut ep_cfg = quinn_proto::EndpointConfig::default();
    ep_cfg.grease_quic_bit(false);
    let mut ep = quinn_proto::Endpoint::new(Arc::new(ep_cfg), None, true);
    let now = Instant::now();
    let Ok((ch, mut conn)) = ep.connect(now, client_cfg, remote_addr, &sni) else {
        return ProbeOutcome::RetryableFailure;
    };

    let mut out_buf = Vec::new();
    let mut orig_dcid = Vec::new();
    while let Some(transmit) = conn.poll_transmit(now, 1, &mut out_buf) {
        let pkt = &out_buf[..transmit.size];
        if orig_dcid.is_empty() && pkt.len() >= 14 {
            let dcid_len = pkt[5] as usize;
            if 6 + dcid_len <= pkt.len() {
                orig_dcid = pkt[6..6 + dcid_len].to_vec();
            }
        }
        if sock.send_to(pkt, transmit.destination).await.is_err() {
            return ProbeOutcome::RetryableFailure;
        }
        out_buf.clear();
    }
    if orig_dcid.is_empty() {
        return ProbeOutcome::RetryableFailure;
    }

    let mut recv_buf = vec![0u8; 4096];
    let mut resp_buf = Vec::new();
    let mut observed_start_pn = None;
    let mut observed_scid_len = None;
    let mut observed_tp = None;
    let mut cert_chain = Vec::new();

    for _ in 0..64 {
        let timeout_fut = async {
            match conn.poll_timeout() {
                Some(deadline) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            recv = sock.recv_from(&mut recv_buf) => {
                let Ok((n, from)) = recv else {
                    break;
                };
                let dat = &recv_buf[..n];
                let step_now = Instant::now();
                inspect_upstream_initial(
                    dat,
                    &mut orig_dcid,
                    &mut observed_scid_len,
                    &mut observed_start_pn,
                );

                resp_buf.clear();
                match ep.handle(step_now, from, None, None, BytesMut::from(dat), &mut resp_buf) {
                    Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) => {
                        conn.handle_event(ev);
                    }
                    Some(quinn_proto::DatagramEvent::Response(t)) => {
                        let _ = sock.send_to(&resp_buf[..t.size], t.destination).await;
                    }
                    _ => {}
                }
            }
            _ = timeout_fut => {
                conn.handle_timeout(Instant::now());
            }
        }

        let step_now = Instant::now();
        while let Some(ev) = conn.poll_endpoint_events() {
            if let Some(cev) = ep.handle_event(ch, ev) {
                conn.handle_event(cev);
            }
        }
        while conn.poll().is_some() {}
        if observed_tp.is_none() {
            observed_tp = conn.peer_transport_parameters_mimic();
        }

        let taken_certs = captured.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(certs) = taken_certs {
            cert_chain = certs;
            if observed_tp.is_none() {
                observed_tp = conn.peer_transport_parameters_mimic();
            }
            conn.close(step_now, 0u32.into(), Bytes::new());
            out_buf.clear();
            if let Some(t) = conn.poll_transmit(step_now, 1, &mut out_buf) {
                let _ = sock.send_to(&out_buf[..t.size], t.destination).await;
            }
            break;
        }

        out_buf.clear();
        while let Some(t) = conn.poll_transmit(step_now, 1, &mut out_buf) {
            if sock
                .send_to(&out_buf[..t.size], t.destination)
                .await
                .is_err()
            {
                break;
            }
            out_buf.clear();
        }

        if conn.is_closed() || conn.is_drained() {
            break;
        }
    }

    if observed_start_pn.is_none()
        && observed_scid_len.is_none()
        && observed_tp.is_none()
        && cert_chain.is_empty()
    {
        warn!(upstream = %upstream_addr, "upstream QUIC fingerprint probe yielded no attributes");
        ProbeOutcome::RetryableFailure
    } else {
        trace!(
            upstream = %upstream_addr,
            ?observed_start_pn,
            ?observed_scid_len,
            ?observed_tp,
            cert_count = cert_chain.len(),
            "probed upstream QUIC fingerprint"
        );
        debug!(
            upstream = %upstream_addr,
            ?observed_start_pn,
            ?observed_scid_len,
            ?observed_tp,
            cert_count = cert_chain.len(),
            "learned upstream QUIC fingerprint"
        );
        ProbeOutcome::Learned(UpstreamFingerprint {
            start_pn: observed_start_pn,
            scid_len: observed_scid_len,
            cert_chain,
            transport_params: observed_tp,
        })
    }
}

/// Performs a single lightweight QUIC handshake against `jls-upstream`, returning
/// `Some(fp)` when any fingerprint attributes are learned.
#[cfg(test)]
pub(super) async fn probe_upstream_fingerprint(
    upstream_addr: String,
    server_name: Option<String>,
    alpn: Vec<String>,
    allow_loopback: bool,
) -> Option<UpstreamFingerprint> {
    match probe_upstream_fingerprint_once(upstream_addr, server_name, alpn, allow_loopback).await {
        ProbeOutcome::Learned(fp) => Some(fp),
        ProbeOutcome::SkipLoopback | ProbeOutcome::RetryableFailure => None,
    }
}

/// Probes `jls-upstream` with bounded backoff retries on transient failures or
/// timeouts, invoking `on_learned` whenever fingerprint attributes arrive.
pub(super) async fn probe_upstream_with_retry<F>(
    upstream_addr: String,
    server_name: Option<String>,
    alpn: Vec<String>,
    allow_loopback: bool,
    attempt_timeout: Duration,
    backoff_delays: &[Duration],
    mut on_learned: F,
) where
    F: FnMut(UpstreamFingerprint) -> bool,
{
    let total_attempts = 1 + backoff_delays.len();
    for attempt in 0..total_attempts {
        match tokio::time::timeout(
            attempt_timeout,
            probe_upstream_fingerprint_once(
                upstream_addr.clone(),
                server_name.clone(),
                alpn.clone(),
                allow_loopback,
            ),
        )
        .await
        {
            Ok(ProbeOutcome::SkipLoopback) => return,
            Ok(ProbeOutcome::Learned(fp)) => {
                let complete = !fp.cert_chain.is_empty();
                if !on_learned(fp) || complete {
                    return;
                }
            }
            Ok(ProbeOutcome::RetryableFailure) | Err(_) => {}
        }

        if let Some(&delay) = backoff_delays.get(attempt) {
            debug!(
                upstream = %upstream_addr,
                attempt = attempt + 1,
                total_attempts,
                delay_ms = delay.as_millis() as u64,
                "upstream QUIC fingerprint probe did not complete, scheduling retry"
            );
            tokio::time::sleep(delay).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::ConnectionIdGenerator;

    #[test]
    fn fallback_cert_chain_has_realistic_two_cert_brotli_size() {
        let (chain, _key) = build_fallback_cert_chain("gateway.icloud.com");
        assert_eq!(chain.len(), 2, "fallback chain must include leaf + CA");
        let brotli_len = encoded_tls13_cert_brotli_len(&chain);
        assert!(
            (1400..=2600).contains(&brotli_len),
            "fallback Brotli cert length {brotli_len} outside 1400..=2600"
        );
    }

    #[test]
    fn calibrated_cert_chain_matches_upstream_brotli_size_and_preserves_intermediates() {
        let root_key = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut root_pad = [0u8; 900];
        fill_random_bytes(&mut root_pad);
        root_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                SCT_LIST_OID,
                der_octet_string(&root_pad),
            ));
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::from_params(&root_params, &root_key);

        let inter_key = KeyPair::generate().unwrap();
        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let mut inter_pad = [0u8; 900];
        fill_random_bytes(&mut inter_pad);
        inter_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                SCT_LIST_OID,
                der_octet_string(&inter_pad),
            ));
        let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
        let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

        let up_leaf_key = KeyPair::generate().unwrap();
        let mut up_leaf_pad = [0u8; 1100];
        fill_random_bytes(&mut up_leaf_pad);
        let up_leaf = generate_leaf_cert(
            "gateway.icloud.com",
            &up_leaf_key,
            Some(&inter_issuer),
            &up_leaf_pad,
        );

        let upstream_chain = vec![
            up_leaf,
            CertificateDer::from(inter_cert),
            CertificateDer::from(root_cert),
        ];
        let total_der: usize = upstream_chain.iter().map(|c| c.as_ref().len()).sum();
        assert!(total_der >= 3200);

        let target_brotli_len = encoded_tls13_cert_brotli_len(&upstream_chain);
        let (calibrated, _priv_key) =
            build_calibrated_cert_chain("gateway.icloud.com", &upstream_chain);
        assert_eq!(calibrated.len(), 3);
        assert_eq!(&calibrated[1..], &upstream_chain[1..]);

        let calibrated_len = encoded_tls13_cert_brotli_len(&calibrated);
        assert!(
            calibrated_len.abs_diff(target_brotli_len) <= 32,
            "calibrated Brotli length {calibrated_len} deviated from target {target_brotli_len}"
        );
    }

    #[test]
    fn dynamic_cid_generator_adopts_learned_length_before_first_cid_and_freezes_after() {
        let desired = Arc::new(AtomicUsize::new(DEFAULT_SERVER_CID_LEN));
        let mut cid_gen = DynamicInitialCidGenerator::new(desired.clone());
        assert_eq!(cid_gen.cid_len(), DEFAULT_SERVER_CID_LEN);

        desired.store(12, std::sync::atomic::Ordering::Release);
        assert_eq!(cid_gen.cid_len(), 12);

        let first = cid_gen.generate_cid();
        assert_eq!(first.len(), 12);
        assert_eq!(cid_gen.cid_len(), 12);

        desired.store(16, std::sync::atomic::Ordering::Release);
        assert_eq!(cid_gen.cid_len(), 12);
        let second = cid_gen.generate_cid();
        assert_eq!(second.len(), 12);
    }
}
