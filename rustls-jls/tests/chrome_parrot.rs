use std::collections::BTreeMap;
use std::sync::Arc;

use rustls_jls::client::{
    ClientConfig, ClientConnection, ClientSessionMemoryCache, ClientSessionStore, Resumption,
};
use rustls_jls::crypto::ring;
use rustls_jls::pki_types::ServerName;
use rustls_jls::{version, NamedGroup, RootCertStore};

fn parse_client_hello_extensions(cfg: ClientConfig, server_name: &str) -> BTreeMap<u16, Vec<u8>> {
    let mut conn = ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from(server_name.to_string()).unwrap(),
    )
    .unwrap();
    let mut bytes = Vec::new();
    conn.write_tls(&mut bytes).unwrap();
    assert!(bytes.len() > 9, "expected full TLS ClientHello record");
    assert_eq!(bytes[0], 0x16, "TLS Handshake content type");

    let rec_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let hs = &bytes[5..5 + rec_len];
    assert_eq!(hs[0], 0x01, "ClientHello handshake message");
    let body = &hs[4..];

    let sid_len = body[34] as usize;
    let cs_pos = 35 + sid_len;
    let cs_len = u16::from_be_bytes([body[cs_pos], body[cs_pos + 1]]) as usize;
    let comp_pos = cs_pos + 2 + cs_len;
    let comp_len = body[comp_pos] as usize;
    let ext_len_pos = comp_pos + 1 + comp_len;
    let ext_len = u16::from_be_bytes([body[ext_len_pos], body[ext_len_pos + 1]]) as usize;

    let mut pos = ext_len_pos + 2;
    let ext_end = pos + ext_len;
    let mut exts = BTreeMap::new();
    while pos < ext_end {
        let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        exts.insert(et, body[pos + 4..pos + 4 + el].to_vec());
        pos += 4 + el;
    }
    exts
}

fn parse_key_share_groups(ext_data: &[u8]) -> Vec<u16> {
    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
    let mut pos = 2;
    let end = 2 + list_len;
    let mut groups = Vec::new();
    while pos < end {
        let group = u16::from_be_bytes([ext_data[pos], ext_data[pos + 1]]);
        let key_len = u16::from_be_bytes([ext_data[pos + 2], ext_data[pos + 3]]) as usize;
        groups.push(group);
        pos += 4 + key_len;
    }
    groups
}

#[test]
fn chrome_parrot_ignores_non_pq_kx_hint() {
    let mut provider = ring::default_provider();
    provider.kx_groups = vec![ring::kx_group::X25519MLKEM768, ring::kx_group::X25519];
    let provider = Arc::new(provider);

    let store = Arc::new(ClientSessionMemoryCache::new(16));
    store.set_kx_hint(
        ServerName::try_from("gateway.icloud.com").unwrap(),
        NamedGroup::X25519,
    );

    let mut parrot_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    parrot_cfg.resumption = Resumption::store(store.clone());
    parrot_cfg.chrome_parrot = true;
    let parrot_exts = parse_client_hello_extensions(parrot_cfg, "gateway.icloud.com");
    let parrot_groups = parse_key_share_groups(&parrot_exts[&0x0033]);
    assert_eq!(parrot_groups[0], u16::from(NamedGroup::X25519MLKEM768));
    assert_eq!(
        parrot_exts.get(&0xca34).map(Vec::as_slice),
        Some(&[0x00, 0x00][..])
    );

    let mut std_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    std_cfg.resumption = Resumption::store(store);
    std_cfg.chrome_parrot = false;
    let std_exts = parse_client_hello_extensions(std_cfg, "gateway.icloud.com");
    let std_groups = parse_key_share_groups(&std_exts[&0x0033]);
    assert_eq!(std_groups, vec![u16::from(NamedGroup::X25519)]);
    assert!(!std_exts.contains_key(&0xca34));
}
