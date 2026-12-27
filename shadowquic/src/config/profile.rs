//! One-line strategy presets applied to ShadowQUIC endpoints at YAML load time.
//!
//! Presets only fill fields that are absent from the user's YAML; any explicit
//! field value wins over the profile default.

use serde::{Deserialize, Serialize};
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader, yaml::Hash};

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Balanced defaults: FEC adaptive up to 35%, 2 connections, 20-minute rotation.
    #[default]
    Balanced,
    /// Throughput oriented: lower FEC overhead and longer connection rotation.
    Speed,
    /// Stealth oriented: longer FEC window and more frequent 5-tuple rotation.
    Stealth,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Speed => "speed",
            Self::Stealth => "stealth",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "balanced" => Some(Self::Balanced),
            "speed" => Some(Self::Speed),
            "stealth" => Some(Self::Stealth),
            _ => None,
        }
    }
}

struct ClientPreset {
    max_connections: i64,
    rotate_secs: i64,
    max_redundancy: &'static str,
    window_size: i64,
}

struct ServerPreset {
    max_redundancy: &'static str,
    window_size: i64,
}

fn client_preset(profile: Profile) -> ClientPreset {
    match profile {
        Profile::Balanced => ClientPreset {
            max_connections: 2,
            rotate_secs: 1200,
            max_redundancy: "0.35",
            window_size: 16,
        },
        Profile::Speed => ClientPreset {
            max_connections: 2,
            rotate_secs: 3600,
            max_redundancy: "0.20",
            window_size: 16,
        },
        Profile::Stealth => ClientPreset {
            max_connections: 2,
            rotate_secs: 900,
            max_redundancy: "0.35",
            window_size: 24,
        },
    }
}

fn server_preset(profile: Profile) -> ServerPreset {
    match profile {
        Profile::Balanced => ServerPreset {
            max_redundancy: "0.35",
            window_size: 16,
        },
        Profile::Speed => ServerPreset {
            max_redundancy: "0.20",
            window_size: 16,
        },
        Profile::Stealth => ServerPreset {
            max_redundancy: "0.35",
            window_size: 24,
        },
    }
}

fn yaml_key(key: &str) -> Yaml {
    Yaml::String(key.to_owned())
}

fn yaml_str(value: &Yaml) -> Option<&str> {
    match value {
        Yaml::String(s) => Some(s.as_str()),
        _ => None,
    }
}

fn yaml_mapping_mut(value: &mut Yaml) -> Option<&mut Hash> {
    match value {
        Yaml::Hash(map) => Some(map),
        _ => None,
    }
}

fn insert_missing(map: &mut Hash, key: &str, value: Yaml) {
    let key = yaml_key(key);
    if !map.contains_key(&key) {
        map.insert(key, value);
    }
}

fn real_value(text: &str) -> Yaml {
    Yaml::Real(text.to_owned())
}

fn ensure_child_map<'a>(map: &'a mut Hash, key: &str) -> Option<&'a mut Hash> {
    let key_yaml = yaml_key(key);
    match map.get(&key_yaml) {
        Some(Yaml::Hash(_)) => {}
        Some(_) => return None,
        None => {
            map.insert(key_yaml.clone(), Yaml::Hash(Hash::new()));
        }
    }
    match map.get_mut(&key_yaml) {
        Some(Yaml::Hash(child)) => Some(child),
        _ => None,
    }
}

fn apply_fec(map: &mut Hash, max_redundancy: &str, window_size: i64) {
    let Some(fec) = ensure_child_map(map, "fec") else {
        return;
    };
    insert_missing(fec, "enabled", Yaml::Boolean(true));
    insert_missing(fec, "mode", Yaml::String("adaptive".into()));
    insert_missing(fec, "max-redundancy", real_value(max_redundancy));
    insert_missing(fec, "window-size", Yaml::Integer(window_size));
    insert_missing(fec, "tail-repair", Yaml::Boolean(true));
    insert_missing(fec, "harq", Yaml::Boolean(true));
}

fn apply_common_quic(map: &mut Hash) {
    insert_missing(map, "zero-rtt", Yaml::Boolean(true));
    insert_missing(map, "congestion-control", Yaml::String("bbr".into()));
    insert_missing(map, "gso", Yaml::Boolean(true));
}

fn apply_shadowquic_client(map: &mut Hash, profile: Profile) {
    let preset = client_preset(profile);
    insert_missing(map, "chrome-parrot", Yaml::Boolean(true));
    insert_missing(
        map,
        "max-connections",
        Yaml::Integer(preset.max_connections),
    );
    insert_missing(
        map,
        "connection-rotate-secs",
        Yaml::Integer(preset.rotate_secs),
    );
    insert_missing(map, "keep-alive-interval", Yaml::Integer(0));
    apply_common_quic(map);
    apply_fec(map, preset.max_redundancy, preset.window_size);
}

fn apply_shadowquic_server(map: &mut Hash, profile: Profile) {
    let preset = server_preset(profile);
    apply_common_quic(map);
    apply_fec(map, preset.max_redundancy, preset.window_size);
}

fn apply_endpoint(item: &mut Yaml, profile: Profile) {
    let Some(map) = yaml_mapping_mut(item) else {
        return;
    };
    let type_name = map
        .get(&yaml_key("type"))
        .and_then(yaml_str)
        .unwrap_or_default()
        .to_owned();
    if type_name != "shadowquic" {
        return;
    }
    let is_client = map.get(&yaml_key("password")).is_some() || map.contains_key(&yaml_key("addr"));
    if is_client {
        apply_shadowquic_client(map, profile);
    } else {
        apply_shadowquic_server(map, profile);
    }
}

fn apply_endpoint_list(map: &mut Hash, key: &str, profile: Profile) {
    let Some(Yaml::Array(items)) = map.get_mut(&yaml_key(key)) else {
        return;
    };
    for item in items {
        apply_endpoint(item, profile);
    }
}

fn apply_single_endpoint(map: &mut Hash, key: &str, profile: Profile) {
    if let Some(item) = map.get_mut(&yaml_key(key)) {
        apply_endpoint(item, profile);
    }
}

/// Apply a top-level `profile` preset to missing ShadowQUIC fields, then return YAML
/// text for the strongly typed config parser. Returns the original input unchanged
/// when no supported profile is present or the document is malformed.
pub fn apply_profile_to_yaml(content: &str) -> String {
    let Ok(docs) = YamlLoader::load_from_str(content) else {
        return content.to_owned();
    };
    let Some(mut doc) = docs.into_iter().next() else {
        return content.to_owned();
    };
    let Some(root) = yaml_mapping_mut(&mut doc) else {
        return content.to_owned();
    };
    let profile = root
        .get(&yaml_key("profile"))
        .and_then(yaml_str)
        .and_then(Profile::parse);
    let Some(profile) = profile else {
        return content.to_owned();
    };

    apply_endpoint_list(root, "inbounds", profile);
    apply_endpoint_list(root, "outbounds", profile);
    apply_single_endpoint(root, "inbound", profile);
    apply_single_endpoint(root, "outbound", profile);

    let mut out = String::new();
    let mut emitter = YamlEmitter::new(&mut out);
    if emitter.dump(&doc).is_ok() {
        out
    } else {
        content.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_fills_missing_and_preserves_explicit_fields() {
        let input = r#"
profile: stealth
inbounds:
  - type: socks
    tag: local
    bind-addr: "127.0.0.1:1080"
outbounds:
  - type: shadowquic
    tag: proxy
    addr: "127.0.0.1:1443"
    username: u
    password: p
    server-name: example.com
    max-connections: 4
    fec:
      max-redundancy: 0.30
"#;
        let out = apply_profile_to_yaml(input);
        let cfg: crate::config::Config = serde_saphyr::from_str(&out).unwrap();
        assert_eq!(cfg.profile, Some(Profile::Stealth));
        let crate::config::OutboundCfg::ShadowQuic(client) = &cfg.outbounds[0] else {
            panic!("expected shadowquic outbound");
        };
        assert_eq!(client.max_connections, 4, "explicit value must win");
        assert_eq!(client.connection_rotate_secs, 900);
        assert_eq!(
            client.fec.max_redundancy, 0.30,
            "explicit fec value must win"
        );
        assert_eq!(client.fec.window_size, 24);
        assert!(client.chrome_parrot);
        assert!(client.fec.tail_repair);
    }

    #[test]
    fn profile_applies_to_server_and_speed_preset() {
        let input = r#"
profile: speed
inbounds:
  - type: shadowquic
    tag: server
    bind-addr: "0.0.0.0:1443"
    users: []
    jls-upstream:
      addr: "example.com:443"
outbounds:
  - type: direct
    tag: direct
"#;
        let out = apply_profile_to_yaml(input);
        let cfg: crate::config::Config = serde_saphyr::from_str(&out).unwrap();
        let crate::config::InboundCfg::ShadowQuic(server) = &cfg.inbounds[0] else {
            panic!("expected shadowquic inbound");
        };
        assert_eq!(server.fec.max_redundancy, 0.20);
        assert_eq!(server.fec.window_size, 16);
        assert!(server.fec.enabled);
    }

    #[test]
    fn absent_profile_leaves_yaml_untouched() {
        let input = "inbounds: []\n";
        assert_eq!(apply_profile_to_yaml(input), input);
    }
}
