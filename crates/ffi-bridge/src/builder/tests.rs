use super::{build_proxy_outbound, build_routing};
use crate::test_support::{base_config, sample_proxy};
use crate::types::{KaisenError, ProxyProfile, RoutingRuleConfig};
use kaisen_proxy::ProxyProtocol;
use kaisen_settings::{RuleActionKind, RuleKind};

#[test]
fn test_proxy_chain_topological_build_and_cycle_detection() {
    // Valid 2-hop chain declared out of order (exit listed before entry).
    let mut cfg = base_config();
    cfg.default_proxy = None;
    cfg.proxy_profiles = vec![
        sample_proxy("us-exit", "us.example.com", Some("jp-entry")),
        sample_proxy("jp-entry", "jp.example.com", None),
    ];
    cfg.default_proxy_name = Some("us-exit".to_string());
    assert!(build_routing(&cfg, None).is_ok());

    // Cycle a -> b -> a must be rejected.
    let mut cycle_cfg = base_config();
    cycle_cfg.default_proxy = None;
    cycle_cfg.proxy_profiles = vec![
        sample_proxy("a", "a.example.com", Some("b")),
        sample_proxy("b", "b.example.com", Some("a")),
    ];
    cycle_cfg.default_proxy_name = Some("a".to_string());
    assert!(build_routing(&cycle_cfg, None).is_err());

    // Unknown dialer must be rejected.
    let mut missing_cfg = base_config();
    missing_cfg.default_proxy = None;
    missing_cfg.proxy_profiles = vec![sample_proxy("a", "a.example.com", Some("ghost"))];
    missing_cfg.default_proxy_name = Some("a".to_string());
    assert!(build_routing(&missing_cfg, None).is_err());
}

#[test]
fn test_rules_and_geoip_compilation() {
    let mut cfg = base_config();
    cfg.proxy_profiles = vec![
        sample_proxy("jp", "jp.example.com", None),
        sample_proxy("us", "us.example.com", Some("jp")),
    ];
    cfg.default_proxy_name = Some("us".to_string());
    cfg.rules = vec![
        RoutingRuleConfig {
            kind: RuleKind::DomainSuffix,
            value: "cn".to_string(),
            action: RuleActionKind::Direct,
            target_proxy: None,
        },
        RoutingRuleConfig {
            kind: RuleKind::GeoIp,
            value: "JP".to_string(),
            action: RuleActionKind::Direct,
            target_proxy: None,
        },
        RoutingRuleConfig {
            kind: RuleKind::IpCidr,
            value: "203.0.113.0/24".to_string(),
            action: RuleActionKind::Proxy,
            target_proxy: Some("jp".to_string()),
        },
    ];

    assert!(build_routing(&cfg, None).is_ok());
}

#[test]
fn test_http3_proxy_profile_and_chaining_rules() {
    // Standalone HTTP/3, Auto, and HTTP/2 exit chained over HTTP/3 entry should succeed.
    let mut h3_entry = sample_proxy("jp-h3", "jp.example.com", None);
    h3_entry.protocol = ProxyProtocol::Http3;
    let mut auto_proxy = sample_proxy("sg-auto", "sg.example.com", None);
    auto_proxy.protocol = ProxyProtocol::Auto;
    let h2_exit = sample_proxy("us-h2", "us.example.com", Some("jp-h3"));

    let mut cfg = base_config();
    cfg.default_proxy = None;
    cfg.proxy_profiles = vec![h2_exit, h3_entry.clone(), auto_proxy];
    cfg.default_proxy_name = Some("sg-auto".to_string());
    assert!(build_routing(&cfg, None).is_ok());

    // HTTP/3 profile with dialer_proxy must be rejected (QUIC uses UDP).
    let mut bad_h3 = sample_proxy("bad-h3", "us.example.com", Some("jp-h3"));
    bad_h3.protocol = ProxyProtocol::Http3;
    let mut bad_cfg = base_config();
    bad_cfg.default_proxy = None;
    bad_cfg.proxy_profiles = vec![h3_entry, bad_h3];
    bad_cfg.default_proxy_name = Some("bad-h3".to_string());
    assert!(build_routing(&bad_cfg, None).is_err());
}

#[test]
fn test_localhost_off_without_cidr() {
    assert!(build_routing(&base_config(), None)
        .unwrap()
        .router
        .localhost_enabled());

    let mut cfg = base_config();
    cfg.localhost_cidr = None;
    assert!(!build_routing(&cfg, None)
        .unwrap()
        .router
        .localhost_enabled());
}

#[test]
fn test_proxy_build_errors_name_the_profile_and_the_reason() {
    fn reason(profile: &ProxyProfile, chained: bool) -> String {
        let entry = sample_proxy("entry", "entry.example.com", None);
        let dialer = chained.then(|| build_proxy_outbound(&entry, None, None).unwrap());
        match build_proxy_outbound(profile, None, dialer) {
            Err(KaisenError::InvalidConfig { reason }) => reason,
            _ => panic!("'{}' should have been refused", profile.name),
        }
    }

    let mut proxy = sample_proxy("exit", "exit.example.com", None);
    assert!(build_proxy_outbound(&proxy, None, None).is_ok());
    proxy.protocol = ProxyProtocol::Http3;
    assert_eq!(
        reason(&proxy, true),
        "HTTP/3 (QUIC) proxy 'exit' cannot chain through another dialer_proxy (QUIC uses UDP)"
    );
    proxy.protocol = ProxyProtocol::Auto;
    assert_eq!(
        reason(&proxy, true),
        "Auto (H3 -> H2) proxy 'exit' cannot chain through another dialer_proxy"
    );
    proxy.port = 0;
    assert_eq!(
        reason(&proxy, false),
        "proxy profile 'exit' has invalid host/port"
    );
}
