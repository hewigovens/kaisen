use crate::types::{KaisenConfig, ProxyProfile};
use kaisen_proxy::ProxyProtocol;
use kaisen_settings::PortForward;

pub(crate) fn sample_proxy(name: &str, host: &str, dialer: Option<&str>) -> ProxyProfile {
    ProxyProfile {
        name: name.to_string(),
        host: host.to_string(),
        port: 443,
        protocol: ProxyProtocol::Http2,
        sni: None,
        username: None,
        password: None,
        dialer_proxy: dialer.map(ToString::to_string),
        doh_url: None,
    }
}

pub(crate) fn base_config() -> KaisenConfig {
    KaisenConfig {
        localhost_cidr: Some("10.7.0.0/24".to_string()),
        localhost_ports: vec![],
        port_forwards: vec![PortForward {
            virtual_port: 8080,
            local_port: 8080,
        }],
        tailnet_proxy: Some(ProxyProfile {
            name: "home-router".to_string(),
            host: "router.example.com".to_string(),
            port: 443,
            protocol: ProxyProtocol::Http2,
            sni: None,
            username: Some("admin".to_string()),
            password: Some("secret".to_string()),
            dialer_proxy: None,
            doh_url: None,
        }),
        default_proxy: Some(sample_proxy("vps", "vps.example.com", None)),
        proxy_profiles: vec![],
        default_proxy_name: None,
        rules: vec![],
        geoip_db_path: None,
        bypass_domains: vec!["local".to_string()],
        tailscale_auth_key: None,
        tailscale_hostname: None,
        state_dir: None,
    }
}
