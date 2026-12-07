use kaisen_proxy::{AutoProxyOutbound, H2ProxyConfig, H2ProxyOutbound, H3ProxyOutbound};
use kaisen_vpn_core::outbound::Outbound;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Shell environment first, then the repository `.env`, without mutating the process environment.
pub(crate) fn setting(key: &str) -> Option<String> {
    static DOTENV: OnceLock<HashMap<String, String>> = OnceLock::new();
    if let Ok(value) = std::env::var(key) {
        if !value.is_empty() {
            return Some(value);
        }
    }
    DOTENV
        .get_or_init(|| {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.env");
            let content = std::fs::read_to_string(path).unwrap_or_default();
            content
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with('#'))
                .filter_map(|line| line.split_once('='))
                .map(|(k, v)| {
                    let value = v.trim().trim_matches('"').trim_matches('\'');
                    (k.trim().to_string(), value.to_string())
                })
                .filter(|(_, v)| !v.is_empty())
                .collect()
        })
        .get(key)
        .cloned()
}

fn proxy_config(name: &str) -> H2ProxyConfig {
    kaisen_proxy::ensure_crypto_provider();
    let host = setting("KAISEN_PROXY_HOST")
        .expect("live tests need KAISEN_PROXY_HOST in the environment or .env");
    let port = setting("KAISEN_PROXY_PORT")
        .or_else(|| setting("KAISEN_PORT"))
        .map_or(443, |p| p.parse().expect("proxy port must be a number"));
    let mut cfg = H2ProxyConfig::new(name, host, port);
    cfg.sni = setting("KAISEN_PROXY_SNI");
    if let Some(user) = setting("KAISEN_PROXY_USER") {
        cfg = cfg.with_basic_auth(user, setting("KAISEN_PROXY_PASS").unwrap_or_default());
    }
    cfg
}

pub(crate) fn h2() -> Arc<dyn Outbound> {
    Arc::new(H2ProxyOutbound::new(proxy_config("live-h2"), None).unwrap())
}

pub(crate) fn h3() -> Arc<dyn Outbound> {
    Arc::new(H3ProxyOutbound::new(proxy_config("live-h3"), None).unwrap())
}

pub(crate) fn auto() -> Arc<dyn Outbound> {
    Arc::new(AutoProxyOutbound::new(proxy_config("live-auto"), None).unwrap())
}
