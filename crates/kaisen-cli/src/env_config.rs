use kaisen_ffi::{ProxyProfile, ProxyProtocol};
use std::env;
use std::error::Error;

/// An environment variable that is set and not empty.
pub fn var(key: &str) -> Option<String> {
    env::var(key).ok().filter(|s| !s.is_empty())
}

/// The proxy every subcommand talks to, read from `KAISEN_PROXY_*` (shell or `.env`).
pub struct ProxyEnv {
    pub host: String,
    pub port: u16,
    pub use_h3: bool,
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub doh_url: Option<String>,
}

impl ProxyEnv {
    /// `Ok(None)` when no proxy host is configured.
    pub fn load() -> Result<Option<Self>, Box<dyn Error>> {
        let Some(host) = var("KAISEN_PROXY_HOST") else {
            return Ok(None);
        };
        let port = match var("KAISEN_PROXY_PORT").or_else(|| var("KAISEN_PORT")) {
            Some(port) => port
                .parse()
                .map_err(|e| format!("invalid proxy port '{port}': {e}"))?,
            None => 443,
        };
        let use_h3 = matches!(
            var("KAISEN_PROXY_H3").as_deref(),
            Some("1" | "true" | "yes")
        ) || matches!(
            var("KAISEN_PROXY_PROTOCOL")
                .map(|p| p.to_ascii_lowercase())
                .as_deref(),
            Some("h3" | "http3" | "quic")
        );
        Ok(Some(Self {
            host,
            port,
            use_h3,
            sni: var("KAISEN_PROXY_SNI"),
            username: var("KAISEN_PROXY_USER"),
            password: var("KAISEN_PROXY_PASS"),
            doh_url: var("KAISEN_DOH_URL"),
        }))
    }

    pub fn require() -> Result<Self, Box<dyn Error>> {
        Self::load()?.ok_or_else(|| "KAISEN_PROXY_HOST is required (set in .env or shell)".into())
    }

    pub fn profile(&self, name: &str) -> ProxyProfile {
        ProxyProfile {
            name: name.to_string(),
            host: self.host.clone(),
            port: self.port,
            protocol: if self.use_h3 {
                ProxyProtocol::Http3
            } else {
                ProxyProtocol::Http2
            },
            sni: self.sni.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            dialer_proxy: None,
            doh_url: self.doh_url.clone(),
        }
    }
}
