use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use http::HeaderValue;
use kaisen_vpn_core::outbound::ProxyServer;
use rustls::RootCertStore;
use std::sync::Arc;

/// Transport protocol for an HTTP `CONNECT` proxy profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ProxyProtocol {
    #[default]
    Http2,
    Http3,
    /// Prefer HTTP/3 (QUIC), transparently falling back to HTTP/2 when QUIC is unavailable.
    Auto,
}

/// Sent on proxy and DoH requests so they blend in with ordinary browser traffic.
pub(crate) const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Flow-control window sizes for HTTP/2 streams and connections.
pub const H2_INITIAL_STREAM_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
pub const H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct H2ProxyConfig {
    pub name: String,
    pub host: String,
    pub port: u16,
    /// Optional SNI override; defaults to `host`.
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Optional custom root certificate store (primarily for private CAs / testing).
    pub custom_roots: Option<Arc<RootCertStore>>,
}

impl From<ProxyServer> for H2ProxyConfig {
    fn from(server: ProxyServer) -> Self {
        Self {
            name: server.name,
            host: server.host,
            port: server.port,
            sni: server.sni,
            username: server.username,
            password: server.password,
            custom_roots: None,
        }
    }
}

impl H2ProxyConfig {
    pub fn new(name: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
            port,
            sni: None,
            username: None,
            password: None,
            custom_roots: None,
        }
    }

    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    pub(crate) fn proxy_auth_header(&self) -> Option<HeaderValue> {
        let user = self.username.as_deref()?;
        let pass = self.password.as_deref().unwrap_or("");
        let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        HeaderValue::from_str(&format!("Basic {encoded}")).ok()
    }
}
