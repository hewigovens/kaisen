use kaisen_proxy::ProxyProtocol;
use kaisen_vpn_core::outbound::SocketProtector as CoreSocketProtector;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KaisenError {
    #[error("invalid configuration: {reason}")]
    InvalidConfig { reason: String },
    #[error("tunnel already running")]
    AlreadyRunning,
    #[error("failed to start tunnel: {reason}")]
    StartFailed { reason: String },
    #[error("runtime initialization failed: {reason}")]
    RuntimeFailed { reason: String },
}

impl KaisenError {
    pub(crate) fn invalid_config(reason: impl Into<String>) -> Self {
        Self::InvalidConfig {
            reason: reason.into(),
        }
    }
}

/// Trims an optional setting and treats a blank one as unset.
pub(crate) fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

#[uniffi::remote(Enum)]
pub enum ProxyProtocol {
    Http2,
    Http3,
    Auto,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyProfile {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Optional name of another `ProxyProfile` to dial through (HTTP/2 proxy-to-proxy chaining;
    /// not supported when `protocol == ProxyProtocol::Http3` since QUIC uses UDP).
    pub dialer_proxy: Option<String>,
    /// Optional DNS-over-HTTPS URL (e.g. `https://phus.lu/dns-query`).
    pub doh_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RuleKind {
    DomainExact,
    DomainSuffix,
    IpCidr,
    GeoIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RuleActionKind {
    Direct,
    Tailnet,
    Proxy,
    Reject,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RoutingRuleConfig {
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleActionKind,
    /// Optional target proxy name when `action == RuleActionKind::Proxy`.
    /// When `None` or empty, routes to the default proxy.
    pub target_proxy: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PortForward {
    pub virtual_port: u16,
    pub local_port: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KaisenConfig {
    /// Virtual subnet bridged to loopback (e.g. "10.7.0.0/24"). `None` turns Localhost off: no
    /// loopback bridge, port forwards, local host names, or L3 reflector.
    pub localhost_cidr: Option<String>,
    /// Extra destination ports routed to the loopback bridge.
    pub localhost_ports: Vec<u16>,
    /// Optional port remappings (`virtual_port -> 127.0.0.1:local_port`).
    pub port_forwards: Vec<PortForward>,
    /// Optional HTTP proxy profile dedicated to Tailnet traffic (`100.64.0.0/10`, `*.ts.net`)
    /// and Tailscale controlplane/DERP transport.
    pub tailnet_proxy: Option<ProxyProfile>,
    /// Optional HTTP proxy profile for general internet traffic.
    pub default_proxy: Option<ProxyProfile>,
    /// Additional named HTTP proxy profiles (used for proxy chaining and per-rule routing).
    pub proxy_profiles: Vec<ProxyProfile>,
    /// Optional default proxy name in `proxy_profiles` (takes precedence over `default_proxy`).
    pub default_proxy_name: Option<String>,
    /// Ordered custom routing rules evaluated after Localhost / Tailnet / LAN rules.
    pub rules: Vec<RoutingRuleConfig>,
    /// Optional path to a compact `KGEO` binary GeoIP database (`geoip.bin`).
    pub geoip_db_path: Option<String>,
    /// Additional domains that bypass the proxy and connect directly.
    pub bypass_domains: Vec<String>,
    /// Optional Tailscale Auth Key (`tskey-auth-...`) for `native-tailscale`.
    pub tailscale_auth_key: Option<String>,
    /// Optional Tailscale hostname (e.g. "kaisen-iphone", "kaisen-seeker").
    pub tailscale_hostname: Option<String>,
    /// Platform-specific writable state directory for `native-tailscale`.
    pub state_dir: Option<String>,
}

#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct TunnelStats {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_tcp_sessions: u64,
    pub total_tcp_sessions: u64,
    pub dns_queries: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConnectionEvent {
    pub timestamp: u64,
    pub target: String,
    pub route: String,
    pub outbound: String,
    pub active: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DnsQueryEvent {
    pub timestamp: u64,
    pub domain: String,
}

#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct TrafficDetails {
    pub stats: TunnelStats,
    pub active_connections: Vec<ConnectionEvent>,
    pub recent_connections: Vec<ConnectionEvent>,
    pub recent_dns: Vec<DnsQueryEvent>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyValidationResult {
    pub ok: bool,
    pub latency_ms: u32,
    pub message: String,
    pub resolved_protocol: ProxyProtocol,
}

/// Platform callback for protecting outbound sockets from VPN routing loops.
/// No-op on iOS; delegates to `VpnService.protect(fd)` on Android.
#[uniffi::export(callback_interface)]
pub trait SocketProtector: Send + Sync {
    fn protect_fd(&self, fd: i32) -> bool;
}

pub(crate) struct FfiProtectorAdapter {
    pub(crate) inner: Box<dyn SocketProtector>,
}

impl CoreSocketProtector for FfiProtectorAdapter {
    fn protect_fd(&self, fd: i32) -> bool {
        self.inner.protect_fd(fd)
    }
}
