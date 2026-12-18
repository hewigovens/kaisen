use kaisen_settings::{PortForward, ProxyProtocol, RuleActionKind, RuleKind};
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
    pub dialer_proxy: Option<String>,
    pub doh_url: Option<String>,
}

#[uniffi::remote(Enum)]
pub enum RuleKind {
    DomainExact,
    DomainSuffix,
    IpCidr,
    GeoIp,
}

#[uniffi::remote(Enum)]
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
    pub target_proxy: Option<String>,
}

#[uniffi::remote(Record)]
pub struct PortForward {
    pub virtual_port: u16,
    pub local_port: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KaisenConfig {
    pub localhost_cidr: Option<String>,
    pub localhost_ports: Vec<u16>,
    pub port_forwards: Vec<PortForward>,
    pub tailnet_proxy: Option<ProxyProfile>,
    pub default_proxy: Option<ProxyProfile>,
    pub proxy_profiles: Vec<ProxyProfile>,
    pub default_proxy_name: Option<String>,
    pub rules: Vec<RoutingRuleConfig>,
    pub geoip_db_path: Option<String>,
    pub bypass_domains: Vec<String>,
    pub tailscale_auth_key: Option<String>,
    pub tailscale_hostname: Option<String>,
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
