use kaisen_vpn_core::outbound::SocketProtector as CoreSocketProtector;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KaisenError {
    #[error("invalid configuration: {message}")]
    InvalidConfig { message: String },
    #[error("tunnel already running")]
    AlreadyRunning,
    #[error("failed to start tunnel: {message}")]
    StartFailed { message: String },
    #[error("runtime initialization failed: {message}")]
    RuntimeFailed { message: String },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyProfile {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PortForward {
    pub virtual_port: u16,
    pub local_port: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KaisenConfig {
    /// Local loopback virtual subnet CIDR (e.g. "10.7.0.0/24").
    pub local_dev_cidr: String,
    /// Optional extra destination ports routed to LocalDevOutbound.
    pub local_dev_ports: Vec<u16>,
    /// Optional port remappings (`virtual_port -> 127.0.0.1:local_port`).
    pub port_forwards: Vec<PortForward>,
    /// Optional HTTP/2 proxy profile dedicated to Tailnet traffic (`100.64.0.0/10`, `*.ts.net`).
    pub tailnet_proxy: Option<ProxyProfile>,
    /// Optional HTTP/2 proxy profile for general internet traffic.
    pub default_proxy: Option<ProxyProfile>,
    /// Additional domains that bypass the proxy and connect directly.
    pub bypass_domains: Vec<String>,
    /// Optional Tailscale Auth Key (`tskey-auth-...`) for `native-tailscale`.
    pub tailscale_auth_key: Option<String>,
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
