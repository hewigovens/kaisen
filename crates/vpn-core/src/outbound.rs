use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

#[async_trait]
pub trait UdpSocketLike: Send + Sync {
    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

#[async_trait]
impl UdpSocketLike for UdpSocket {
    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> io::Result<usize> {
        match target {
            TargetAddr::Ip(addr) => UdpSocket::send_to(self, buf, addr).await,
            TargetAddr::Domain(host, port) => {
                UdpSocket::send_to(self, buf, (host.as_str(), port)).await
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }
}

/// UDP socket pre-resolved and bound to a single peer address so domain-routed or
/// port-forwarded flows resolve once (matching the socket's IPv4/IPv6 family) and
/// use connected `send`/`recv` instead of `send_to`.
pub struct ResolvedUdpSocket {
    inner: UdpSocket,
    peer: SocketAddr,
}

impl ResolvedUdpSocket {
    pub fn new(inner: UdpSocket, peer: SocketAddr) -> Self {
        Self { inner, peer }
    }
}

#[async_trait]
impl UdpSocketLike for ResolvedUdpSocket {
    async fn send_to(&self, buf: &[u8], _target: TargetAddr) -> io::Result<usize> {
        self.inner.send(buf).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let n = self.inner.recv(buf).await?;
        Ok((n, self.peer))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(addr) => addr.port(),
            TargetAddr::Domain(_, port) => *port,
        }
    }

    pub fn authority(&self) -> String {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            TargetAddr::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            TargetAddr::Ip(addr) => Some(addr.ip()),
            TargetAddr::Domain(_, _) => None,
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

/// Platform hook to protect outbound sockets from being routed back into the VPN TUN.
/// - Android: calls `VpnService.protect(fd)` via `protect_fd`.
/// - Windows / macOS CLI: optionally binds outbound sockets to a physical interface index
///   via `IP_UNICAST_IF` / `IP_BOUND_IF`.
/// - iOS: no-op (`NEPacketTunnelProvider` uses scoped interfaces).
pub trait SocketProtector: Send + Sync {
    fn protect_fd(&self, _fd: i32) -> bool {
        true
    }

    fn bind_interface_index(&self) -> Option<u32> {
        None
    }
}

/// Apply platform socket protection (Android `protect_fd` and/or OS interface binding)
/// before `connect()` or `bind()`.
pub(crate) fn protect_socket(
    socket: &Socket,
    is_v6: bool,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<()> {
    let Some(p) = protector else {
        return Ok(());
    };

    #[cfg(unix)]
    {
        let fd = socket.as_raw_fd();
        if !p.protect_fd(fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SocketProtector::protect_fd({fd}) returned false"),
            ));
        }

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let Some(if_index) = p.bind_interface_index().and_then(std::num::NonZeroU32::new) {
            if is_v6 {
                socket.bind_device_by_index_v6(Some(if_index))?;
            } else {
                socket.bind_device_by_index_v4(Some(if_index))?;
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let _ = is_v6;
    }

    #[cfg(windows)]
    {
        if let Some(if_index) = p.bind_interface_index() {
            use windows_sys::Win32::Networking::WinSock::{
                setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
                SOCKET_ERROR,
            };
            let raw = socket.as_raw_socket() as SOCKET;
            // Windows IP_UNICAST_IF expects network byte order; IPV6_UNICAST_IF expects host byte order.
            let (level, optname, val) = if is_v6 {
                (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
            } else {
                (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
            };
            let rc = unsafe {
                setsockopt(
                    raw,
                    level,
                    optname,
                    (&val as *const u32).cast::<u8>(),
                    std::mem::size_of::<u32>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(io::Error::last_os_error());
            }
        }
    }

    Ok(())
}

#[derive(Debug, Default)]
pub struct NoopSocketProtector;

impl SocketProtector for NoopSocketProtector {
    fn protect_fd(&self, _fd: i32) -> bool {
        true
    }
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>>;

    async fn dial_udp(&self, _target: TargetAddr) -> io::Result<Box<dyn UdpSocketLike>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("outbound '{}' does not support UDP", self.name()),
        ))
    }

    /// Optionally pre-establish a pooled upstream session after tunnel start or network change.
    async fn prewarm(&self) {}

    /// Called when the OS reports a network interface change (e.g., Wi-Fi <-> Cellular).
    fn on_network_changed(&self) {}

    /// Called when the tunnel engine stops so stateful outbounds can shut down cleanly.
    async fn shutdown(&self) {}
}

/// Create a non-blocking TCP connection using `socket2`, invoking `protector` before `connect()`.
pub async fn connect_tcp_protected(
    addr: SocketAddr,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_nodelay(true)?;

    protect_socket(&socket, addr.is_ipv6(), protector)?;

    let std_stream: std::net::TcpStream = match socket.connect(&addr.into()) {
        Ok(()) => socket.into(),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => socket.into(),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => socket.into(),
        Err(e) => return Err(e),
    };

    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

/// Bind a non-blocking UDP socket and protect it against VPN routing loops
/// before binding/sending. Shared by `DirectOutbound`, QUIC (`H3ProxyOutbound`),
/// and future UDP transports (e.g. WireGuard).
pub fn bind_udp_protected(
    is_ipv6: bool,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<std::net::UdpSocket> {
    let bind_addr: SocketAddr = if is_ipv6 {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    protect_socket(&socket, is_ipv6, protector)?;
    socket.bind(&bind_addr.into())?;
    Ok(socket.into())
}

/// Direct outbound that connects straight to the resolved target address.
pub struct DirectOutbound {
    name: String,
    protector: Option<Arc<dyn SocketProtector>>,
}

impl DirectOutbound {
    pub fn new(protector: Option<Arc<dyn SocketProtector>>) -> Self {
        Self {
            name: "direct".to_string(),
            protector,
        }
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let addrs: Vec<SocketAddr> = match target {
            TargetAddr::Ip(addr) => vec![addr],
            TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect(),
        };

        let mut last_err = None;
        for addr in addrs {
            match connect_tcp_protected(addr, self.protector.as_deref()).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses")
        }))
    }

    async fn dial_udp(&self, target: TargetAddr) -> io::Result<Box<dyn UdpSocketLike>> {
        let peer: SocketAddr = match target {
            TargetAddr::Ip(addr) => addr,
            TargetAddr::Domain(host, port) => {
                let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                    .await?
                    .collect();
                // Prefer IPv4 first on dual-stack mobile networks where IPv6 UDP may be blackholed.
                addrs.sort_by_key(|a| a.is_ipv6());
                addrs.into_iter().next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved UDP addresses")
                })?
            }
        };
        let std_udp = bind_udp_protected(peer.is_ipv6(), self.protector.as_deref())?;
        let udp = UdpSocket::from_std(std_udp)?;
        udp.connect(peer).await?;
        Ok(Box::new(ResolvedUdpSocket { inner: udp, peer }))
    }
}
