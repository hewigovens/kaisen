use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use tokio::net::TcpStream;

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
fn protect_socket(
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
