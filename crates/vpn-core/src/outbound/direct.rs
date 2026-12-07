use super::protect::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use super::target::TargetAddr;
use super::traits::{AsyncReadWrite, Outbound, UdpSocketLike};
use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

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
