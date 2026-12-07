use super::target::TargetAddr;
use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

#[async_trait]
pub trait UdpSocketLike: Send + Sync {
    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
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
