use async_trait::async_trait;
use kaisen_vpn_core::outbound::{
    AsyncReadWrite, Outbound, ResolvedUdpSocket, TargetAddr, UdpSocketLike,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::{TcpStream, UdpSocket};
use tracing::debug;

pub const DEFAULT_LOCALHOST_CIDR: &str = "10.7.0.0/24";

#[derive(Debug, Clone)]
pub struct LocalhostConfig {
    /// Virtual subnet intercepted for local loopback bridging (e.g., `10.7.0.0/24`).
    pub cidr: String,
    /// Local loopback IP to bridge connections to (defaults to `127.0.0.1`).
    pub loopback_ip: IpAddr,
    /// Optional port remapping: `virtual_port -> local_port`.
    pub port_forwards: HashMap<u16, u16>,
}

impl Default for LocalhostConfig {
    fn default() -> Self {
        Self {
            cidr: DEFAULT_LOCALHOST_CIDR.to_string(),
            loopback_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_forwards: HashMap::new(),
        }
    }
}

/// Outbound implementing local loopback bridging (`10.7.0.0/24` -> `127.0.0.1:<port>`).
pub struct LocalhostOutbound {
    name: String,
    config: LocalhostConfig,
}

impl LocalhostOutbound {
    pub fn new(config: LocalhostConfig) -> Self {
        Self {
            name: "localhost".to_string(),
            config,
        }
    }

    pub fn resolve_local_addr(&self, target: &TargetAddr) -> SocketAddr {
        let port = target.port();
        let mapped_port = self
            .config
            .port_forwards
            .get(&port)
            .copied()
            .unwrap_or(port);
        SocketAddr::new(self.config.loopback_ip, mapped_port)
    }
}

#[async_trait]
impl Outbound for LocalhostOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let local_addr = self.resolve_local_addr(&target);
        debug!(%target, %local_addr, "localhost bridging TCP to loopback");
        let stream = TcpStream::connect(local_addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, target: TargetAddr) -> io::Result<Box<dyn UdpSocketLike>> {
        let local_addr = self.resolve_local_addr(&target);
        debug!(%target, %local_addr, "localhost bridging UDP to loopback");
        let bind_addr: SocketAddr = match local_addr {
            SocketAddr::V4(_) => "127.0.0.1:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::1]:0".parse().unwrap(),
        };
        let udp = UdpSocket::bind(bind_addr).await?;
        udp.connect(local_addr).await?;
        Ok(Box::new(ResolvedUdpSocket::new(udp, local_addr)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_localhost_port_forward_and_loopback_bridge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let actual_port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let mut cfg = LocalhostConfig::default();
        cfg.port_forwards.insert(8080, actual_port);
        let outbound = LocalhostOutbound::new(cfg);

        let mut stream = outbound
            .dial_tcp(TargetAddr::Ip("10.7.0.1:8080".parse().unwrap()))
            .await
            .unwrap();
        stream.write_all(b"jit-ping").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"jit-ping");
    }

    #[tokio::test]
    async fn test_localhost_udp_port_forward_and_loopback_bridge() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let actual_port = echo.local_addr().unwrap().port();

        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let mut cfg = LocalhostConfig::default();
        cfg.port_forwards.insert(9090, actual_port);
        let outbound = LocalhostOutbound::new(cfg);

        let virtual_target = TargetAddr::Ip("10.7.0.1:9090".parse().unwrap());
        let sock = outbound.dial_udp(virtual_target.clone()).await.unwrap();
        // Passing the virtual target must still deliver to 127.0.0.1:actual_port (no EISCONN).
        sock.send_to(b"udp-jit", virtual_target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"udp-jit");
    }
}
