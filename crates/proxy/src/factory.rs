use crate::auto::AutoProxyOutbound;
use crate::config::H2ProxyConfig;
use crate::h2::H2ProxyOutbound;
use crate::h3::H3ProxyOutbound;
use kaisen_vpn_core::outbound::{Outbound, ProxyFactory, ProxyServer, SocketProtector};
use std::io;
use std::sync::Arc;

pub struct Http2Factory;
pub struct Http3Factory;
/// HTTP/3, falling back to HTTP/2.
pub struct AutoFactory;

impl ProxyFactory for Http2Factory {
    fn build(
        &self,
        server: ProxyServer,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Arc<dyn Outbound>> {
        built("HTTP/2", server, |config| {
            H2ProxyOutbound::with_dialer(config, protector, dialer)
        })
    }
}

impl ProxyFactory for Http3Factory {
    fn build(
        &self,
        server: ProxyServer,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Arc<dyn Outbound>> {
        if dialer.is_some() {
            return Err(refused(format!(
                "HTTP/3 (QUIC) proxy '{}' cannot chain through another dialer_proxy (QUIC uses UDP)",
                server.name
            )));
        }
        built("HTTP/3", server, |config| {
            H3ProxyOutbound::new(config, protector)
        })
    }
}

impl ProxyFactory for AutoFactory {
    fn build(
        &self,
        server: ProxyServer,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Arc<dyn Outbound>> {
        if dialer.is_some() {
            return Err(refused(format!(
                "Auto (H3 -> H2) proxy '{}' cannot chain through another dialer_proxy",
                server.name
            )));
        }
        built("Auto", server, |config| {
            AutoProxyOutbound::new(config, protector)
        })
    }
}

fn refused(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn built<O: Outbound + 'static>(
    label: &str,
    server: ProxyServer,
    make: impl FnOnce(H2ProxyConfig) -> io::Result<O>,
) -> io::Result<Arc<dyn Outbound>> {
    let name = server.name.clone();
    match make(server.into()) {
        Ok(outbound) => Ok(Arc::new(outbound)),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("failed to initialize {label} proxy '{name}': {e}"),
        )),
    }
}
