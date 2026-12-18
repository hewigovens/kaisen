use super::protect::SocketProtector;
use super::traits::Outbound;
use std::io;
use std::sync::Arc;

pub struct ProxyServer {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub trait ProxyFactory: Send + Sync {
    // Error messages are shown to the user as-is, so include the profile name and reason.
    fn build(
        &self,
        server: ProxyServer,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Arc<dyn Outbound>>;
}
