use super::protect::SocketProtector;
use super::traits::Outbound;
use std::io;
use std::sync::Arc;

/// A proxy server as the app describes it, whatever protocol reaches it.
pub struct ProxyServer {
    /// The profile's name, which its outbound reports as its own.
    pub name: String,
    pub host: String,
    pub port: u16,
    /// TLS server name, when it is not `host`.
    pub sni: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// One proxy protocol. Protocols are compiled in, never loaded at run time, because iOS may not
/// run code that was not in the reviewed app: a build has the ones its FFI bridge lists.
pub trait ProxyFactory: Send + Sync {
    /// Builds the outbound that reaches `server`, through `dialer` when there is one. An error is
    /// shown to the user as it is, so its message names the profile and the reason.
    fn build(
        &self,
        server: ProxyServer,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Arc<dyn Outbound>>;
}
