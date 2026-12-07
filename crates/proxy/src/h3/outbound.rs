use super::framing::{
    encode_connect_headers_frame, encode_control_settings, read_connect_response_status,
};
use super::stream::H3TunnelStream;
use crate::config::{H2ProxyConfig, DEFAULT_USER_AGENT};
use crate::pool::SessionPool;
use crate::tls;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{
    bind_udp_protected, AsyncReadWrite, Outbound, SocketProtector, TargetAddr,
};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const H3_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(2);
const H3_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const H3_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const H3_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const H3_CONN_WINDOW: u32 = 4 * 1024 * 1024;
const H3_UDP_SOCK_BUF_SIZE: usize = 2 * 1024 * 1024;
/// Upper bound for QUIC MTU discovery. Some paths (e.g. a 1460-byte cloud MTU) pass the
/// 1452-byte probe but then drop a share of full-size packets, which collapses the congestion
/// window on upload; 1350 is the datagram size Chrome and Cloudflare use on the public internet.
const H3_MAX_UDP_PAYLOAD: u16 = 1350;

/// Why an H3 dial failed, so `AutoProxyOutbound` can tell a QUIC problem from a target problem.
pub(crate) enum H3DialError {
    /// The QUIC session is gone; a fresh one may still work.
    SessionDead(io::Error),
    /// QUIC failed or went silent while the session still looks open.
    Transport(io::Error),
    /// The proxy was reachable over QUIC, so the failure is its answer for this target.
    Target(io::Error),
}

impl From<H3DialError> for io::Error {
    fn from(err: H3DialError) -> Self {
        match err {
            H3DialError::SessionDead(err)
            | H3DialError::Transport(err)
            | H3DialError::Target(err) => err,
        }
    }
}

struct PooledH3 {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    /// Must remain open (never finished) for the lifetime of the HTTP/3 connection (RFC 9114 §6.2.1).
    _control_send: quinn::SendStream,
}

impl PooledH3 {
    fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
        self.endpoint.close(0u32.into(), reason);
    }
}

/// Multiplexed HTTP/3 (QUIC) `CONNECT` proxy outbound (RFC 9114 §4.4).
///
/// Uses `quinn` directly with compact RFC 9114 + RFC 9204 (static QPACK) framing:
/// - Strictly omits `:scheme` and `:path` on `CONNECT` (compatible with `quic-go/http3` / Liner / Caddy)
/// - Sends client Control + `SETTINGS` and immediately opens `CONNECT` streams without waiting
///   for server `SETTINGS` (saves 1 RTT, matching Liner's `dialer_http3.go`)
/// - Protects the underlying UDP socket via `SocketProtector` before binding/sending
pub struct H3ProxyOutbound {
    config: H2ProxyConfig,
    protector: Option<Arc<dyn SocketProtector>>,
    tls_config: Arc<rustls::ClientConfig>,
    pool: SessionPool<Arc<PooledH3>>,
    connect_timeout: Duration,
}

impl H3ProxyOutbound {
    pub fn new(
        config: H2ProxyConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        crate::ensure_crypto_provider();
        let tls_config = Arc::new(tls::client_config(config.custom_roots.as_ref(), b"h3")?);
        Ok(Self {
            config,
            protector,
            tls_config,
            pool: SessionPool::new(),
            connect_timeout: H3_CONNECT_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub(crate) async fn ensure_session(&self) -> io::Result<()> {
        let _ = self.get_or_connect().await?;
        Ok(())
    }

    pub(crate) fn has_active_session(&self) -> bool {
        self.pool
            .has_live(|p| p.connection.close_reason().is_none())
    }

    fn invalidate_pool(&self) {
        self.pool
            .on_network_changed(|old| old.close(b"network changed"));
    }

    async fn get_or_connect(&self) -> io::Result<(u64, quinn::Connection)> {
        let (session_id, pooled) = self
            .pool
            .get_or_connect(
                |p| p.connection.close_reason().is_none(),
                |old| old.close(b"stale"),
                |_| async move {
                    tokio::time::timeout(H3_CONNECT_TIMEOUT, self.establish_session())
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "QUIC session connect timed out",
                            )
                        })?
                        .map(Arc::new)
                },
            )
            .await?;
        Ok((session_id, pooled.connection.clone()))
    }

    async fn establish_session(&self) -> io::Result<PooledH3> {
        let (endpoint, connection) = self.connect_first_reachable().await?;

        // Open the HTTP/3 unidirectional Control Stream and send SETTINGS immediately
        // without waiting for server SETTINGS (saves 1 RTT, matching Liner).
        let mut control_send = connection
            .open_uni()
            .await
            .map_err(|e| io::Error::other(format!("failed to open H3 control stream: {e}")))?;
        control_send
            .write_all(&encode_control_settings())
            .await
            .map_err(|e| io::Error::other(format!("failed to send H3 SETTINGS: {e}")))?;

        spawn_uni_stream_drain(connection.clone(), self.config.name.clone());

        info!(proxy = %self.config.name, "H3 proxy session established");
        Ok(PooledH3 {
            endpoint,
            connection,
            _control_send: control_send,
        })
    }

    /// Tries each resolved proxy address in turn and returns the first QUIC connection.
    async fn connect_first_reachable(&self) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
        let sni = self
            .config
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.host);

        let mut last_err = None;
        for proxy_addr in self.resolve_proxy_addrs().await? {
            info!(
                proxy = %self.config.name,
                host = %self.config.host,
                port = self.config.port,
                remote_addr = %proxy_addr,
                sni = %sni,
                "establishing QUIC+H3 session"
            );
            match self.connect_single_addr(proxy_addr, sni).await {
                Ok(pair) => return Ok(pair),
                Err(e) => {
                    warn!(proxy = %self.config.name, %proxy_addr, error = %e, "QUIC connect attempt failed");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("failed to connect to H3 proxy")))
    }

    async fn connect_single_addr(
        &self,
        proxy_addr: SocketAddr,
        sni: &str,
    ) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
        let std_udp = bind_udp_protected(proxy_addr.is_ipv6(), self.protector.as_deref())?;
        let sock_ref = socket2::SockRef::from(&std_udp);
        let _ = sock_ref.set_recv_buffer_size(H3_UDP_SOCK_BUF_SIZE);
        let _ = sock_ref.set_send_buffer_size(H3_UDP_SOCK_BUF_SIZE);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime available for quinn"))?;
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_udp, runtime)
                .map_err(|e| io::Error::other(format!("quinn endpoint error: {e}")))?;

        let quic_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&self.tls_config))
                .map_err(|e| io::Error::other(format!("QUIC TLS config error: {e}")))?;

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport_config()));
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(proxy_addr, sni)
            .map_err(|e| io::Error::other(format!("QUIC connect error: {e}")))?;
        match tokio::time::timeout(H3_PER_ADDR_TIMEOUT, connecting).await {
            Ok(Ok(conn)) => Ok((endpoint, conn)),
            Ok(Err(e)) => {
                endpoint.close(0u32.into(), b"handshake failed");
                Err(io::Error::other(format!("QUIC handshake failed: {e}")))
            }
            Err(_) => {
                endpoint.close(0u32.into(), b"handshake timeout");
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "QUIC handshake timed out",
                ))
            }
        }
    }

    async fn try_connect_once(
        &self,
        conn: &quinn::Connection,
        authority: &str,
        auth_header: Option<&[u8]>,
    ) -> Result<Box<dyn AsyncReadWrite>, H3DialError> {
        let session_error = |err: io::Error| {
            if conn.close_reason().is_some() {
                H3DialError::SessionDead(err)
            } else {
                H3DialError::Transport(err)
            }
        };
        let datagrams_before = conn.stats().udp_rx.datagrams;

        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| {
            H3DialError::SessionDead(io::Error::other(format!("H3 open_bi error: {e}")))
        })?;

        let headers_frame =
            encode_connect_headers_frame(authority, DEFAULT_USER_AGENT, auth_header);
        if let Err(err) = send.write_all(&headers_frame).await {
            return Err(session_error(io::Error::other(format!(
                "H3 CONNECT write error: {err}"
            ))));
        }

        let status = match tokio::time::timeout(
            self.connect_timeout,
            read_connect_response_status(&mut recv),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                let err = session_error(err);
                if !matches!(err, H3DialError::SessionDead(_)) {
                    let _ = send.reset(0u32.into());
                }
                return Err(err);
            }
            Err(_) => {
                let _ = send.reset(0u32.into());
                // A reachable proxy acknowledges the request packet at once, even while it is
                // still dialing the target. No datagram at all means QUIC stopped getting through.
                let proxy_reachable = conn.stats().udp_rx.datagrams > datagrams_before;
                let err = io::Error::new(io::ErrorKind::TimedOut, "H3 CONNECT response timed out");
                return Err(if proxy_reachable {
                    H3DialError::Target(err)
                } else {
                    H3DialError::Transport(err)
                });
            }
        };

        if status != 200 {
            let _ = send.finish();
            return Err(H3DialError::Target(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "H3 proxy '{}' rejected CONNECT {authority} with status {status}",
                    self.config.name
                ),
            )));
        }

        Ok(Box::new(H3TunnelStream::new(send, recv)))
    }

    pub(crate) async fn dial(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn AsyncReadWrite>, H3DialError> {
        let authority = target.authority();
        let auth_header = self.config.proxy_auth_header();
        let mut last_err = None;
        for attempt in 0..2 {
            let (session_id, conn) = self
                .get_or_connect()
                .await
                .map_err(H3DialError::Transport)?;
            match self
                .try_connect_once(
                    &conn,
                    &authority,
                    auth_header.as_ref().map(|v| v.as_bytes()),
                )
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(H3DialError::SessionDead(err)) => {
                    warn!(proxy = %self.config.name, attempt, error = %err, "H3 session dead; resetting");
                    self.pool
                        .evict_if(session_id, |old| old.close(b"reset"))
                        .await;
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(H3DialError::SessionDead(
            last_err.unwrap_or_else(|| io::Error::other("H3 CONNECT failed")),
        ))
    }

    async fn resolve_proxy_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.config.host.parse::<std::net::IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.config.port)]);
        }

        let mut addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((self.config.host.as_str(), self.config.port))
                .await?
                .collect();
        // Prefer IPv4 first on dual-stack mobile networks, keeping IPv6 as fallback (NAT64/IPv6-only).
        addrs.sort_by_key(|a| a.is_ipv6());
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS returned no addresses for proxy {}", self.config.host),
            ));
        }
        Ok(addrs)
    }
}

#[async_trait]
impl Outbound for H3ProxyOutbound {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        Ok(self.dial(&target).await?)
    }

    async fn prewarm(&self) {
        let _ = self.ensure_session().await;
    }

    fn on_network_changed(&self) {
        self.invalidate_pool();
    }

    async fn shutdown(&self) {
        if let Some(old) = self.pool.take_and_bump().await {
            old.close(b"shutdown");
        }
    }
}

fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        H3_IDLE_TIMEOUT
            .try_into()
            .expect("idle timeout fits quinn VarInt"),
    ));
    transport.keep_alive_interval(Some(H3_KEEPALIVE_INTERVAL));
    transport.stream_receive_window(H3_STREAM_WINDOW.into());
    transport.receive_window(H3_CONN_WINDOW.into());
    transport.send_window(H3_CONN_WINDOW.into());
    let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
    mtu_discovery.upper_bound(H3_MAX_UDP_PAYLOAD);
    transport.mtu_discovery_config(Some(mtu_discovery));
    transport
}

/// Reads and discards the server's unidirectional streams (Control / QPACK) so they never stall
/// on flow control.
fn spawn_uni_stream_drain(connection: quinn::Connection, proxy_name: String) {
    tokio::spawn(async move {
        while let Ok(mut recv) = connection.accept_uni().await {
            tokio::spawn(async move {
                let mut scratch = [0u8; 512];
                while let Ok(Some(_)) = recv.read(&mut scratch).await {}
            });
        }
        debug!(proxy = %proxy_name, "H3 connection closed");
    });
}
