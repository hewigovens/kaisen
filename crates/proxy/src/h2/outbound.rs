use super::stream::H2TunnelStream;
use crate::config::{
    H2ProxyConfig, DEFAULT_USER_AGENT, H2_INITIAL_CONNECTION_WINDOW_SIZE,
    H2_INITIAL_STREAM_WINDOW_SIZE,
};
use crate::pool::SessionPool;
use crate::tls;
use async_trait::async_trait;
use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Uri};
use kaisen_vpn_core::outbound::{
    connect_tcp_protected, AsyncReadWrite, Outbound, SocketProtector, TargetAddr,
};
use rustls_pki_types::ServerName;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

/// Multiplexed HTTP/2 `CONNECT` proxy outbound (RFC 9110 §9.3.6).
/// Supports optional upstream `dialer` for N-hop proxy-to-proxy chaining.
pub struct H2ProxyOutbound {
    config: H2ProxyConfig,
    tls_connector: TlsConnector,
    protector: Option<Arc<dyn SocketProtector>>,
    dialer: Option<Arc<dyn Outbound>>,
    pool: SessionPool<SendRequest<Bytes>>,
    stream_connect_timeout: Duration,
}

const H2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const H2_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(4);
const H2_STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

impl H2ProxyOutbound {
    pub fn new(
        config: H2ProxyConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        Self::with_dialer(config, protector, None)
    }

    pub fn with_dialer(
        config: H2ProxyConfig,
        protector: Option<Arc<dyn SocketProtector>>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> io::Result<Self> {
        let tls_config = tls::client_config(config.custom_roots.as_ref(), b"h2")?;

        Ok(Self {
            config,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            protector,
            dialer,
            pool: SessionPool::new(),
            stream_connect_timeout: H2_STREAM_CONNECT_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub(super) fn with_stream_connect_timeout(mut self, timeout: Duration) -> Self {
        self.stream_connect_timeout = timeout;
        self
    }

    async fn get_or_connect(&self) -> io::Result<(u64, SendRequest<Bytes>)> {
        self.pool
            .get_or_connect(
                |_| true,
                |_| {},
                |session_id| async move {
                    tokio::time::timeout(
                        H2_CONNECT_TIMEOUT,
                        self.establish_h2_connection(session_id),
                    )
                    .await
                    .map_err(|_| {
                        warn!(
                            proxy = %self.config.name,
                            timeout_secs = H2_CONNECT_TIMEOUT.as_secs(),
                            "timed out establishing TLS+H2 session"
                        );
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "H2 proxy '{}' connect timed out after {}s",
                                self.config.name,
                                H2_CONNECT_TIMEOUT.as_secs()
                            ),
                        )
                    })?
                },
            )
            .await
    }

    pub(crate) async fn ensure_session(&self) -> io::Result<()> {
        let _ = self.get_or_connect().await?;
        Ok(())
    }

    async fn establish_h2_connection(&self, session_id: u64) -> io::Result<SendRequest<Bytes>> {
        let transport = self.connect_transport().await?;
        let tls_stream = self.tls_handshake(transport).await?;

        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(H2_INITIAL_STREAM_WINDOW_SIZE)
            .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW_SIZE);

        let (send_request, connection) = builder.handshake(tls_stream).await.map_err(|e| {
            warn!(proxy = %self.config.name, error = %e, "h2 handshake failed");
            io::Error::other(format!("h2 handshake failed: {e}"))
        })?;

        info!(proxy = %self.config.name, "H2 proxy session established");

        let evictor = self.pool.evictor();
        let proxy_name = self.config.name.clone();
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                warn!(proxy = %proxy_name, error = %err, "h2 connection closed with error");
            } else {
                debug!(proxy = %proxy_name, "h2 connection closed cleanly");
            }
            evictor.evict(session_id).await;
        });

        Ok(send_request)
    }

    /// Opens the byte stream to the proxy: through the upstream proxy when chained, else direct TCP.
    async fn connect_transport(&self) -> io::Result<Box<dyn AsyncReadWrite>> {
        let Some(upstream) = &self.dialer else {
            return Ok(Box::new(self.connect_tcp().await?));
        };
        let target = match self.config.host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, self.config.port)),
            Err(_) => TargetAddr::Domain(self.config.host.clone(), self.config.port),
        };
        debug!(
            proxy = %self.config.name,
            via = upstream.name(),
            %target,
            "dialing H2 proxy through upstream proxy"
        );
        upstream.dial_tcp(target).await
    }

    async fn resolve_proxy_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<_> = tokio::net::lookup_host((self.config.host.as_str(), self.config.port))
            .await
            .map_err(|e| {
                warn!(
                    proxy = %self.config.name,
                    host = %self.config.host,
                    port = self.config.port,
                    error = %e,
                    "DNS lookup failed for proxy host"
                );
                e
            })?
            .collect();
        if addrs.is_empty() {
            warn!(
                proxy = %self.config.name,
                host = %self.config.host,
                "DNS returned no addresses for proxy host"
            );
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "failed to resolve proxy {}:{}",
                    self.config.host, self.config.port
                ),
            ));
        }
        Ok(addrs)
    }

    /// Tries each resolved address in turn and returns the first TCP connection.
    async fn connect_tcp(&self) -> io::Result<TcpStream> {
        let mut last_err = None;
        for addr in self.resolve_proxy_addrs().await? {
            match tokio::time::timeout(
                H2_PER_ADDR_TIMEOUT,
                connect_tcp_protected(addr, self.protector.as_deref()),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    let keepalive = socket2::TcpKeepalive::new()
                        .with_time(TCP_KEEPALIVE_IDLE)
                        .with_interval(TCP_KEEPALIVE_INTERVAL);
                    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                    return Ok(stream);
                }
                Ok(Err(e)) => {
                    warn!(proxy = %self.config.name, %addr, error = %e, "TCP connect to proxy failed");
                    last_err = Some(e);
                }
                Err(_) => {
                    warn!(proxy = %self.config.name, %addr, "TCP connect to proxy timed out");
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("TCP connect to {addr} timed out"),
                    ));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("failed to connect to H2 proxy")))
    }

    async fn tls_handshake(
        &self,
        transport: Box<dyn AsyncReadWrite>,
    ) -> io::Result<TlsStream<Box<dyn AsyncReadWrite>>> {
        let sni_host = self.config.sni.as_deref().unwrap_or(&self.config.host);
        info!(
            proxy = %self.config.name,
            host = %self.config.host,
            port = self.config.port,
            sni = %sni_host,
            chained = self.dialer.is_some(),
            "establishing TLS+H2 session"
        );
        let server_name = ServerName::try_from(sni_host.to_owned()).map_err(|e| {
            warn!(proxy = %self.config.name, sni = %sni_host, error = %e, "invalid TLS SNI");
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}"))
        })?;

        let tls_stream = self
            .tls_connector
            .connect(server_name, transport)
            .await
            .map_err(|e| {
                warn!(
                    proxy = %self.config.name,
                    sni = %sni_host,
                    error = %e,
                    "TLS handshake failed"
                );
                e
            })?;
        let negotiated = tls_stream.get_ref().1.alpn_protocol();
        if negotiated != Some(b"h2".as_slice()) {
            let got = negotiated.map(|b| String::from_utf8_lossy(b).into_owned());
            warn!(
                proxy = %self.config.name,
                alpn = ?got,
                "proxy did not negotiate ALPN h2"
            );
            return Err(io::Error::other(format!(
                "proxy did not negotiate ALPN h2 (got {got:?})"
            )));
        }
        Ok(tls_stream)
    }

    fn build_connect_request(&self, target: &TargetAddr) -> io::Result<Request<()>> {
        let authority = target.authority();
        let uri = Uri::builder()
            .authority(authority.as_str())
            .build()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid CONNECT authority '{authority}': {e}"),
                )
            })?;

        let mut req_builder = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header(http::header::HOST, authority.as_str())
            .header(http::header::USER_AGENT, DEFAULT_USER_AGENT);
        if let Some(auth) = self.config.proxy_auth_header() {
            req_builder = req_builder.header(http::header::PROXY_AUTHORIZATION, auth);
        }

        req_builder
            .body(())
            .map_err(|e| io::Error::other(format!("failed to build CONNECT request: {e}")))
    }

    async fn try_dial_once(
        &self,
        sender: SendRequest<Bytes>,
        target: &TargetAddr,
    ) -> io::Result<H2TunnelStream> {
        let request = self.build_connect_request(target)?;
        let timeout = self.stream_connect_timeout;
        let (response, send_stream) = tokio::time::timeout(timeout, async {
            let mut ready = sender
                .ready()
                .await
                .map_err(|e| io::Error::other(format!("h2 sender not ready: {e}")))?;

            let (response_fut, send_stream) = ready
                .send_request(request, false)
                .map_err(|e| io::Error::other(format!("h2 send_request failed: {e}")))?;

            let response = response_fut
                .await
                .map_err(|e| io::Error::other(format!("h2 CONNECT response failed: {e}")))?;
            Ok::<_, io::Error>((response, send_stream))
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("h2 CONNECT timed out after {timeout:?}"),
            )
        })??;

        if response.status() != StatusCode::OK {
            warn!(
                proxy = %self.config.name,
                %target,
                status = %response.status(),
                "h2 proxy rejected CONNECT"
            );
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "h2 proxy rejected CONNECT with status {}",
                    response.status()
                ),
            ));
        }

        let recv_stream = response.into_body();
        Ok(H2TunnelStream::new(recv_stream, send_stream))
    }
}

#[async_trait]
impl Outbound for H2ProxyOutbound {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let (session_id, sender) = self.get_or_connect().await?;
        match self.try_dial_once(sender, &target).await {
            Ok(stream) => Ok(Box::new(stream)),
            // Explicit 4xx/5xx rejection: fail only this stream without rotating the session.
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Err(err),
            // CONNECT timeout: evict the pooled session so a black-holed connection recovers
            // on the next dial (live streams on the old connection stay open), without retrying
            // so an unreachable target only pays one timeout.
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                self.pool.evict_if(session_id, |_| {}).await;
                Err(err)
            }
            Err(first_err) => {
                debug!(
                    proxy = %self.config.name,
                    error = %first_err,
                    "h2 CONNECT failed on pooled connection, reconnecting once"
                );
                self.pool.evict_if(session_id, |_| {}).await;
                let (_session_id2, sender2) = self.get_or_connect().await?;
                let stream = self.try_dial_once(sender2, &target).await?;
                Ok(Box::new(stream))
            }
        }
    }

    async fn prewarm(&self) {
        let _ = self.ensure_session().await;
    }

    fn on_network_changed(&self) {
        if let Some(ref upstream) = self.dialer {
            upstream.on_network_changed();
        }
        self.pool.on_network_changed(|_| {});
    }
}
