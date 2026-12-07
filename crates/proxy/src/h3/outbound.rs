use super::framing::{
    encode_connect_headers_frame, encode_control_settings, read_connect_response_status,
};
use super::stream::H3TunnelStream;
use crate::config::H2ProxyConfig;
use crate::pool::SessionPool;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{
    bind_udp_protected, AsyncReadWrite, Outbound, SocketProtector, TargetAddr,
};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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
        let tls_config = build_h3_tls_config(&config)?;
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
        let addrs = self.resolve_proxy_addrs().await?;
        let sni = self
            .config
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.host)
            .to_string();

        let mut last_err = None;
        let mut established = None;
        for proxy_addr in addrs {
            info!(
                proxy = %self.config.name,
                host = %self.config.host,
                port = self.config.port,
                remote_addr = %proxy_addr,
                sni = %sni,
                "establishing QUIC+H3 session"
            );

            match self.connect_single_addr(proxy_addr, &sni).await {
                Ok(pair) => {
                    established = Some(pair);
                    break;
                }
                Err(e) => {
                    warn!(proxy = %self.config.name, %proxy_addr, error = %e, "QUIC connect attempt failed");
                    last_err = Some(e);
                }
            }
        }

        let (endpoint, connection) = established.ok_or_else(|| {
            last_err.unwrap_or_else(|| io::Error::other("failed to connect to H3 proxy"))
        })?;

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

        // Drain server-initiated unidirectional streams (Control / QPACK) in the background.
        let bg_conn = connection.clone();
        let proxy_name = self.config.name.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = bg_conn.accept_uni().await {
                tokio::spawn(async move {
                    let mut scratch = [0u8; 512];
                    while let Ok(Some(_)) = recv.read(&mut scratch).await {}
                });
            }
            debug!(proxy = %proxy_name, "H3 connection closed");
        });

        info!(proxy = %self.config.name, "H3 proxy session established");
        Ok(PooledH3 {
            endpoint,
            connection,
            _control_send: control_send,
        })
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

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport));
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
    ) -> Result<Box<dyn AsyncReadWrite>, (io::Error, bool)> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| (io::Error::other(format!("H3 open_bi error: {e}")), true))?;

        let headers_frame =
            encode_connect_headers_frame(authority, DEFAULT_USER_AGENT, auth_header);
        if let Err(err) = send.write_all(&headers_frame).await {
            return Err((
                io::Error::other(format!("H3 CONNECT write error: {err}")),
                conn.close_reason().is_some(),
            ));
        }

        let status = match tokio::time::timeout(
            self.connect_timeout,
            read_connect_response_status(&mut recv),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                let dead = conn.close_reason().is_some();
                if !dead {
                    let _ = send.reset(0u32.into());
                }
                return Err((err, dead));
            }
            Err(_) => {
                let _ = send.reset(0u32.into());
                return Err((
                    io::Error::new(io::ErrorKind::TimedOut, "H3 CONNECT response timed out"),
                    false,
                ));
            }
        };

        if status != 200 {
            let _ = send.finish();
            return Err((
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "H3 proxy '{}' rejected CONNECT {authority} with status {status}",
                        self.config.name
                    ),
                ),
                false,
            ));
        }

        Ok(Box::new(H3TunnelStream::new(send, recv)))
    }

    async fn open_connect_stream(&self, authority: &str) -> io::Result<Box<dyn AsyncReadWrite>> {
        let auth_header = self.config.proxy_auth_header();
        let mut last_err = None;
        for attempt in 0..2 {
            let (session_id, conn) = self.get_or_connect().await?;
            match self
                .try_connect_once(&conn, authority, auth_header.as_ref().map(|v| v.as_bytes()))
                .await
            {
                Ok(stream) => return Ok(stream),
                Err((err, true)) => {
                    warn!(proxy = %self.config.name, attempt, error = %err, "H3 session dead; resetting");
                    self.pool
                        .evict_if(session_id, |old| old.close(b"reset"))
                        .await;
                    last_err = Some(err);
                }
                Err((err, false)) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("H3 CONNECT failed")))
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
        let authority = target.authority();
        self.open_connect_stream(&authority).await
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

fn build_h3_tls_config(config: &H2ProxyConfig) -> io::Result<Arc<rustls::ClientConfig>> {
    let root_store = match &config.custom_roots {
        Some(custom) => Arc::clone(custom),
        None => Arc::new(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }),
    };

    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(tls))
}

#[cfg(test)]
mod tests {
    use super::super::framing::{
        encode_varint, qpack_literal_static_name, read_frame_header, H3_FRAME_DATA,
        H3_FRAME_HEADERS,
    };
    use super::*;
    use crate::test_support::self_signed_tls_config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_mock_h3_proxy(
        expected_auth: Option<&'static str>,
    ) -> (SocketAddr, Arc<rustls::RootCertStore>) {
        let (server_tls, roots) = self_signed_tls_config(b"h3");

        let quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        let endpoint =
            quinn::Endpoint::server(quic_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();

        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let Ok(Some((H3_FRAME_HEADERS, len))) =
                                read_frame_header(&mut recv).await
                            else {
                                return;
                            };
                            let mut payload = vec![0u8; len as usize];
                            if recv.read_exact(&mut payload).await.is_err() {
                                return;
                            }
                            let auth_ok = match expected_auth {
                                Some(exp) => {
                                    payload.windows(exp.len()).any(|w| w == exp.as_bytes())
                                }
                                None => true,
                            };

                            let mut resp_frame = Vec::new();
                            if !auth_ok {
                                let mut q = vec![0x00, 0x00];
                                qpack_literal_static_name(&mut q, 25, b"407");
                                encode_varint(&mut resp_frame, H3_FRAME_HEADERS);
                                encode_varint(&mut resp_frame, q.len() as u64);
                                resp_frame.extend_from_slice(&q);
                                let _ = send.write_all(&resp_frame).await;
                                let _ = send.finish();
                                return;
                            }

                            let q = [0x00u8, 0x00, 0xd9];
                            encode_varint(&mut resp_frame, H3_FRAME_HEADERS);
                            encode_varint(&mut resp_frame, q.len() as u64);
                            resp_frame.extend_from_slice(&q);
                            if send.write_all(&resp_frame).await.is_err() {
                                return;
                            }

                            while let Ok(Some((H3_FRAME_DATA, dlen))) =
                                read_frame_header(&mut recv).await
                            {
                                let mut data = vec![0u8; dlen as usize];
                                if recv.read_exact(&mut data).await.is_err() {
                                    break;
                                }
                                let mut out = Vec::with_capacity(data.len() + 8);
                                encode_varint(&mut out, H3_FRAME_DATA);
                                encode_varint(&mut out, data.len() as u64);
                                out.extend_from_slice(&data);
                                if send.write_all(&out).await.is_err() {
                                    break;
                                }
                            }
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        (addr, roots)
    }

    #[tokio::test]
    async fn test_h3_connect_multiplexing_and_auth() {
        let (addr, roots) = spawn_mock_h3_proxy(Some("Basic dXNlcjpwYXNz")).await;
        let mut cfg =
            H2ProxyConfig::new("test-h3", "127.0.0.1", addr.port()).with_basic_auth("user", "pass");
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let outbound = Arc::new(H3ProxyOutbound::new(cfg, None).unwrap());

        let (r1, r2) = tokio::join!(
            async {
                let mut s = outbound
                    .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
                    .await
                    .unwrap();
                s.write_all(b"hello-h3-1").await.unwrap();
                let mut buf = [0u8; 10];
                s.read_exact(&mut buf).await.unwrap();
                buf
            },
            async {
                let mut s = outbound
                    .dial_tcp(TargetAddr::Domain("example.org".to_string(), 80))
                    .await
                    .unwrap();
                s.write_all(b"hello-h3-2").await.unwrap();
                let mut buf = [0u8; 10];
                s.read_exact(&mut buf).await.unwrap();
                buf
            }
        );

        assert_eq!(&r1, b"hello-h3-1");
        assert_eq!(&r2, b"hello-h3-2");
        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_h3_connect_rejects_bad_auth() {
        let (addr, roots) = spawn_mock_h3_proxy(Some("Basic dXNlcjpwYXNz")).await;
        let mut cfg = H2ProxyConfig::new("test-h3-bad", "127.0.0.1", addr.port())
            .with_basic_auth("user", "wrong");
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let outbound = H3ProxyOutbound::new(cfg, None).unwrap();
        let err = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .err()
            .expect("expected 407 rejection");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("407"));
    }

    #[tokio::test]
    async fn test_h3_download_with_uninit_bytes_mut_read_buf() {
        let (addr, roots) = spawn_mock_h3_proxy(None).await;
        let mut cfg = H2ProxyConfig::new("test-h3-uninit", "127.0.0.1", addr.port());
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let outbound = H3ProxyOutbound::new(cfg, None).unwrap();
        let mut s = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();

        let payload = vec![0x5Au8; 4096];
        s.write_all(&payload).await.unwrap();

        let mut received = Vec::new();
        let mut uninit_buf = bytes::BytesMut::with_capacity(16 * 1024);
        while received.len() < payload.len() {
            uninit_buf.clear();
            let n = s.read_buf(&mut uninit_buf).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&uninit_buf);
        }
        assert_eq!(received, payload);
        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_h3_upload_drains_tail_past_flow_control_without_flush() {
        let (server_tls, roots) = self_signed_tls_config(b"h3");

        // Tiny 8 KiB stream receive window so a 64 KiB upload hits QUIC flow control.
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window((8 * 1024u32).into());
        transport.receive_window((16 * 1024u32).into());
        let mut quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        quic_server_cfg.transport_config(Arc::new(transport));

        let endpoint =
            quinn::Endpoint::server(quic_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();

        let expected_bytes = 64 * 1024usize;
        tokio::spawn(async move {
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else { return };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return;
            };
            let Ok(Some((H3_FRAME_HEADERS, hlen))) = read_frame_header(&mut recv).await else {
                return;
            };
            let mut hbuf = vec![0u8; hlen as usize];
            if recv.read_exact(&mut hbuf).await.is_err() {
                return;
            }
            // Send 200 OK response headers.
            let mut resp = Vec::new();
            encode_varint(&mut resp, H3_FRAME_HEADERS);
            encode_varint(&mut resp, 3);
            resp.extend_from_slice(&[0x00, 0x00, 0xd9]);
            let _ = send.write_all(&resp).await;

            // Pause briefly so the client definitely blocks on the 8 KiB stream window first.
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut total = 0usize;
            while total < expected_bytes {
                let Ok(Some((ft, fl))) = read_frame_header(&mut recv).await else {
                    return;
                };
                let mut payload = vec![0u8; fl as usize];
                if recv.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if ft == H3_FRAME_DATA {
                    total += payload.len();
                }
            }
            // Echo a single confirmation byte once all 64 KiB arrived.
            let mut echo = Vec::new();
            encode_varint(&mut echo, H3_FRAME_DATA);
            encode_varint(&mut echo, 1);
            echo.push(0x42);
            let _ = send.write_all(&echo).await;
            let _ = send.finish();
            // Keep the server connection alive until the client finishes reading the echo byte.
            let _ = conn.closed().await;
        });

        let mut cfg = H2ProxyConfig::new("test-h3-fc", "127.0.0.1", addr.port());
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);
        let outbound = H3ProxyOutbound::new(cfg, None).unwrap();

        let mut s = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();

        // Write 64 KiB without calling flush() or shutdown() — mirrors tunnel bridge behavior.
        let data = vec![0xABu8; expected_bytes];
        s.write_all(&data).await.unwrap();

        let mut ack = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut ack))
            .await
            .expect("upload tail must not stall waiting for flush")
            .unwrap();
        assert_eq!(ack[0], 0x42);
        outbound.shutdown().await;
    }
}
