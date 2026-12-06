use super::framing::{
    encode_connect_headers_frame, encode_control_settings, encode_varint,
    read_connect_response_status, read_frame_header, H3_FRAME_DATA,
};
use crate::config::H2ProxyConfig;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{
    bind_udp_protected, AsyncReadWrite, Outbound, SocketProtector, TargetAddr,
};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const H3_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(5);
const H3_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const H3_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const H3_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const H3_CONN_WINDOW: u32 = 4 * 1024 * 1024;
const H3_DUPLEX_BUF: usize = 32 * 1024;

struct PooledH3 {
    session_id: u64,
    generation: u64,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    /// Must remain open (never finished) for the lifetime of the HTTP/3 connection (RFC 9114 §6.2.1).
    _control_send: quinn::SendStream,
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
    pool: Mutex<Option<PooledH3>>,
    generation: AtomicU64,
    next_session_id: AtomicU64,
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
            pool: Mutex::new(None),
            generation: AtomicU64::new(0),
            next_session_id: AtomicU64::new(1),
        })
    }

    pub(crate) async fn ensure_session(&self) -> io::Result<()> {
        let _ = self.get_or_connect().await?;
        Ok(())
    }

    pub fn invalidate_pool(&self) {
        let new_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut guard) = self.pool.try_lock() {
            if guard.as_ref().is_some_and(|p| p.generation != new_gen) {
                if let Some(old) = guard.take() {
                    old.connection.close(0u32.into(), b"network changed");
                    old.endpoint.close(0u32.into(), b"network changed");
                }
            }
        }
    }

    async fn get_or_connect(&self) -> io::Result<(u64, quinn::Connection)> {
        let mut guard = self.pool.lock().await;
        let current_gen = self.generation.load(Ordering::SeqCst);

        if let Some(existing) = guard.as_ref() {
            if existing.generation == current_gen && existing.connection.close_reason().is_none() {
                return Ok((existing.session_id, existing.connection.clone()));
            }
            if let Some(old) = guard.take() {
                old.connection.close(0u32.into(), b"stale");
                old.endpoint.close(0u32.into(), b"stale");
            }
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let pooled = tokio::time::timeout(
            H3_CONNECT_TIMEOUT,
            self.establish_session(session_id, current_gen),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC session connect timed out"))??;
        let conn = pooled.connection.clone();
        *guard = Some(pooled);
        Ok((session_id, conn))
    }

    async fn establish_session(&self, session_id: u64, current_gen: u64) -> io::Result<PooledH3> {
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
            session_id,
            generation: current_gen,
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

    async fn invalidate_if_session(&self, session_id: u64) {
        let mut guard = self.pool.lock().await;
        if guard.as_ref().is_some_and(|p| p.session_id == session_id) {
            if let Some(old) = guard.take() {
                old.connection.close(0u32.into(), b"reset");
                old.endpoint.close(0u32.into(), b"reset");
            }
        }
    }

    async fn open_connect_stream(&self, authority: &str) -> io::Result<Box<dyn AsyncReadWrite>> {
        let auth_header = self.config.proxy_auth_header();
        let mut last_err = None;
        for attempt in 0..2 {
            let (session_id, conn) = self.get_or_connect().await?;

            let (mut send, mut recv) = match conn.open_bi().await {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(
                        proxy = %self.config.name,
                        attempt,
                        error = %err,
                        "H3 open_bi failed; resetting session"
                    );
                    self.invalidate_if_session(session_id).await;
                    last_err = Some(io::Error::other(format!("H3 open_bi error: {err}")));
                    continue;
                }
            };

            let headers_frame = encode_connect_headers_frame(
                authority,
                DEFAULT_USER_AGENT,
                auth_header.as_ref().map(|v| v.as_bytes()),
            );
            if let Err(err) = send.write_all(&headers_frame).await {
                if conn.close_reason().is_some() {
                    warn!(
                        proxy = %self.config.name,
                        attempt,
                        error = %err,
                        "H3 CONNECT write failed on closed connection; resetting session"
                    );
                    self.invalidate_if_session(session_id).await;
                    last_err = Some(io::Error::other(format!("H3 CONNECT write error: {err}")));
                    continue;
                }
                return Err(io::Error::other(format!("H3 CONNECT write error: {err}")));
            }

            let status = match tokio::time::timeout(
                H3_CONNECT_TIMEOUT,
                read_connect_response_status(&mut recv),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    if conn.close_reason().is_some() {
                        warn!(
                            proxy = %self.config.name,
                            attempt,
                            error = %err,
                            "H3 CONNECT response error on closed connection; resetting session"
                        );
                        self.invalidate_if_session(session_id).await;
                        last_err = Some(err);
                        continue;
                    }
                    let _ = send.reset(0u32.into());
                    return Err(err);
                }
                Err(_) => {
                    // Fail only this stream; keep the pooled QUIC connection alive for other flows.
                    let _ = send.reset(0u32.into());
                    let _ = recv.stop(0u32.into());
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "H3 CONNECT response timed out",
                    ));
                }
            };

            if status != 200 {
                let _ = send.finish();
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "H3 proxy '{}' rejected CONNECT {authority} with status {status}",
                        self.config.name
                    ),
                ));
            }

            return Ok(Box::new(bridge_h3_stream(send, recv)));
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

/// Bridge an established HTTP/3 `CONNECT` QUIC stream (framed in H3 `DATA` frames)
/// to a standard `AsyncRead + AsyncWrite` byte stream.
fn bridge_h3_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> tokio::io::DuplexStream {
    let (client, server) = tokio::io::duplex(H3_DUPLEX_BUF);
    let (mut app_rx, mut app_tx) = tokio::io::split(server);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut hdr = Vec::with_capacity(16);
        loop {
            match app_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = send.finish();
                    break;
                }
                Ok(n) => {
                    hdr.clear();
                    encode_varint(&mut hdr, H3_FRAME_DATA);
                    encode_varint(&mut hdr, n as u64);
                    if send.write_all(&hdr).await.is_err()
                        || send.write_all(&buf[..n]).await.is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = send.reset(0u32.into());
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let (frame_type, frame_len) = match read_frame_header(&mut recv).await {
                Ok(Some(h)) => h,
                Ok(None) | Err(_) => break,
            };

            let mut remaining = frame_len;
            if frame_type == H3_FRAME_DATA {
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    if recv.read_exact(&mut buf[..to_read]).await.is_err() {
                        let _ = app_tx.shutdown().await;
                        return;
                    }
                    if app_tx.write_all(&buf[..to_read]).await.is_err() {
                        let _ = recv.stop(0u32.into());
                        return;
                    }
                    remaining -= to_read as u64;
                }
            } else {
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    if recv.read_exact(&mut buf[..to_read]).await.is_err() {
                        let _ = app_tx.shutdown().await;
                        return;
                    }
                    remaining -= to_read as u64;
                }
            }
        }
        let _ = app_tx.shutdown().await;
    });

    client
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

    fn on_network_changed(&self) {
        self.invalidate_pool();
    }

    async fn shutdown(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.pool.lock().await;
        if let Some(old) = guard.take() {
            old.connection.close(0u32.into(), b"shutdown");
            old.endpoint.close(0u32.into(), b"shutdown");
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
    use super::super::framing::{qpack_literal_static_name, H3_FRAME_HEADERS};
    use super::*;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::RootCertStore;

    async fn spawn_mock_h3_proxy(
        expected_auth: Option<&'static str>,
    ) -> (SocketAddr, RootCertStore) {
        crate::ensure_crypto_provider();
        let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];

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
        cfg.custom_roots = Some(Arc::new(roots));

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
        cfg.custom_roots = Some(Arc::new(roots));

        let outbound = H3ProxyOutbound::new(cfg, None).unwrap();
        let err = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .err()
            .expect("expected 407 rejection");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("407"));
    }
}
