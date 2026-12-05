use crate::config::{
    H2ProxyConfig, H2_INITIAL_CONNECTION_WINDOW_SIZE, H2_INITIAL_STREAM_WINDOW_SIZE,
};
use crate::stream::H2TunnelStream;
use async_trait::async_trait;
use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Uri};
use kaisen_vpn_core::outbound::{
    connect_tcp_protected, AsyncReadWrite, Outbound, SocketProtector, TargetAddr,
};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

struct PooledH2 {
    generation: u64,
    sender: SendRequest<Bytes>,
}

/// Multiplexed HTTP/2 `CONNECT` proxy outbound (RFC 9110 §9.3.6).
/// Supports optional upstream `dialer` for N-hop proxy-to-proxy chaining.
pub struct H2ProxyOutbound {
    config: H2ProxyConfig,
    tls_connector: TlsConnector,
    protector: Option<Arc<dyn SocketProtector>>,
    dialer: Option<Arc<dyn Outbound>>,
    pool: Arc<Mutex<Option<PooledH2>>>,
    generation: Arc<AtomicU64>,
}

const H2_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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
        let root_store = match &config.custom_roots {
            Some(roots) => (**roots).clone(),
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls protocol config error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        tls_config.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Self {
            config,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            protector,
            dialer,
            pool: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(1)),
        })
    }

    async fn get_or_connect(&self) -> io::Result<(u64, SendRequest<Bytes>)> {
        let mut guard = self.pool.lock().await;
        let current_gen = self.generation.load(Ordering::Acquire);

        if let Some(existing) = guard.as_ref() {
            if existing.generation == current_gen {
                return Ok((existing.generation, existing.sender.clone()));
            }
        }

        let sender = tokio::time::timeout(
            H2_CONNECT_TIMEOUT,
            self.establish_h2_connection(current_gen),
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
        })??;
        *guard = Some(PooledH2 {
            generation: current_gen,
            sender: sender.clone(),
        });
        Ok((current_gen, sender))
    }

    async fn invalidate_if_generation(&self, gen: u64) {
        let mut guard = self.pool.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.generation == gen {
                *guard = None;
            }
        }
    }

    async fn establish_h2_connection(&self, gen: u64) -> io::Result<SendRequest<Bytes>> {
        let transport: Box<dyn AsyncReadWrite> = if let Some(ref upstream) = self.dialer {
            let target = match self.config.host.parse::<std::net::IpAddr>() {
                Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, self.config.port)),
                Err(_) => TargetAddr::Domain(self.config.host.clone(), self.config.port),
            };
            debug!(
                proxy = %self.config.name,
                via = upstream.name(),
                %target,
                "dialing H2 proxy through upstream proxy"
            );
            upstream.dial_tcp(target).await?
        } else {
            let addrs: Vec<_> =
                tokio::net::lookup_host((self.config.host.as_str(), self.config.port))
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

            let mut last_err = None;
            let mut tcp = None;
            for addr in addrs {
                match connect_tcp_protected(addr, self.protector.as_deref()).await {
                    Ok(stream) => {
                        tcp = Some(stream);
                        break;
                    }
                    Err(e) => {
                        warn!(proxy = %self.config.name, %addr, error = %e, "TCP connect to proxy failed");
                        last_err = Some(e);
                    }
                }
            }
            let tcp = tcp.ok_or_else(|| {
                last_err.unwrap_or_else(|| io::Error::other("failed to connect to H2 proxy"))
            })?;
            Box::new(tcp)
        };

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

        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(H2_INITIAL_STREAM_WINDOW_SIZE)
            .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW_SIZE);

        let (send_request, connection) = builder.handshake(tls_stream).await.map_err(|e| {
            warn!(proxy = %self.config.name, error = %e, "h2 handshake failed");
            io::Error::other(format!("h2 handshake failed: {e}"))
        })?;

        info!(proxy = %self.config.name, "H2 proxy session established");

        let pool = Arc::clone(&self.pool);
        let proxy_name = self.config.name.clone();
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                warn!(proxy = %proxy_name, error = %err, "h2 connection closed with error");
            } else {
                debug!(proxy = %proxy_name, "h2 connection closed cleanly");
            }
            let mut guard = pool.lock().await;
            if let Some(existing) = guard.as_ref() {
                if existing.generation == gen {
                    *guard = None;
                }
            }
        });

        Ok(send_request)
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
        let mut ready = sender
            .ready()
            .await
            .map_err(|e| io::Error::other(format!("h2 sender not ready: {e}")))?;

        let request = self.build_connect_request(target)?;
        let (response_fut, send_stream) = ready
            .send_request(request, false)
            .map_err(|e| io::Error::other(format!("h2 send_request failed: {e}")))?;

        let response = response_fut
            .await
            .map_err(|e| io::Error::other(format!("h2 CONNECT response failed: {e}")))?;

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

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[async_trait]
impl Outbound for H2ProxyOutbound {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let (gen, sender) = self.get_or_connect().await?;
        match self.try_dial_once(sender, &target).await {
            Ok(stream) => Ok(Box::new(stream)),
            // Proxy explicitly rejected CONNECT with an HTTP 4xx/5xx status; the H2 session itself is healthy.
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Err(err),
            Err(first_err) => {
                debug!(
                    proxy = %self.config.name,
                    error = %first_err,
                    "h2 CONNECT failed on pooled connection, reconnecting once"
                );
                self.invalidate_if_generation(gen).await;
                let (_gen2, sender2) = self.get_or_connect().await?;
                let stream = self.try_dial_once(sender2, &target).await?;
                Ok(Box::new(stream))
            }
        }
    }

    fn on_network_changed(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(ref upstream) = self.dialer {
            upstream.on_network_changed();
        }
        let pool = Arc::clone(&self.pool);
        tokio::spawn(async move {
            let mut guard = pool.lock().await;
            *guard = None;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::Response;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    struct MockH2ProxyServer {
        addr: SocketAddr,
        roots: Arc<RootCertStore>,
        connections_accepted: Arc<AtomicUsize>,
    }

    async fn spawn_mock_h2_proxy(expected_auth: Option<&'static str>) -> MockH2ProxyServer {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections_accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections_accepted);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        assert_eq!(req.method(), Method::CONNECT);
                        assert!(req.uri().scheme().is_none(), ":scheme MUST be omitted");
                        assert!(
                            req.uri().path_and_query().is_none(),
                            ":path MUST be omitted"
                        );
                        let authority = req.uri().authority().unwrap().as_str().to_string();

                        if let Some(exp) = expected_auth {
                            let got = req
                                .headers()
                                .get(http::header::PROXY_AUTHORIZATION)
                                .and_then(|v| v.to_str().ok());
                            if got != Some(exp) {
                                let resp = Response::builder()
                                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                continue;
                            }
                        }

                        tokio::spawn(async move {
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(mut send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let mut recv = req.into_body();
                            while let Some(Ok(data)) = recv.data().await {
                                let _ = recv.flow_control().release_capacity(data.len());
                                if !data.is_empty() {
                                    let mut reply =
                                        Vec::with_capacity(authority.len() + 1 + data.len());
                                    reply.extend_from_slice(authority.as_bytes());
                                    reply.push(b'|');
                                    reply.extend_from_slice(&data);
                                    let _ = send.send_data(Bytes::from(reply), false);
                                }
                            }
                            let _ = send.send_data(Bytes::new(), true);
                        });
                    }
                });
            }
        });

        MockH2ProxyServer {
            addr,
            roots: Arc::new(roots),
            connections_accepted,
        }
    }

    #[tokio::test]
    async fn test_h2_connect_multiplexing_and_auth() {
        let expected_auth = "Basic dXNlcjpwYXNz";
        let server = spawn_mock_h2_proxy(Some(expected_auth)).await;

        let mut cfg = H2ProxyConfig::new("test-proxy", "127.0.0.1", server.addr.port())
            .with_basic_auth("user", "pass");
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(Arc::clone(&server.roots));

        let outbound = H2ProxyOutbound::new(cfg, None).unwrap();

        let (mut s1, mut s2) = tokio::try_join!(
            outbound.dial_tcp(TargetAddr::Domain("nas.tailnet.ts.net".into(), 443)),
            outbound.dial_tcp(TargetAddr::Ip("100.64.0.10:22".parse().unwrap())),
        )
        .unwrap();

        s1.write_all(b"hello-ts").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        assert_eq!(resp1, b"nas.tailnet.ts.net:443|hello-ts");

        s2.write_all(b"ssh-banner").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        assert_eq!(resp2, b"100.64.0.10:22|ssh-banner");

        assert_eq!(server.connections_accepted.load(Ordering::SeqCst), 1);

        outbound.on_network_changed();
        let mut s3 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".into(), 443))
            .await
            .unwrap();
        s3.write_all(b"ping").await.unwrap();
        s3.shutdown().await.unwrap();
        let mut resp3 = Vec::new();
        s3.read_to_end(&mut resp3).await.unwrap();
        assert_eq!(resp3, b"example.com:443|ping");
        assert_eq!(server.connections_accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_h2_connect_rejects_bad_auth() {
        let server = spawn_mock_h2_proxy(Some("Basic dXNlcjpwYXNz")).await;

        let mut cfg = H2ProxyConfig::new("test-proxy", "127.0.0.1", server.addr.port())
            .with_basic_auth("user", "wrong");
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(Arc::clone(&server.roots));

        let outbound = H2ProxyOutbound::new(cfg, None).unwrap();
        let err = outbound
            .dial_tcp(TargetAddr::Domain("example.com".into(), 443))
            .await
            .err()
            .expect("expected auth rejection");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    async fn spawn_forwarding_h2_proxy() -> MockH2ProxyServer {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections_accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections_accepted);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let authority = req.uri().authority().unwrap().as_str().to_string();
                        tokio::spawn(async move {
                            let Ok(mut upstream) = tokio::net::TcpStream::connect(&authority).await
                            else {
                                let resp = Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            };
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let mut tunnel = H2TunnelStream::new(req.into_body(), send);
                            let _ = tokio::io::copy_bidirectional(&mut tunnel, &mut upstream).await;
                        });
                    }
                });
            }
        });

        MockH2ProxyServer {
            addr,
            roots: Arc::new(roots),
            connections_accepted,
        }
    }

    #[tokio::test]
    async fn test_h2_proxy_to_proxy_chaining() {
        let proxy_a_server = spawn_forwarding_h2_proxy().await;
        let proxy_b_server = spawn_mock_h2_proxy(None).await;

        let mut cfg_a = H2ProxyConfig::new("entry-jp", "127.0.0.1", proxy_a_server.addr.port());
        cfg_a.sni = Some("localhost".to_string());
        cfg_a.custom_roots = Some(Arc::clone(&proxy_a_server.roots));
        let proxy_a: Arc<dyn Outbound> = Arc::new(H2ProxyOutbound::new(cfg_a, None).unwrap());

        let mut cfg_b = H2ProxyConfig::new("exit-us", "127.0.0.1", proxy_b_server.addr.port());
        cfg_b.sni = Some("localhost".to_string());
        cfg_b.custom_roots = Some(Arc::clone(&proxy_b_server.roots));
        let proxy_b = H2ProxyOutbound::with_dialer(cfg_b, None, Some(proxy_a)).unwrap();

        let mut stream = proxy_b
            .dial_tcp(TargetAddr::Domain("api.example.com".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"chained-hello").await.unwrap();
        stream.shutdown().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"api.example.com:443|chained-hello");
        assert_eq!(
            proxy_a_server.connections_accepted.load(Ordering::SeqCst),
            1
        );
        assert_eq!(
            proxy_b_server.connections_accepted.load(Ordering::SeqCst),
            1
        );
    }
}
