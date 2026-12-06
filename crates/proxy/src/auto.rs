use crate::config::H2ProxyConfig;
use crate::h3::H3ProxyOutbound;
use crate::outbound::H2ProxyOutbound;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, SocketProtector, TargetAddr};
use parking_lot::Mutex;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;

const H3_AUTO_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const H3_COOLDOWN_DURATION: Duration = Duration::from_secs(5 * 60);

/// Adaptive HTTP proxy outbound: prefers HTTP/3 (QUIC) and transparently falls back to HTTP/2
/// if QUIC fails or is blocked on the current network.
///
/// After a QUIC transport failure, enters a 5-minute cooldown so subsequent flows dial HTTP/2
/// immediately without paying repeated UDP timeouts. `on_network_changed()` clears the cooldown
/// so switching networks (e.g. hotel Wi-Fi → cellular) immediately re-enables HTTP/3.
pub struct AutoProxyOutbound {
    name: String,
    h3: H3ProxyOutbound,
    h2: H2ProxyOutbound,
    h3_cooldown_until: Mutex<Option<Instant>>,
    network_gen: AtomicU64,
}

impl AutoProxyOutbound {
    pub fn new(
        config: H2ProxyConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        let name = config.name.clone();
        let h3 = H3ProxyOutbound::new(config.clone(), protector.clone())?;
        let h2 = H2ProxyOutbound::new(config, protector)?;
        Ok(Self {
            name,
            h3,
            h2,
            h3_cooldown_until: Mutex::new(None),
            network_gen: AtomicU64::new(0),
        })
    }

    fn is_h3_in_cooldown(&self) -> bool {
        let mut guard = self.h3_cooldown_until.lock();
        match *guard {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    fn enter_h3_cooldown_if_generation(&self, gen: u64) {
        if self.network_gen.load(Ordering::SeqCst) == gen {
            *self.h3_cooldown_until.lock() = Some(Instant::now() + H3_COOLDOWN_DURATION);
        }
    }
}

#[async_trait]
impl Outbound for AutoProxyOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        if !self.is_h3_in_cooldown() {
            let gen = self.network_gen.load(Ordering::SeqCst);
            match tokio::time::timeout(H3_AUTO_DIAL_TIMEOUT, self.h3.dial_tcp(target.clone())).await
            {
                Ok(Ok(stream)) => return Ok(stream),
                // Proxy responded over QUIC (e.g. 407 auth error or 502 upstream refused):
                // QUIC itself is healthy, so return the proxy error directly without cooldown.
                Ok(Err(err)) if err.kind() == io::ErrorKind::PermissionDenied => return Err(err),
                Ok(Err(err)) => {
                    warn!(
                        proxy = %self.name,
                        error = %err,
                        "Auto proxy: HTTP/3 failed; falling back to HTTP/2"
                    );
                    self.enter_h3_cooldown_if_generation(gen);
                }
                Err(_) => {
                    warn!(
                        proxy = %self.name,
                        "Auto proxy: HTTP/3 timed out; falling back to HTTP/2"
                    );
                    self.enter_h3_cooldown_if_generation(gen);
                }
            }
        }

        self.h2.dial_tcp(target).await
    }

    fn on_network_changed(&self) {
        self.network_gen.fetch_add(1, Ordering::SeqCst);
        *self.h3_cooldown_until.lock() = None;
        self.h3.on_network_changed();
        self.h2.on_network_changed();
    }

    async fn shutdown(&self) {
        self.h3.shutdown().await;
        self.h2.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Response, StatusCode};
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::RootCertStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_h2_only_echo_proxy() -> (std::net::SocketAddr, Arc<RootCertStore>) {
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
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        // TCP-only listener (no UDP/QUIC bound on this port -> H3 fails and Auto falls back to H2).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        if req.method() != Method::CONNECT {
                            continue;
                        }
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        let mut body = req.into_body();
                        tokio::spawn(async move {
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    break;
                                }
                            }
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        });
                    }
                });
            }
        });

        (addr, Arc::new(roots))
    }

    #[tokio::test]
    async fn test_auto_proxy_falls_back_to_h2_and_resets_cooldown_on_network_change() {
        let (addr, roots) = spawn_h2_only_echo_proxy().await;
        let mut cfg = H2ProxyConfig::new("auto-test", "127.0.0.1", addr.port());
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let outbound = AutoProxyOutbound::new(cfg, None).unwrap();
        assert!(!outbound.is_h3_in_cooldown());

        let mut stream = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .expect("AutoProxyOutbound should fall back to H2 when UDP/QUIC is closed");
        assert!(outbound.is_h3_in_cooldown());

        stream.write_all(b"auto-h2-ok").await.unwrap();
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"auto-h2-ok");

        // Network change clears H3 cooldown so the next network retries HTTP/3.
        outbound.on_network_changed();
        assert!(!outbound.is_h3_in_cooldown());

        outbound.shutdown().await;
    }
}
