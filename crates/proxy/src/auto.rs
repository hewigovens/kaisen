use crate::config::H2ProxyConfig;
use crate::h3::H3ProxyOutbound;
use crate::outbound::H2ProxyOutbound;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, SocketProtector, TargetAddr};
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;

const H3_AUTO_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const H3_COOLDOWN_DURATION: Duration = Duration::from_secs(5 * 60);

struct CooldownState {
    generation: u64,
    until: Option<Instant>,
}

/// Adaptive HTTP proxy outbound: prefers HTTP/3 (QUIC) and transparently falls back to HTTP/2
/// if QUIC session establishment fails or is blocked on the current network.
///
/// Cooldown is applied only to QUIC session establishment (`ensure_session`), never to slow
/// per-target CONNECT responses. `on_network_changed()` advances the generation and clears
/// cooldown under the same lock so stale in-flight dials cannot poison the new network.
pub struct AutoProxyOutbound {
    name: String,
    h3: H3ProxyOutbound,
    h2: H2ProxyOutbound,
    cooldown: Mutex<CooldownState>,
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
            cooldown: Mutex::new(CooldownState {
                generation: 0,
                until: None,
            }),
        })
    }

    fn check_cooldown(&self) -> (bool, u64) {
        let mut guard = self.cooldown.lock();
        let in_cooldown = match guard.until {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                guard.until = None;
                false
            }
            None => false,
        };
        (in_cooldown, guard.generation)
    }

    #[cfg(test)]
    fn is_h3_in_cooldown(&self) -> bool {
        self.check_cooldown().0
    }

    fn enter_h3_cooldown_if_generation(&self, gen: u64) {
        let mut guard = self.cooldown.lock();
        if guard.generation == gen {
            guard.until = Some(Instant::now() + H3_COOLDOWN_DURATION);
        }
    }
}

#[async_trait]
impl Outbound for AutoProxyOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let (in_cooldown, gen) = self.check_cooldown();
        if !in_cooldown {
            match tokio::time::timeout(H3_AUTO_DIAL_TIMEOUT, self.h3.ensure_session()).await {
                Ok(Ok(())) => return self.h3.dial_tcp(target).await,
                Ok(Err(err)) => {
                    warn!(
                        proxy = %self.name,
                        error = %err,
                        "Auto proxy: HTTP/3 session failed; falling back to HTTP/2"
                    );
                    self.enter_h3_cooldown_if_generation(gen);
                }
                Err(_) => {
                    warn!(
                        proxy = %self.name,
                        "Auto proxy: HTTP/3 session timed out; falling back to HTTP/2"
                    );
                    self.enter_h3_cooldown_if_generation(gen);
                }
            }
        }

        self.h2.dial_tcp(target).await
    }

    fn on_network_changed(&self) {
        {
            let mut guard = self.cooldown.lock();
            guard.generation = guard.generation.wrapping_add(1);
            guard.until = None;
        }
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
