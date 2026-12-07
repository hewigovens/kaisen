use crate::config::H2ProxyConfig;
use crate::h3::H3ProxyOutbound;
use crate::outbound::H2ProxyOutbound;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, SocketProtector, TargetAddr};
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::warn;

const H3_SESSION_TIMEOUT: Duration = Duration::from_secs(5);
const H3_RACE_HEAD_START: Duration = Duration::from_millis(150);
const H3_COOLDOWN_DURATION: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(H3_SESSION_TIMEOUT.as_secs() >= crate::h3::H3_PER_ADDR_TIMEOUT.as_secs() * 2);

struct AutoH3State {
    generation: u64,
    cooldown_until: Option<Instant>,
    warm_rx: Option<watch::Receiver<Option<bool>>>,
}

/// Adaptive HTTP proxy outbound: prefers HTTP/3 (QUIC) and transparently falls back to HTTP/2
/// if QUIC session establishment fails or is blocked on the current network.
///
/// Cooldown is applied only on H3 session error/timeout. When H2 wins the head-start race,
/// the dial uses H2 without entering cooldown while H3 finishes warming in the background.
pub struct AutoProxyOutbound {
    name: String,
    h3: Arc<H3ProxyOutbound>,
    h2: H2ProxyOutbound,
    state: Arc<Mutex<AutoH3State>>,
}

impl AutoProxyOutbound {
    pub fn new(
        config: H2ProxyConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> io::Result<Self> {
        let name = config.name.clone();
        let h3 = Arc::new(H3ProxyOutbound::new(config.clone(), protector.clone())?);
        let h2 = H2ProxyOutbound::new(config, protector)?;
        Ok(Self {
            name,
            h3,
            h2,
            state: Arc::new(Mutex::new(AutoH3State {
                generation: 0,
                cooldown_until: None,
                warm_rx: None,
            })),
        })
    }

    #[cfg(test)]
    fn is_h3_in_cooldown(&self) -> bool {
        let mut guard = self.state.lock();
        match guard.cooldown_until {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                guard.cooldown_until = None;
                false
            }
            None => false,
        }
    }

    /// Returns `None` if H3 is cooling down, or a receiver for the in-flight background H3 warm task.
    fn start_or_join_h3_warm(&self) -> Option<watch::Receiver<Option<bool>>> {
        let mut guard = self.state.lock();
        if let Some(until) = guard.cooldown_until {
            if Instant::now() < until {
                return None;
            }
            guard.cooldown_until = None;
        }
        if let Some(ref rx) = guard.warm_rx {
            return Some(rx.clone());
        }

        let gen = guard.generation;
        let (tx, rx) = watch::channel(None);
        guard.warm_rx = Some(rx.clone());
        drop(guard);

        let h3 = Arc::clone(&self.h3);
        let state = Arc::clone(&self.state);
        let name = self.name.clone();

        tokio::spawn(async move {
            let ok = match tokio::time::timeout(H3_SESSION_TIMEOUT, h3.ensure_session()).await {
                Ok(Ok(())) => true,
                Ok(Err(err)) => {
                    warn!(proxy = %name, error = %err, "Auto proxy: HTTP/3 session failed; entering cooldown");
                    false
                }
                Err(_) => {
                    warn!(proxy = %name, "Auto proxy: HTTP/3 session timed out; entering cooldown");
                    false
                }
            };
            {
                let mut guard = state.lock();
                if guard.generation == gen {
                    guard.warm_rx = None;
                    if !ok {
                        guard.cooldown_until = Some(Instant::now() + H3_COOLDOWN_DURATION);
                    }
                }
            }
            let _ = tx.send(Some(ok));
        });

        Some(rx)
    }

    async fn ensure_preferred_session(&self) -> bool {
        if self.h3.has_active_session() {
            return true;
        }
        let Some(mut warm_rx) = self.start_or_join_h3_warm() else {
            return false;
        };

        let wait_h3 = async move {
            warm_rx
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|v| *v)
                .unwrap_or(false)
        };
        let h2_fut = async {
            tokio::time::sleep(H3_RACE_HEAD_START).await;
            self.h2.ensure_session().await
        };
        tokio::pin!(wait_h3);

        tokio::select! {
            h3_ok = &mut wait_h3 => h3_ok,
            h2_res = h2_fut => match h2_res {
                Ok(()) => false,
                Err(_) => wait_h3.await,
            }
        }
    }
}

#[async_trait]
impl Outbound for AutoProxyOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        if self.ensure_preferred_session().await {
            match self.h3.dial_tcp(target.clone()).await {
                Ok(stream) => return Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return Err(err),
                Err(err) => {
                    let timed_out = err.kind() == io::ErrorKind::TimedOut;
                    warn!(
                        proxy = %self.name,
                        error = %err,
                        "Auto proxy: H3 dial failed; falling back to HTTP/2"
                    );
                    let stream = self.h2.dial_tcp(target).await?;
                    if timed_out {
                        self.h3.on_network_changed();
                        let mut guard = self.state.lock();
                        guard.cooldown_until = Some(Instant::now() + H3_COOLDOWN_DURATION);
                    }
                    return Ok(stream);
                }
            }
        }
        self.h2.dial_tcp(target).await
    }

    async fn prewarm(&self) {
        if !self.ensure_preferred_session().await {
            let _ = self.h2.ensure_session().await;
        }
    }

    fn on_network_changed(&self) {
        {
            let mut guard = self.state.lock();
            guard.generation = guard.generation.wrapping_add(1);
            guard.cooldown_until = None;
            guard.warm_rx = None;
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
    use crate::test_support::self_signed_tls_config;
    use http::{Method, Response, StatusCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_h2_only_echo_proxy() -> (std::net::SocketAddr, Arc<rustls::RootCertStore>) {
        let (server_tls, roots) = self_signed_tls_config(b"h2");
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

        (addr, roots)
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

        stream.write_all(b"auto-h2-ok").await.unwrap();
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"auto-h2-ok");

        let deadline = Instant::now() + Duration::from_secs(6);
        while !outbound.is_h3_in_cooldown() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(outbound.is_h3_in_cooldown());

        outbound.on_network_changed();
        assert!(!outbound.is_h3_in_cooldown());

        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_auto_h2_pooled_race_does_not_cooldown_slow_h3() {
        let (h2_tls, roots) = self_signed_tls_config(b"h2");
        let mut h3_tls = h2_tls.clone();
        h3_tls.alpn_protocols = vec![b"h3".to_vec()];

        let h2_acceptor = TlsAcceptor::from(Arc::new(h2_tls));
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = tcp_listener.accept().await {
                let acceptor = h2_acceptor.clone();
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
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(bytes::Bytes::from_static(b"via-h2"), true);
                        }
                    }
                });
            }
        });

        let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(h3_tls).unwrap(),
        ));
        let quic_ep = quinn::Endpoint::server(quic_cfg, addr).unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = quic_ep.accept().await {
                tokio::spawn(async move {
                    // Simulate a distant proxy (>150 ms QUIC handshake) without a production test seam.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut discard = [0u8; 256];
                            let _ = recv.read(&mut discard).await;
                            // HEADERS (type 1, len 3): 200 OK + DATA (type 0, len 6): "via-h3"
                            let reply = [
                                0x01, 0x03, 0x00, 0x00, 0xd9, 0x00, 0x06, b'v', b'i', b'a', b'-',
                                b'h', b'3',
                            ];
                            let _ = send.write_all(&reply).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        let mut cfg = H2ProxyConfig::new("auto-slow-h3", "127.0.0.1", addr.port());
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let outbound = AutoProxyOutbound::new(cfg, None).unwrap();
        outbound.h2.ensure_session().await.unwrap();

        let mut s1 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();
        let mut b1 = [0u8; 6];
        s1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"via-h2");
        assert!(!outbound.is_h3_in_cooldown());

        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut s2 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();
        let mut b2 = [0u8; 6];
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"via-h3");
        assert!(!outbound.is_h3_in_cooldown());

        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_auto_mid_session_h3_timeout_falls_back_to_h2_and_cools_down() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (h2_tls, roots) = self_signed_tls_config(b"h2");
        let mut h3_tls = h2_tls.clone();
        h3_tls.alpn_protocols = vec![b"h3".to_vec()];

        let h2_acceptor = TlsAcceptor::from(Arc::new(h2_tls));
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = tcp_listener.accept().await {
                let acceptor = h2_acceptor.clone();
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
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(bytes::Bytes::from_static(b"via-h2"), true);
                        }
                    }
                });
            }
        });

        let blackhole = Arc::new(AtomicBool::new(false));
        let blackhole_srv = Arc::clone(&blackhole);
        let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(h3_tls).unwrap(),
        ));
        let quic_ep = quinn::Endpoint::server(quic_cfg, addr).unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = quic_ep.accept().await {
                let blackhole_conn = Arc::clone(&blackhole_srv);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let blackhole_stream = Arc::clone(&blackhole_conn);
                        tokio::spawn(async move {
                            let mut discard = [0u8; 256];
                            let _ = recv.read(&mut discard).await;
                            if blackhole_stream.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                return;
                            }
                            let reply = [
                                0x01, 0x03, 0x00, 0x00, 0xd9, 0x00, 0x06, b'v', b'i', b'a', b'-',
                                b'h', b'3',
                            ];
                            let _ = send.write_all(&reply).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        let mut cfg = H2ProxyConfig::new("auto-h3-blackhole", "127.0.0.1", addr.port());
        cfg.sni = Some("localhost".to_string());
        cfg.custom_roots = Some(roots);

        let mut outbound = AutoProxyOutbound::new(cfg, None).unwrap();
        let h3_inner = Arc::try_unwrap(outbound.h3)
            .ok()
            .unwrap()
            .with_connect_timeout(Duration::from_millis(200));
        outbound.h3 = Arc::new(h3_inner);

        let mut s1 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();
        let mut b1 = [0u8; 6];
        s1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"via-h3");

        blackhole.store(true, Ordering::SeqCst);

        let mut s2 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();
        let mut b2 = [0u8; 6];
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"via-h2");
        assert!(outbound.is_h3_in_cooldown());

        let start = Instant::now();
        let mut s3 = outbound
            .dial_tcp(TargetAddr::Domain("example.com".to_string(), 443))
            .await
            .unwrap();
        let mut b3 = [0u8; 6];
        s3.read_exact(&mut b3).await.unwrap();
        assert_eq!(&b3, b"via-h2");
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "subsequent dial during cooldown must not wait on H3 (took {:?})",
            start.elapsed()
        );

        outbound.shutdown().await;
    }
}
