use crate::config::H2ProxyConfig;
use crate::h2::H2ProxyOutbound;
use crate::h3::{H3DialError, H3ProxyOutbound};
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

impl AutoH3State {
    /// Whether H3 is cooling down; forgets a cooldown that has expired.
    fn in_cooldown(&mut self) -> bool {
        match self.cooldown_until {
            Some(until) if Instant::now() < until => true,
            _ => {
                self.cooldown_until = None;
                false
            }
        }
    }

    fn start_cooldown(&mut self) {
        self.cooldown_until = Some(Instant::now() + H3_COOLDOWN_DURATION);
    }
}

/// Adaptive HTTP proxy outbound: prefers HTTP/3 (QUIC) and transparently falls back to HTTP/2
/// if QUIC session establishment fails or is blocked on the current network. A target the
/// proxy refuses or cannot reach over a working QUIC path fails without trying HTTP/2.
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
        self.state.lock().in_cooldown()
    }

    /// Returns `None` if H3 is cooling down, or a receiver for the in-flight background H3 warm task.
    fn start_or_join_h3_warm(&self) -> Option<watch::Receiver<Option<bool>>> {
        let mut guard = self.state.lock();
        if guard.in_cooldown() {
            return None;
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
                        guard.start_cooldown();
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
        if !self.ensure_preferred_session().await {
            return self.h2.dial_tcp(target).await;
        }
        let h3_err = match self.h3.dial(&target).await {
            Ok(stream) => return Ok(stream),
            // The proxy already answered for this target, so HTTP/2 would only repeat the wait.
            Err(H3DialError::Target(err)) => return Err(err),
            Err(H3DialError::Transport(err) | H3DialError::SessionDead(err)) => err,
        };
        warn!(
            proxy = %self.name,
            error = %h3_err,
            "Auto proxy: H3 dial failed; falling back to HTTP/2"
        );
        let stream = self.h2.dial_tcp(target).await?;
        // H3 timed out where H2 just succeeded, so QUIC is black-holed rather than the target
        // being unreachable: drop the H3 session and stop preferring it for a while.
        if h3_err.kind() == io::ErrorKind::TimedOut {
            self.h3.on_network_changed();
            self.state.lock().start_cooldown();
        }
        Ok(stream)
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
    use crate::test_support::{
        local_proxy_config, quic_server_config, response, self_signed_tls, serve_h2,
    };
    use http::{Method, StatusCode};
    use rustls::RootCertStore;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    /// HEADERS (type 1, len 3) carrying `:status: 200`, then DATA (type 0, len 6) `via-h3`.
    const VIA_H3_REPLY: [u8; 13] = [
        0x01, 0x03, 0x00, 0x00, 0xd9, 0x00, 0x06, b'v', b'i', b'a', b'-', b'h', b'3',
    ];

    /// A proxy that answers `CONNECT` with a body naming the transport that carried it:
    /// `via-h2` over TCP, `via-h3` over QUIC on the same port.
    struct TaggingProxy {
        addr: SocketAddr,
        roots: Arc<RootCertStore>,
        /// While set, the QUIC side reads `CONNECT` requests but never answers them, like a
        /// proxy whose target is unreachable.
        stall_h3: Arc<AtomicBool>,
        /// While set, UDP is dropped in both directions, like a network that blocks QUIC.
        drop_udp: Arc<AtomicBool>,
    }

    /// The QUIC side delays its handshake by `h3_handshake_delay`.
    async fn spawn_tagging_proxy(h3_handshake_delay: Duration) -> TaggingProxy {
        let (tls, roots) = self_signed_tls();
        let h2 = serve_h2(tls.clone(), |request, mut respond| async move {
            if request.method() != Method::CONNECT {
                return;
            }
            if let Ok(mut send) = respond.send_response(response(StatusCode::OK), false) {
                let _ = send.send_data(bytes::Bytes::from_static(b"via-h2"), true);
            }
        })
        .await;

        let stall_h3 = Arc::new(AtomicBool::new(false));
        let drop_udp = Arc::new(AtomicBool::new(false));
        let endpoint =
            quinn::Endpoint::server(quic_server_config(tls), "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let front = UdpSocket::bind(h2.addr).await.unwrap();
        tokio::spawn(relay_udp(
            front,
            endpoint.local_addr().unwrap(),
            Arc::clone(&drop_udp),
        ));

        let stall = Arc::clone(&stall_h3);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let stall = Arc::clone(&stall);
                tokio::spawn(async move {
                    tokio::time::sleep(h3_handshake_delay).await;
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let stall = Arc::clone(&stall);
                        tokio::spawn(async move {
                            let mut discard = [0u8; 256];
                            let _ = recv.read(&mut discard).await;
                            if stall.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                return;
                            }
                            let _ = send.write_all(&VIA_H3_REPLY).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        TaggingProxy {
            addr: h2.addr,
            roots,
            stall_h3,
            drop_udp,
        }
    }

    /// Carries datagrams between the one client of `front` and `upstream`, unless `drop` is set.
    async fn relay_udp(front: UdpSocket, upstream: SocketAddr, drop: Arc<AtomicBool>) {
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(upstream).await.unwrap();
        let mut client = None;
        let (mut to_proxy, mut to_client) = ([0u8; 2048], [0u8; 2048]);
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut to_proxy) => {
                    client = Some(from);
                    if !drop.load(Ordering::SeqCst) {
                        let _ = back.send(&to_proxy[..n]).await;
                    }
                }
                Ok(n) = back.recv(&mut to_client) => {
                    if let (Some(client), false) = (client, drop.load(Ordering::SeqCst)) {
                        let _ = front.send_to(&to_client[..n], client).await;
                    }
                }
                else => return,
            }
        }
    }

    /// An Auto outbound for `proxy` whose H3 `CONNECT` gives up after 200 ms.
    fn auto_with_short_h3_timeout(name: &str, proxy: &TaggingProxy) -> AutoProxyOutbound {
        let config = local_proxy_config(name, proxy.addr, Arc::clone(&proxy.roots));
        let mut outbound = AutoProxyOutbound::new(config, None).unwrap();
        let h3 = Arc::into_inner(outbound.h3)
            .unwrap()
            .with_connect_timeout(Duration::from_millis(200));
        outbound.h3 = Arc::new(h3);
        outbound
    }

    fn example_com() -> TargetAddr {
        TargetAddr::Domain("example.com".to_string(), 443)
    }

    /// Dials through `outbound` and returns the transport tag the proxy answered with.
    async fn dial_tag(outbound: &AutoProxyOutbound) -> [u8; 6] {
        let mut stream = outbound.dial_tcp(example_com()).await.unwrap();
        let mut tag = [0u8; 6];
        stream.read_exact(&mut tag).await.unwrap();
        tag
    }

    #[tokio::test]
    async fn test_auto_proxy_falls_back_to_h2_and_resets_cooldown_on_network_change() {
        // Nothing listens on the UDP port, so H3 fails and Auto has to fall back to H2.
        let (tls, roots) = self_signed_tls();
        let server = serve_h2(tls, |request, mut respond| async move {
            let Ok(mut send) = respond.send_response(response(StatusCode::OK), false) else {
                return;
            };
            let mut body = request.into_body();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                if send.send_data(chunk, false).is_err() {
                    break;
                }
            }
            let _ = send.send_data(bytes::Bytes::new(), true);
        })
        .await;

        let config = local_proxy_config("auto-test", server.addr, roots);
        let outbound = AutoProxyOutbound::new(config, None).unwrap();
        assert!(!outbound.is_h3_in_cooldown());

        let mut stream = outbound
            .dial_tcp(example_com())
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
        // A QUIC handshake slower than the 150 ms head start, as with a distant proxy.
        let proxy = spawn_tagging_proxy(Duration::from_millis(300)).await;
        let config = local_proxy_config("auto-slow-h3", proxy.addr, proxy.roots);
        let outbound = AutoProxyOutbound::new(config, None).unwrap();
        outbound.h2.ensure_session().await.unwrap();

        assert_eq!(&dial_tag(&outbound).await, b"via-h2");
        assert!(!outbound.is_h3_in_cooldown());

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(&dial_tag(&outbound).await, b"via-h3");
        assert!(!outbound.is_h3_in_cooldown());

        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_auto_blackholed_h3_session_falls_back_to_h2_and_cools_down() {
        let proxy = spawn_tagging_proxy(Duration::ZERO).await;
        let outbound = auto_with_short_h3_timeout("auto-h3-blackhole", &proxy);
        assert_eq!(&dial_tag(&outbound).await, b"via-h3");

        proxy.drop_udp.store(true, Ordering::SeqCst);
        // Let datagrams that already passed the relay reach the client first.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(&dial_tag(&outbound).await, b"via-h2");
        assert!(outbound.is_h3_in_cooldown());

        let start = Instant::now();
        assert_eq!(&dial_tag(&outbound).await, b"via-h2");
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "subsequent dial during cooldown must not wait on H3 (took {:?})",
            start.elapsed()
        );

        outbound.shutdown().await;
    }

    #[tokio::test]
    async fn test_auto_target_timeout_over_reachable_h3_does_not_retry_over_h2() {
        let proxy = spawn_tagging_proxy(Duration::ZERO).await;
        let outbound = auto_with_short_h3_timeout("auto-h3-stalled-target", &proxy);
        assert_eq!(&dial_tag(&outbound).await, b"via-h3");

        proxy.stall_h3.store(true, Ordering::SeqCst);
        // HTTP/2 would answer `via-h2` here, so an error proves it was not tried.
        let err = outbound.dial_tcp(example_com()).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!outbound.is_h3_in_cooldown());

        proxy.stall_h3.store(false, Ordering::SeqCst);
        assert_eq!(&dial_tag(&outbound).await, b"via-h3");

        outbound.shutdown().await;
    }
}
