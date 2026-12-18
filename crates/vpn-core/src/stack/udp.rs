use super::packet::{
    build_ip_udp_packet, TcpFlowKey, IPV4_HEADER_LEN, IPV6_HEADER_LEN, UDP_HEADER_LEN,
};
use crate::dns::DnsDispatcher;
use crate::router::Router;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::trace;

// Bounded to stay inside the 50 MB iOS memory ceiling.
const MAX_UDP_SESSIONS: usize = 64;
const UDP_SESSION_QUEUE: usize = 32;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const UDP_RECV_BUF_SIZE: usize = 2048;
const MAX_IPV4_UDP_PAYLOAD: usize = super::device::MTU - IPV4_HEADER_LEN - UDP_HEADER_LEN;
const MAX_IPV6_UDP_PAYLOAD: usize = super::device::MTU - IPV6_HEADER_LEN - UDP_HEADER_LEN;

struct UdpSessionEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

pub(super) struct UdpRelay {
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    reply_tx: mpsc::Sender<Vec<u8>>,
    sessions: HashMap<TcpFlowKey, UdpSessionEntry>,
}

impl UdpRelay {
    pub(super) fn new(
        router: Arc<Router>,
        dns: Arc<DnsDispatcher>,
        reply_tx: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self {
            router,
            dns,
            reply_tx,
            sessions: HashMap::new(),
        }
    }

    pub(super) fn dispatch(&mut self, flow: TcpFlowKey, mut payload: Vec<u8>) {
        if is_multicast_or_broadcast(flow.dst_ip) {
            return;
        }
        let now = Instant::now();

        if let Some(entry) = self.sessions.get_mut(&flow) {
            match entry.tx.try_send(payload) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                    entry.last_active = now;
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    payload = returned;
                    self.sessions.remove(&flow);
                }
            }
        }

        self.make_room();
        let (tx, rx) = mpsc::channel::<Vec<u8>>(UDP_SESSION_QUEUE);
        let _ = tx.try_send(payload);
        self.sessions.insert(
            flow,
            UdpSessionEntry {
                tx,
                last_active: now,
            },
        );
        tokio::spawn(run_session(
            flow,
            rx,
            Arc::clone(&self.router),
            Arc::clone(&self.dns),
            self.reply_tx.clone(),
        ));
    }

    fn make_room(&mut self) {
        if self.sessions.len() < MAX_UDP_SESSIONS {
            return;
        }
        self.sessions.retain(|_, entry| !entry.tx.is_closed());
        if self.sessions.len() < MAX_UDP_SESSIONS {
            return;
        }
        if let Some((&oldest_key, _)) = self.sessions.iter().min_by_key(|(_, e)| e.last_active) {
            self.sessions.remove(&oldest_key);
        }
    }
}

async fn run_session(
    flow: TcpFlowKey,
    mut from_tun: mpsc::Receiver<Vec<u8>>,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    reply_tx: mpsc::Sender<Vec<u8>>,
) {
    let Ok(resolved_domain) = dns.pool().resolve_dst_ip(flow.dst_ip) else {
        trace!(dst = %flow.dst_ip, port = flow.dst_port, "dropping unmapped Fake-IP UDP flow");
        return;
    };
    let Some((_kind, outbound, target)) = router
        .route_async(flow.dst_ip, resolved_domain, flow.dst_port)
        .await
    else {
        return;
    };
    let sock = match outbound.dial_udp(target.clone()).await {
        Ok(s) => s,
        Err(err) => {
            trace!(
                outbound = outbound.name(),
                %target,
                error = %err,
                "UDP dial skipped"
            );
            return;
        }
    };

    let mut recv_buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let max_payload = match flow.src_ip {
        IpAddr::V4(_) => MAX_IPV4_UDP_PAYLOAD,
        IpAddr::V6(_) => MAX_IPV6_UDP_PAYLOAD,
    };
    loop {
        tokio::select! {
            maybe_pkt = from_tun.recv() => {
                let Some(data) = maybe_pkt else { break };
                if sock.send_to(&data, target.clone()).await.is_err() {
                    break;
                }
            }
            recv_res = tokio::time::timeout(UDP_IDLE_TIMEOUT, sock.recv_from(&mut recv_buf)) => {
                let n = match recv_res {
                    Ok(Ok((0, _))) => continue,
                    Ok(Ok((n, _peer))) => n,
                    _ => break,
                };
                if n > max_payload {
                    trace!(bytes = n, max = max_payload, "dropping oversized UDP reply");
                    continue;
                }
                let Some(reply_pkt) = build_ip_udp_packet(
                    flow.dst_ip,
                    flow.dst_port,
                    flow.src_ip,
                    flow.src_port,
                    &recv_buf[..n],
                ) else {
                    continue;
                };
                if reply_tx.send(reply_pkt).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn is_multicast_or_broadcast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::FakeIpPool;
    use crate::outbound::{AsyncReadWrite, DirectOutbound, Outbound, TargetAddr};
    use crate::router::RouterConfig;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::io;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    struct TcpOnlyStub;

    #[async_trait]
    impl Outbound for TcpOnlyStub {
        fn name(&self) -> &str {
            "tcp-only"
        }

        async fn dial_tcp(&self, _target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
        }
    }

    #[tokio::test]
    async fn test_udp_relay_forwards_and_rewrites_reply() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let direct: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
        let stub: Arc<dyn Outbound> = Arc::new(TcpOnlyStub);
        let router = Arc::new(Router::new(
            RouterConfig::default(),
            Some(Arc::clone(&stub)),
            Arc::clone(&stub),
            Arc::clone(&direct),
            Arc::clone(&direct),
        ));
        let dns = Arc::new(DnsDispatcher::new(
            Arc::new(FakeIpPool::default()),
            HashMap::new(),
        ));
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let mut relay = UdpRelay::new(router, dns, reply_tx);

        let flow = TcpFlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            src_port: 54321,
            dst_ip: echo_addr.ip(),
            dst_port: echo_addr.port(),
        };
        relay.dispatch(flow, b"ping-udp".to_vec());

        let reply_pkt = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("timed out waiting for UDP reply")
            .expect("reply channel closed");

        let (reply_flow, payload) = super::super::packet::parse_udp_packet(&reply_pkt).unwrap();
        assert_eq!(reply_flow.src_ip, flow.dst_ip);
        assert_eq!(reply_flow.src_port, flow.dst_port);
        assert_eq!(reply_flow.dst_ip, flow.src_ip);
        assert_eq!(reply_flow.dst_port, flow.src_port);
        assert_eq!(payload, b"ping-udp");
    }

    #[tokio::test]
    async fn test_udp_relay_cleans_up_unsupported_outbound() {
        let stub: Arc<dyn Outbound> = Arc::new(TcpOnlyStub);
        let router = Arc::new(Router::new(
            RouterConfig::default(),
            Some(Arc::clone(&stub)),
            Arc::clone(&stub),
            Arc::clone(&stub),
            Arc::clone(&stub),
        ));
        let dns = Arc::new(DnsDispatcher::new(
            Arc::new(FakeIpPool::default()),
            HashMap::new(),
        ));
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let mut relay = UdpRelay::new(router, dns, reply_tx);

        let flow = TcpFlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            src_port: 40000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        relay.dispatch(flow, b"quic-init".to_vec());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(relay.sessions.get(&flow).is_some_and(|e| e.tx.is_closed()));
    }
}
