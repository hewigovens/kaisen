use super::packet::{to_smol_ip, TcpFlowKey};
use super::stats::TunnelStats;
use crate::dns::DnsDispatcher;
use crate::router::{RouteKind, Router};
use bytes::{Buf, Bytes, BytesMut};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::IpEndpoint;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::AbortHandle;
use tracing::{debug, trace};

/// Compact per-socket buffers to keep iOS NEPacketTunnelProvider RSS < 15 MB.
pub const TCP_RX_BUF_SIZE: usize = 16 * 1024;
pub const TCP_TX_BUF_SIZE: usize = 16 * 1024;
pub(super) const MAX_TCP_SESSIONS: usize = 256;
const MAX_PENDING_TO_TUN_BYTES: usize = 64 * 1024;
const MAX_PENDING_TO_OUTBOUND_BYTES: usize = 64 * 1024;
const TCP_SOCKET_TIMEOUT_SECS: u64 = 60;
const TCP_KEEPALIVE_SECS: u64 = 20;

pub(super) enum BridgeToStack {
    Data { handle: SocketHandle, data: Bytes },
    Close { handle: SocketHandle },
}

struct TcpSession {
    key: TcpFlowKey,
    to_outbound: Option<mpsc::Sender<Vec<u8>>>,
    tx_permits: Arc<Semaphore>,
    pending_to_tun: VecDeque<Bytes>,
    rx_permits: Arc<Semaphore>,
    outbound_closed: bool,
    bridge_abort: AbortHandle,
}

/// Manages active `smoltcp` TCP sockets and their async outbound bridge tasks.
pub(super) struct TcpRelay<'a> {
    pub(super) sockets: SocketSet<'a>,
    active_flows: HashMap<TcpFlowKey, SocketHandle>,
    sessions: HashMap<SocketHandle, TcpSession>,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    stats: Arc<TunnelStats>,
    bridge_tx: mpsc::Sender<BridgeToStack>,
    tx_drain_notify: Arc<Notify>,
}

impl TcpRelay<'_> {
    pub(super) fn new(
        router: Arc<Router>,
        dns: Arc<DnsDispatcher>,
        stats: Arc<TunnelStats>,
        bridge_tx: mpsc::Sender<BridgeToStack>,
        tx_drain_notify: Arc<Notify>,
    ) -> Self {
        Self {
            sockets: SocketSet::new(vec![]),
            active_flows: HashMap::new(),
            sessions: HashMap::new(),
            router,
            dns,
            stats,
            bridge_tx,
            tx_drain_notify,
        }
    }

    pub(super) fn accept_syn(&mut self, flow_key: TcpFlowKey) {
        if self.sessions.len() >= MAX_TCP_SESSIONS {
            // Leave no listening socket so smoltcp replies to the SYN with an immediate RST.
            trace!(dst = %flow_key.dst_ip, port = flow_key.dst_port, "TCP session cap reached; letting smoltcp RST SYN");
            return;
        }
        let std::collections::hash_map::Entry::Vacant(entry) = self.active_flows.entry(flow_key)
        else {
            return;
        };

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_timeout(Some(SmolDuration::from_secs(TCP_SOCKET_TIMEOUT_SECS)));
        sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
        let listen_ep = IpEndpoint::new(to_smol_ip(flow_key.dst_ip), flow_key.dst_port);
        if sock.listen(listen_ep).is_err() {
            return;
        }

        let handle = self.sockets.add(sock);
        let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<Vec<u8>>(32);
        let rx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_TUN_BYTES));
        let tx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_OUTBOUND_BYTES));
        entry.insert(handle);

        let bridge_abort = self.spawn_tcp_bridge(
            handle,
            flow_key,
            to_outbound_rx,
            Arc::clone(&rx_permits),
            Arc::clone(&tx_permits),
        );
        self.sessions.insert(
            handle,
            TcpSession {
                key: flow_key,
                to_outbound: Some(to_outbound_tx),
                tx_permits,
                pending_to_tun: VecDeque::new(),
                rx_permits,
                outbound_closed: false,
                bridge_abort,
            },
        );
        self.stats
            .active_tcp_sessions
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .total_tcp_sessions
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn apply(&mut self, msg: BridgeToStack) {
        match msg {
            BridgeToStack::Data { handle, data } => {
                if let Some(sess) = self.sessions.get_mut(&handle) {
                    if !data.is_empty() {
                        sess.pending_to_tun.push_back(data);
                    }
                }
            }
            BridgeToStack::Close { handle } => {
                if let Some(sess) = self.sessions.get_mut(&handle) {
                    sess.outbound_closed = true;
                }
            }
        }
    }

    /// Pump data between `smoltcp` TCP sockets and outbound bridges, reaping closed/stale sockets.
    pub(super) fn pump(&mut self) {
        let mut closed_handles = Vec::new();
        for (&handle, sess) in self.sessions.iter_mut() {
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);

            if sock.can_recv() {
                if let Some(ref tx) = sess.to_outbound {
                    let avail = sess.tx_permits.available_permits();
                    if avail > 0 {
                        let _ = sock.recv(|data| {
                            if data.is_empty() {
                                return (0, ());
                            }
                            let take_len = data.len().min(avail);
                            let Ok(permit) = sess.tx_permits.try_acquire_many(take_len as u32)
                            else {
                                return (0, ());
                            };
                            match tx.try_send(data[..take_len].to_vec()) {
                                Ok(()) => {
                                    permit.forget();
                                    (take_len, ())
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    drop(permit);
                                    (0, ())
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    drop(permit);
                                    (take_len, ())
                                }
                            }
                        });
                    }
                }
            }

            // Propagate client FIN to outbound once rx is drained (never during SynReceived).
            let client_fin = matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            );
            if client_fin && !sock.can_recv() {
                sess.to_outbound.take();
            }

            while sock.can_send() {
                let Some(front) = sess.pending_to_tun.front_mut() else {
                    break;
                };
                match sock.send_slice(front) {
                    Ok(0) | Err(_) => break,
                    Ok(written) => {
                        front.advance(written);
                        if front.is_empty() {
                            sess.pending_to_tun.pop_front();
                        }
                        sess.rx_permits.add_permits(written);
                    }
                }
            }

            if sess.outbound_closed && sess.pending_to_tun.is_empty() && sock.is_open() {
                sock.close();
            }

            if matches!(
                sock.state(),
                TcpState::Closed | TcpState::TimeWait | TcpState::Listen
            ) {
                closed_handles.push(handle);
            }
        }

        for handle in closed_handles {
            if let Some(sess) = self.sessions.remove(&handle) {
                sess.rx_permits.close();
                sess.bridge_abort.abort();
                self.active_flows.remove(&sess.key);
                self.stats
                    .active_tcp_sessions
                    .fetch_sub(1, Ordering::Relaxed);
            }
            self.sockets.remove(handle);
        }
    }

    fn spawn_tcp_bridge(
        &self,
        handle: SocketHandle,
        flow: TcpFlowKey,
        mut from_tun_rx: mpsc::Receiver<Vec<u8>>,
        rx_permits: Arc<Semaphore>,
        tx_permits: Arc<Semaphore>,
    ) -> AbortHandle {
        let router = Arc::clone(&self.router);
        let dns = Arc::clone(&self.dns);
        let stats = Arc::clone(&self.stats);
        let to_stack_tx = self.bridge_tx.clone();
        let tx_drain_notify = Arc::clone(&self.tx_drain_notify);
        let join = tokio::spawn(async move {
            let Ok(resolved_domain) = dns.pool().resolve_dst_ip(flow.dst_ip) else {
                trace!(dst = %flow.dst_ip, port = flow.dst_port, "dropping unmapped Fake-IP TCP flow");
                let _ = to_stack_tx.send(BridgeToStack::Close { handle }).await;
                return;
            };

            let Some((kind, outbound, target)) = router
                .route_async(flow.dst_ip, resolved_domain.clone(), flow.dst_port)
                .await
            else {
                let label = resolved_domain
                    .map(|d| format!("{d}:{}", flow.dst_port))
                    .unwrap_or_else(|| format!("{}:{}", flow.dst_ip, flow.dst_port));
                stats.record_connection_start(label, "Reject", "reject", false);
                trace!(dst = %flow.dst_ip, port = flow.dst_port, "TCP flow rejected by rule");
                let _ = to_stack_tx.send(BridgeToStack::Close { handle }).await;
                return;
            };
            trace!(?kind, outbound = outbound.name(), %target, "dialing TCP flow");

            let route_label = match kind {
                RouteKind::LocalDev => "LocalDev",
                RouteKind::Tailnet => "Tailnet",
                RouteKind::Proxy => "Proxy",
                RouteKind::Direct => "Direct",
                RouteKind::Reject => "Reject",
            };
            let conn_id = stats.record_connection_start(
                target.to_string(),
                route_label,
                outbound.name(),
                true,
            );

            struct ActiveGuard {
                stats: Arc<TunnelStats>,
                id: u64,
            }
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    self.stats.record_connection_end(self.id);
                }
            }
            let _active_guard = ActiveGuard {
                stats: Arc::clone(&stats),
                id: conn_id,
            };

            let stream = match outbound.dial_tcp(target.clone()).await {
                Ok(s) => s,
                Err(err) => {
                    debug!(outbound = outbound.name(), %target, error = %err, "TCP dial failed");
                    let _ = to_stack_tx.send(BridgeToStack::Close { handle }).await;
                    return;
                }
            };

            let (mut rd, mut wr) = tokio::io::split(stream);

            let read_fut = async {
                let mut buf = BytesMut::with_capacity(TCP_TX_BUF_SIZE);
                loop {
                    if buf.capacity() < 4096 {
                        buf.reserve(TCP_TX_BUF_SIZE);
                    }
                    match rd.read_buf(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = buf.split().freeze();
                            let Ok(permit) = rx_permits.acquire_many(n as u32).await else {
                                break;
                            };
                            permit.forget();
                            if to_stack_tx
                                .send(BridgeToStack::Data {
                                    handle,
                                    data: chunk,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = to_stack_tx.send(BridgeToStack::Close { handle }).await;
            };

            let write_fut = async {
                while let Some(chunk) = from_tun_rx.recv().await {
                    let len = chunk.len();
                    let write_res = wr.write_all(&chunk).await;
                    tx_permits.add_permits(len);
                    tx_drain_notify.notify_one();
                    if write_res.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            };

            tokio::join!(read_fut, write_fut);
        });
        join.abort_handle()
    }
}

impl Drop for TcpRelay<'_> {
    fn drop(&mut self) {
        for (_, sess) in self.sessions.drain() {
            sess.rx_permits.close();
            sess.bridge_abort.abort();
            self.stats
                .active_tcp_sessions
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}
