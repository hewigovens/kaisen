use super::packet::{to_smol_ip, TcpFlowKey};
use super::stats::TunnelStats;
use super::tcp_bridge::TcpBridge;
use crate::dns::DnsDispatcher;
use crate::router::Router;
use bytes::{Buf, Bytes};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::IpEndpoint;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::AbortHandle;
use tracing::trace;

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

impl TcpSession {
    /// Hands bytes the client sent to the bridge, taking no more than the outbound byte budget
    /// allows so a slow upstream closes the client's TCP window instead of growing a queue.
    fn forward_client_data(&self, sock: &mut tcp::Socket) {
        let Some(tx) = &self.to_outbound else {
            return;
        };
        let avail = self.tx_permits.available_permits();
        if !sock.can_recv() || avail == 0 {
            return;
        }
        let _ = sock.recv(|data| {
            if data.is_empty() {
                return (0, ());
            }
            let take_len = data.len().min(avail);
            let Ok(permit) = self.tx_permits.try_acquire_many(take_len as u32) else {
                return (0, ());
            };
            match tx.try_send(data[..take_len].to_vec()) {
                Ok(()) => {
                    permit.forget();
                    (take_len, ())
                }
                Err(mpsc::error::TrySendError::Full(_)) => (0, ()),
                // The bridge is gone: discard what the client sends from here on.
                Err(mpsc::error::TrySendError::Closed(_)) => (take_len, ()),
            }
        });
    }

    /// Writes queued upstream bytes into the socket and returns their budget to the bridge.
    fn deliver_outbound_data(&mut self, sock: &mut tcp::Socket) {
        while sock.can_send() {
            let Some(front) = self.pending_to_tun.front_mut() else {
                break;
            };
            match sock.send_slice(front) {
                Ok(0) | Err(_) => break,
                Ok(written) => {
                    front.advance(written);
                    if front.is_empty() {
                        self.pending_to_tun.pop_front();
                    }
                    self.rx_permits.add_permits(written);
                }
            }
        }
    }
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

        let Some(sock) = listening_socket(flow_key) else {
            return;
        };
        let handle = self.sockets.add(sock);
        let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<Vec<u8>>(32);
        let rx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_TUN_BYTES));
        let tx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_OUTBOUND_BYTES));
        entry.insert(handle);

        let bridge = TcpBridge {
            handle,
            flow: flow_key,
            router: Arc::clone(&self.router),
            dns: Arc::clone(&self.dns),
            stats: Arc::clone(&self.stats),
            to_stack: self.bridge_tx.clone(),
            from_tun: to_outbound_rx,
            rx_permits: Arc::clone(&rx_permits),
            tx_permits: Arc::clone(&tx_permits),
            tx_drain_notify: Arc::clone(&self.tx_drain_notify),
        };
        let bridge_abort = tokio::spawn(bridge.run()).abort_handle();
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

            sess.forward_client_data(sock);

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

            sess.deliver_outbound_data(sock);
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
}

/// A socket listening on exactly the flow's destination, so smoltcp completes the handshake
/// for this SYN.
fn listening_socket(flow_key: TcpFlowKey) -> Option<tcp::Socket<'static>> {
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.set_timeout(Some(SmolDuration::from_secs(TCP_SOCKET_TIMEOUT_SECS)));
    sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
    let listen_ep = IpEndpoint::new(to_smol_ip(flow_key.dst_ip), flow_key.dst_port);
    sock.listen(listen_ep).ok()?;
    Some(sock)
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
