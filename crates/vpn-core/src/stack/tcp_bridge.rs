use super::packet::TcpFlowKey;
use super::stats::TunnelStats;
use super::tcp::{BridgeToStack, TCP_TX_BUF_SIZE};
use crate::dns::DnsDispatcher;
use crate::outbound::AsyncReadWrite;
use crate::router::Router;
use bytes::BytesMut;
use smoltcp::iface::SocketHandle;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Notify, Semaphore};
use tracing::{debug, trace};

/// The async half of one TCP flow: routes and dials the destination, then copies bytes between
/// the outbound stream and the flow's `smoltcp` socket (reached through the tunnel loop).
pub(super) struct TcpBridge {
    pub(super) handle: SocketHandle,
    pub(super) flow: TcpFlowKey,
    pub(super) router: Arc<Router>,
    pub(super) dns: Arc<DnsDispatcher>,
    pub(super) stats: Arc<TunnelStats>,
    pub(super) to_stack: mpsc::Sender<BridgeToStack>,
    pub(super) from_tun: mpsc::Receiver<Vec<u8>>,
    /// Byte budget for data queued towards the client; refilled as the socket accepts it.
    pub(super) rx_permits: Arc<Semaphore>,
    /// Byte budget for data queued towards the outbound; refilled here after each write.
    pub(super) tx_permits: Arc<Semaphore>,
    pub(super) tx_drain_notify: Arc<Notify>,
}

/// Marks a connection as active in the traffic stats until dropped.
struct ActiveConnection {
    stats: Arc<TunnelStats>,
    id: u64,
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.stats.record_connection_end(self.id);
    }
}

impl TcpBridge {
    pub(super) async fn run(self) {
        let Some((stream, _active)) = self.dial().await else {
            let _ = self
                .to_stack
                .send(BridgeToStack::Close {
                    handle: self.handle,
                })
                .await;
            return;
        };
        let (rd, wr) = tokio::io::split(stream);
        tokio::join!(
            outbound_to_stack(rd, self.handle, &self.to_stack, &self.rx_permits),
            stack_to_outbound(wr, self.from_tun, &self.tx_permits, &self.tx_drain_notify),
        );
    }

    /// Routes and dials the flow, recording it in the traffic stats. `None` means the flow
    /// has no Fake-IP mapping, a rule rejected it, or the dial failed.
    async fn dial(&self) -> Option<(Box<dyn AsyncReadWrite>, ActiveConnection)> {
        let flow = self.flow;
        let Ok(resolved_domain) = self.dns.pool().resolve_dst_ip(flow.dst_ip) else {
            trace!(dst = %flow.dst_ip, port = flow.dst_port, "dropping unmapped Fake-IP TCP flow");
            return None;
        };

        let Some((kind, outbound, target)) = self
            .router
            .route_async(flow.dst_ip, resolved_domain.clone(), flow.dst_port)
            .await
        else {
            let label = resolved_domain
                .map(|d| format!("{d}:{}", flow.dst_port))
                .unwrap_or_else(|| format!("{}:{}", flow.dst_ip, flow.dst_port));
            self.stats
                .record_connection_start(label, "Reject", "reject", false);
            trace!(dst = %flow.dst_ip, port = flow.dst_port, "TCP flow rejected by rule");
            return None;
        };
        trace!(?kind, outbound = outbound.name(), %target, "dialing TCP flow");

        let active = ActiveConnection {
            id: self.stats.record_connection_start(
                target.to_string(),
                kind.label(),
                outbound.name(),
                true,
            ),
            stats: Arc::clone(&self.stats),
        };
        match outbound.dial_tcp(target.clone()).await {
            Ok(stream) => Some((stream, active)),
            Err(err) => {
                debug!(outbound = outbound.name(), %target, error = %err, "TCP dial failed");
                None
            }
        }
    }
}

/// Copies upstream bytes to the stack, waiting for budget first so a slow client backpressures
/// the upstream read. Ends by telling the stack to close the socket.
async fn outbound_to_stack(
    mut rd: ReadHalf<Box<dyn AsyncReadWrite>>,
    handle: SocketHandle,
    to_stack: &mpsc::Sender<BridgeToStack>,
    rx_permits: &Semaphore,
) {
    let mut buf = BytesMut::with_capacity(TCP_TX_BUF_SIZE);
    loop {
        if buf.capacity() < 4096 {
            buf.reserve(TCP_TX_BUF_SIZE);
        }
        let n = match rd.read_buf(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let data = buf.split().freeze();
        let Ok(permit) = rx_permits.acquire_many(n as u32).await else {
            break;
        };
        permit.forget();
        if to_stack
            .send(BridgeToStack::Data { handle, data })
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = to_stack.send(BridgeToStack::Close { handle }).await;
}

/// Writes the client's bytes upstream, returning their budget and waking the tunnel loop after
/// each write so it can pull more from the socket.
async fn stack_to_outbound(
    mut wr: WriteHalf<Box<dyn AsyncReadWrite>>,
    mut from_tun: mpsc::Receiver<Vec<u8>>,
    tx_permits: &Semaphore,
    tx_drain_notify: &Notify,
) {
    while let Some(chunk) = from_tun.recv().await {
        let write_res = wr.write_all(&chunk).await;
        tx_permits.add_permits(chunk.len());
        tx_drain_notify.notify_one();
        if write_res.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
}
