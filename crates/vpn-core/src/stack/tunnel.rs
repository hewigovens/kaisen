use super::device::{VirtualTunDevice, MTU};
use super::packet::{
    parse_tcp_syn, parse_udp_packet, to_smol_ip, try_handle_dns_udp_packet_with_domain,
    try_reflect_local_dev_packet, TcpFlowKey,
};
use super::stats::TunnelStats;
use super::udp::UdpRelay;
use crate::dns::{is_fake_ip, DnsDispatcher};
use crate::router::{RouteKind, Router};
use crate::tun::PacketDevice;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::AbortHandle;
use tracing::{debug, trace, warn};

/// Compact per-socket buffers to keep iOS NEPacketTunnelProvider RSS < 15 MB.
pub const TCP_RX_BUF_SIZE: usize = 16 * 1024;
pub const TCP_TX_BUF_SIZE: usize = 16 * 1024;
const MAX_TCP_SESSIONS: usize = 256;
const MAX_PENDING_TO_TUN_BYTES: usize = 64 * 1024;
const MAX_PENDING_TO_OUTBOUND_BYTES: usize = 64 * 1024;
const TCP_SOCKET_TIMEOUT_SECS: u64 = 60;
const TCP_KEEPALIVE_SECS: u64 = 20;

enum BridgeToStack {
    Data { handle: SocketHandle, data: Vec<u8> },
    Close { handle: SocketHandle },
}

struct TcpSession {
    key: TcpFlowKey,
    to_outbound: Option<mpsc::Sender<Vec<u8>>>,
    tx_permits: Arc<Semaphore>,
    pending_to_tun: VecDeque<u8>,
    rx_permits: Arc<Semaphore>,
    outbound_closed: bool,
    bridge_abort: AbortHandle,
    created_poll: u64,
}

/// Run the userspace TUN + `smoltcp` TCP/DNS/UDP tunnel loop until `shutdown_rx` signals `true`.
pub async fn run_tunnel_loop<T: PacketDevice>(
    tun: T,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    stats: Arc<TunnelStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let start_instant = Instant::now();
    let now_smol = |start: Instant| -> SmolInstant {
        SmolInstant::from_millis(start.elapsed().as_millis() as i64)
    };

    let mut device = VirtualTunDevice::new();
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x4b61_6973_656e_3031;

    let mut iface = Interface::new(iface_cfg, &mut device, now_smol(start_instant));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 15));
        let _ = addrs.push(IpCidr::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 1), 64));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut active_flows: HashMap<TcpFlowKey, SocketHandle> = HashMap::new();
    let mut sessions: HashMap<SocketHandle, TcpSession> = HashMap::new();
    let mut poll_seq: u64 = 0;

    let (bridge_tx, mut bridge_rx) = mpsc::channel::<BridgeToStack>(512);
    let tx_drain_notify = Arc::new(Notify::new());
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<Vec<u8>>(128);
    let mut udp_relay = UdpRelay::new(Arc::clone(&router), Arc::clone(&dns), udp_reply_tx);
    let mut read_scratch = vec![0u8; MTU + 64];
    let mut write_scratch = Vec::with_capacity(MTU + 4);

    loop {
        while let Some(tx_pkt) = device.pop_tx() {
            stats
                .bytes_rx
                .fetch_add(tx_pkt.len() as u64, Ordering::Relaxed);
            if let Err(err) = tun
                .write_packet_with_scratch(&tx_pkt, &mut write_scratch)
                .await
            {
                warn!(error = %err, "TUN write error");
            }
        }

        let poll_delay = iface
            .poll_delay(now_smol(start_instant), &sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or(Duration::from_millis(50));

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("tunnel loop shutting down");
                    break;
                }
            }
            pkt_res = tun.read_packet(&mut read_scratch) => {
                let pkt = match pkt_res {
                    Ok(p) => p,
                    Err(err) => {
                        warn!(error = %err, "TUN read error, stopping tunnel loop");
                        cleanup_all_sessions(&mut sessions, &mut active_flows, &stats);
                        return Err(err);
                    }
                };
                stats.bytes_tx.fetch_add(pkt.len() as u64, Ordering::Relaxed);

                if let Some((dns_reply_pkt, domain)) = try_handle_dns_udp_packet_with_domain(&pkt, &dns) {
                    stats.dns_queries.fetch_add(1, Ordering::Relaxed);
                    if let Some(d) = domain {
                        stats.record_dns_query(d);
                    }
                    device.push_tx(dns_reply_pkt);
                    continue;
                }

                if let Some(reflected) = try_reflect_local_dev_packet(&pkt) {
                    device.push_tx(reflected);
                    continue;
                }

                if let Some((udp_flow, udp_payload)) = parse_udp_packet(&pkt) {
                    udp_relay.dispatch(udp_flow, udp_payload.to_vec());
                    continue;
                }

                if let Some(flow_key) = parse_tcp_syn(&pkt) {
                    if sessions.len() < MAX_TCP_SESSIONS {
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            active_flows.entry(flow_key)
                        {
                            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
                            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
                            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                            sock.set_timeout(Some(SmolDuration::from_secs(TCP_SOCKET_TIMEOUT_SECS)));
                            sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
                            let listen_ep = IpEndpoint::new(to_smol_ip(flow_key.dst_ip), flow_key.dst_port);
                            if sock.listen(listen_ep).is_ok() {
                                let handle = sockets.add(sock);
                                let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<Vec<u8>>(32);
                                let rx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_TUN_BYTES));
                                let tx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_OUTBOUND_BYTES));
                                entry.insert(handle);
                                let bridge_abort = spawn_tcp_bridge(
                                    handle,
                                    flow_key,
                                    Arc::clone(&router),
                                    Arc::clone(&dns),
                                    Arc::clone(&stats),
                                    to_outbound_rx,
                                    bridge_tx.clone(),
                                    Arc::clone(&rx_permits),
                                    Arc::clone(&tx_permits),
                                    Arc::clone(&tx_drain_notify),
                                );
                                sessions.insert(
                                    handle,
                                    TcpSession {
                                        key: flow_key,
                                        to_outbound: Some(to_outbound_tx),
                                        tx_permits,
                                        pending_to_tun: VecDeque::new(),
                                        rx_permits,
                                        outbound_closed: false,
                                        bridge_abort,
                                        created_poll: poll_seq,
                                    },
                                );
                                stats.active_tcp_sessions.fetch_add(1, Ordering::Relaxed);
                                stats.total_tcp_sessions.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    } else {
                        // Fall through to push_rx without creating a listening socket so smoltcp replies with RST.
                        trace!(dst = %flow_key.dst_ip, port = flow_key.dst_port, "TCP session cap reached; letting smoltcp RST SYN");
                    }
                }

                device.push_rx(pkt);
            }
            Some(msg) = bridge_rx.recv() => {
                match msg {
                    BridgeToStack::Data { handle, data } => {
                        if let Some(sess) = sessions.get_mut(&handle) {
                            sess.pending_to_tun.extend(data);
                        }
                    }
                    BridgeToStack::Close { handle } => {
                        if let Some(sess) = sessions.get_mut(&handle) {
                            sess.outbound_closed = true;
                        }
                    }
                }
            }
            Some(udp_reply_pkt) = udp_reply_rx.recv() => {
                device.push_tx(udp_reply_pkt);
            }
            _ = tx_drain_notify.notified() => {}
            _ = tokio::time::sleep(poll_delay) => {}
        }

        poll_seq = poll_seq.wrapping_add(1);
        let ts = now_smol(start_instant);
        iface.poll(ts, &mut device, &mut sockets);

        let mut closed_handles = Vec::new();
        for (&handle, sess) in sessions.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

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
            if client_fin && !sock.can_recv() && sess.to_outbound.is_some() {
                sess.to_outbound.take();
            }

            if sock.can_send() && !sess.pending_to_tun.is_empty() {
                let (slice1, _) = sess.pending_to_tun.as_slices();
                if let Ok(written) = sock.send_slice(slice1) {
                    if written > 0 {
                        sess.pending_to_tun.drain(..written);
                        sess.rx_permits.add_permits(written);
                    }
                }
            }

            if sess.outbound_closed && sess.pending_to_tun.is_empty() && sock.is_open() {
                sock.close();
            }

            let stale_listen =
                sock.state() == TcpState::Listen && poll_seq.saturating_sub(sess.created_poll) >= 1;
            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) || stale_listen {
                closed_handles.push(handle);
            }
        }

        for handle in closed_handles {
            if let Some(sess) = sessions.remove(&handle) {
                sess.rx_permits.close();
                sess.tx_permits.close();
                sess.bridge_abort.abort();
                active_flows.remove(&sess.key);
                stats.active_tcp_sessions.fetch_sub(1, Ordering::Relaxed);
            }
            sockets.remove(handle);
        }

        iface.poll(now_smol(start_instant), &mut device, &mut sockets);
    }

    cleanup_all_sessions(&mut sessions, &mut active_flows, &stats);
    Ok(())
}

fn cleanup_all_sessions(
    sessions: &mut HashMap<SocketHandle, TcpSession>,
    active_flows: &mut HashMap<TcpFlowKey, SocketHandle>,
    stats: &TunnelStats,
) {
    for (_, sess) in sessions.drain() {
        sess.rx_permits.close();
        sess.tx_permits.close();
        sess.bridge_abort.abort();
        active_flows.remove(&sess.key);
        stats.active_tcp_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_bridge(
    handle: SocketHandle,
    flow: TcpFlowKey,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    stats: Arc<TunnelStats>,
    mut from_tun_rx: mpsc::Receiver<Vec<u8>>,
    to_stack_tx: mpsc::Sender<BridgeToStack>,
    rx_permits: Arc<Semaphore>,
    tx_permits: Arc<Semaphore>,
    tx_drain_notify: Arc<Notify>,
) -> AbortHandle {
    let join = tokio::spawn(async move {
        let resolved_domain = match flow.dst_ip {
            IpAddr::V4(v4) if is_fake_ip(flow.dst_ip) => match dns.pool().lookup_domain(v4) {
                Some(d) => Some(d),
                None => {
                    // Reject unmapped Fake-IP destinations instead of forwarding literal 198.18.x.y.
                    trace!(dst = %flow.dst_ip, port = flow.dst_port, "dropping unmapped Fake-IP TCP flow");
                    let _ = to_stack_tx.send(BridgeToStack::Close { handle }).await;
                    return;
                }
            },
            _ => None,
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
        let conn_id =
            stats.record_connection_start(target.to_string(), route_label, outbound.name(), true);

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
        let tx_clone = to_stack_tx.clone();
        let rx_permits_clone = Arc::clone(&rx_permits);

        let read_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let Ok(permit) = rx_permits_clone.acquire_many(n as u32).await else {
                            break;
                        };
                        permit.forget();
                        if tx_clone
                            .send(BridgeToStack::Data {
                                handle,
                                data: buf[..n].to_vec(),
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
            let _ = tx_clone.send(BridgeToStack::Close { handle }).await;
        });

        struct ReadAbortGuard(AbortHandle);
        impl Drop for ReadAbortGuard {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let read_guard = ReadAbortGuard(read_task.abort_handle());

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
        // Wait for remote EOF or until the tunnel loop cancels this bridge on socket close.
        let _ = read_task.await;
        drop(read_guard);
    });
    join.abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::FakeIpPool;
    use crate::outbound::{AsyncReadWrite, DirectOutbound, Outbound, TargetAddr};
    use crate::router::RouterConfig;
    use async_trait::async_trait;
    use tokio::sync::Mutex;

    struct TestChannelTun {
        rx: Mutex<mpsc::Receiver<Vec<u8>>>,
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl PacketDevice for TestChannelTun {
        async fn read_packet<'a>(&'a self, _scratch: &'a mut [u8]) -> io::Result<Vec<u8>> {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        async fn write_packet_with_scratch<'a>(
            &'a self,
            ip_packet: &'a [u8],
            _scratch: &'a mut Vec<u8>,
        ) -> io::Result<usize> {
            self.tx
                .send(ip_packet.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
            Ok(ip_packet.len())
        }
    }

    struct IdleHoldOutbound;

    #[async_trait]
    impl Outbound for IdleHoldOutbound {
        fn name(&self) -> &'static str {
            "idle-hold"
        }

        async fn dial_tcp(&self, _target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
            let (client, server) = tokio::io::duplex(64);
            // Keep the server half open until dropped.
            tokio::spawn(async move {
                let _hold = server;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn test_tcp_session_cap_sends_rst_on_overflow() {
        let (c2t_tx, c2t_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (t2c_tx, mut t2c_rx) = mpsc::channel::<Vec<u8>>(1024);

        let direct: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
        let idle: Arc<dyn Outbound> = Arc::new(IdleHoldOutbound);
        let router = Arc::new(Router::new(
            RouterConfig::default(),
            Arc::clone(&direct),
            Arc::clone(&direct),
            idle,
            direct,
        ));
        let dns = Arc::new(DnsDispatcher::new(
            Arc::new(FakeIpPool::default()),
            HashMap::new(),
        ));
        let stats = Arc::new(TunnelStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tun = TestChannelTun {
            rx: Mutex::new(c2t_rx),
            tx: t2c_tx,
        };
        let tunnel_task = tokio::spawn(run_tunnel_loop(
            tun,
            router,
            dns,
            Arc::clone(&stats),
            shutdown_rx,
        ));

        let mut dev = VirtualTunDevice::new();
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5555;
        let start = Instant::now();
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 10), 15));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));
        let mut sockets = SocketSet::new(vec![]);

        // Open MAX_TCP_SESSIONS concurrent connections and complete their handshakes.
        let mut handles = Vec::with_capacity(MAX_TCP_SESSIONS);
        for i in 0..MAX_TCP_SESSIONS {
            let rx = tcp::SocketBuffer::new(vec![0u8; 512]);
            let tx = tcp::SocketBuffer::new(vec![0u8; 512]);
            let mut sock = tcp::Socket::new(rx, tx);
            let remote = IpEndpoint::new(IpAddress::v4(203, 0, 113, 1), 8080);
            sock.connect(iface.context(), remote, 20000 + i as u16)
                .unwrap();
            handles.push(sockets.add(sock));
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let ts = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(ts, &mut dev, &mut sockets);
            while let Some(pkt) = dev.pop_tx() {
                let _ = c2t_tx.send(pkt).await;
            }
            while let Ok(pkt) = t2c_rx.try_recv() {
                dev.push_rx(pkt);
            }
            if stats.active_tcp_sessions.load(Ordering::Relaxed) >= MAX_TCP_SESSIONS as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            stats.active_tcp_sessions.load(Ordering::Relaxed),
            MAX_TCP_SESSIONS as u64
        );

        // Now connect session MAX_TCP_SESSIONS + 1; it must receive an immediate RST (Closed),
        // rather than timing out in SynSent.
        let rx = tcp::SocketBuffer::new(vec![0u8; 512]);
        let tx = tcp::SocketBuffer::new(vec![0u8; 512]);
        let mut extra = tcp::Socket::new(rx, tx);
        extra
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::v4(203, 0, 113, 1), 8080),
                40000,
            )
            .unwrap();
        let extra_handle = sockets.add(extra);

        let rst_deadline = Instant::now() + Duration::from_millis(500);
        let mut saw_rst_closed = false;
        while Instant::now() < rst_deadline {
            let ts = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(ts, &mut dev, &mut sockets);
            while let Some(pkt) = dev.pop_tx() {
                let _ = c2t_tx.send(pkt).await;
            }
            while let Ok(pkt) = t2c_rx.try_recv() {
                dev.push_rx(pkt);
            }
            if sockets.get::<tcp::Socket>(extra_handle).state() == TcpState::Closed {
                saw_rst_closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert!(
            saw_rst_closed,
            "extra SYN past MAX_TCP_SESSIONS must fail fast with RST, got state {:?}",
            sockets.get::<tcp::Socket>(extra_handle).state()
        );

        let _ = shutdown_tx.send(true);
        let _ = tunnel_task.await;
    }
}
