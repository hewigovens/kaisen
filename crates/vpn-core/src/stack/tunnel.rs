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
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Semaphore};
use tracing::{debug, trace, warn};

/// Compact per-socket buffers to keep iOS NEPacketTunnelProvider RSS < 15 MB.
pub const TCP_RX_BUF_SIZE: usize = 16 * 1024;
pub const TCP_TX_BUF_SIZE: usize = 16 * 1024;
const MAX_PENDING_TO_TUN_BYTES: usize = 64 * 1024;

enum BridgeToStack {
    Data { handle: SocketHandle, data: Vec<u8> },
    Close { handle: SocketHandle },
}

struct TcpSession {
    key: TcpFlowKey,
    to_outbound: mpsc::Sender<Vec<u8>>,
    pending_to_tun: VecDeque<u8>,
    rx_permits: Arc<Semaphore>,
    outbound_closed: bool,
}

/// Run the userspace TUN + `smoltcp` TCP/DNS tunnel loop until `shutdown_rx` signals `true`.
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

    let (bridge_tx, mut bridge_rx) = mpsc::channel::<BridgeToStack>(512);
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
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        active_flows.entry(flow_key)
                    {
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        let listen_ep = IpEndpoint::new(to_smol_ip(flow_key.dst_ip), flow_key.dst_port);
                        if sock.listen(listen_ep).is_ok() {
                            let handle = sockets.add(sock);
                            let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<Vec<u8>>(64);
                            let rx_permits = Arc::new(Semaphore::new(MAX_PENDING_TO_TUN_BYTES));
                            entry.insert(handle);
                            sessions.insert(
                                handle,
                                TcpSession {
                                    key: flow_key,
                                    to_outbound: to_outbound_tx,
                                    pending_to_tun: VecDeque::new(),
                                    rx_permits: Arc::clone(&rx_permits),
                                    outbound_closed: false,
                                },
                            );
                            stats.active_tcp_sessions.fetch_add(1, Ordering::Relaxed);
                            stats.total_tcp_sessions.fetch_add(1, Ordering::Relaxed);

                            spawn_tcp_bridge(
                                handle,
                                flow_key,
                                Arc::clone(&router),
                                Arc::clone(&dns),
                                Arc::clone(&stats),
                                to_outbound_rx,
                                bridge_tx.clone(),
                                rx_permits,
                            );
                        }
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
            _ = tokio::time::sleep(poll_delay) => {}
        }

        let ts = now_smol(start_instant);
        iface.poll(ts, &mut device, &mut sockets);

        let mut closed_handles = Vec::new();
        for (&handle, sess) in sessions.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            if sock.can_recv() {
                let _ = sock.recv(|data| {
                    if data.is_empty() {
                        return (0, ());
                    }
                    match sess.to_outbound.try_send(data.to_vec()) {
                        Ok(()) => (data.len(), ()),
                        Err(mpsc::error::TrySendError::Full(_)) => (0, ()),
                        Err(mpsc::error::TrySendError::Closed(_)) => (data.len(), ()),
                    }
                });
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

            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) {
                closed_handles.push(handle);
            }
        }

        for handle in closed_handles {
            if let Some(sess) = sessions.remove(&handle) {
                sess.rx_permits.close();
                active_flows.remove(&sess.key);
                stats.active_tcp_sessions.fetch_sub(1, Ordering::Relaxed);
            }
            sockets.remove(handle);
        }

        iface.poll(now_smol(start_instant), &mut device, &mut sockets);
    }

    Ok(())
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
) {
    tokio::spawn(async move {
        let resolved_domain = match flow.dst_ip {
            IpAddr::V4(v4) if is_fake_ip(flow.dst_ip) => dns.pool().lookup_domain(v4),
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

        let read_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let Ok(permit) = rx_permits.acquire_many(n as u32).await else {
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

        while let Some(chunk) = from_tun_rx.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
        let _ = read_task.await;
    });
}
