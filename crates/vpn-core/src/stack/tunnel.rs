use super::device::{VirtualTunDevice, MTU};
use super::packet::{
    parse_tcp_syn, parse_udp_packet, try_handle_dns_udp_packet_with_domain,
    try_reflect_local_dev_packet,
};
use super::stats::TunnelStats;
use super::tcp::{BridgeToStack, TcpRelay};
use super::udp::UdpRelay;
use crate::dns::DnsDispatcher;
use crate::router::Router;
use crate::tun::PacketDevice;
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketSet};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};
use tracing::{debug, warn};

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

    let (bridge_tx, mut bridge_rx) = mpsc::channel::<BridgeToStack>(512);
    let tx_drain_notify = Arc::new(Notify::new());
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<Vec<u8>>(128);
    let mut udp_relay = UdpRelay::new(Arc::clone(&router), Arc::clone(&dns), udp_reply_tx);
    let mut tcp_relay = TcpRelay::new(
        router,
        Arc::clone(&dns),
        Arc::clone(&stats),
        bridge_tx,
        Arc::clone(&tx_drain_notify),
    );

    let mut read_scratch = vec![0u8; MTU + 64];
    let sleep = tokio::time::sleep(Duration::from_millis(50));
    tokio::pin!(sleep);

    loop {
        flush_tx(&mut device, &tun, &stats).await;

        let poll_delay = iface
            .poll_delay(now_smol(start_instant), &tcp_relay.sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or(Duration::from_millis(50));
        sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + poll_delay);

        let mut had_rx_packet = false;
        let mut needs_service = false;

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("tunnel loop shutting down");
                    break;
                }
            }
            pkt_res = tun.read_packet(&mut read_scratch) => {
                let mut next_pkt = Some(pkt_res);
                for _ in 0..64 {
                    let pkt = match next_pkt.take() {
                        Some(Ok(p)) => p,
                        Some(Err(err)) => {
                            warn!(error = %err, "TUN read error, stopping tunnel loop");
                            return Err(err);
                        }
                        None => match tun.try_read_packet(&mut read_scratch) {
                            Ok(Some(p)) => p,
                            Ok(None) => break,
                            Err(err) => {
                                warn!(error = %err, "TUN read error, stopping tunnel loop");
                                return Err(err);
                            }
                        },
                    };
                    if dispatch_inbound(pkt, &mut device, &mut tcp_relay, &mut udp_relay, &dns, &stats) {
                        had_rx_packet = true;
                    }
                }
            }
            Some(msg) = bridge_rx.recv() => {
                tcp_relay.apply(msg);
                needs_service = true;
            }
            Some(udp_reply_pkt) = udp_reply_rx.recv() => {
                device.push_tx(udp_reply_pkt);
            }
            _ = tx_drain_notify.notified() => {
                needs_service = true;
            }
            _ = &mut sleep => {
                needs_service = true;
            }
        }

        // Drain any additional ready events in this batch before polling smoltcp.
        for _ in 0..256 {
            match bridge_rx.try_recv() {
                Ok(msg) => {
                    tcp_relay.apply(msg);
                    needs_service = true;
                }
                Err(_) => break,
            }
        }
        for _ in 0..64 {
            match udp_reply_rx.try_recv() {
                Ok(pkt) => device.push_tx(pkt),
                Err(_) => break,
            }
        }

        if !had_rx_packet && !needs_service {
            continue;
        }

        let state_changed = poll_and_flush(
            &mut iface,
            &mut device,
            &mut tcp_relay.sockets,
            &tun,
            &stats,
            start_instant,
            false,
        )
        .await;
        if !state_changed && !needs_service {
            continue;
        }

        tcp_relay.pump();
        poll_and_flush(
            &mut iface,
            &mut device,
            &mut tcp_relay.sockets,
            &tun,
            &stats,
            start_instant,
            true,
        )
        .await;
    }

    Ok(())
}

fn dispatch_inbound(
    pkt: Vec<u8>,
    device: &mut VirtualTunDevice,
    tcp_relay: &mut TcpRelay<'_>,
    udp_relay: &mut UdpRelay,
    dns: &DnsDispatcher,
    stats: &TunnelStats,
) -> bool {
    stats
        .bytes_tx
        .fetch_add(pkt.len() as u64, Ordering::Relaxed);

    if let Some((dns_reply_pkt, domain)) = try_handle_dns_udp_packet_with_domain(&pkt, dns) {
        stats.dns_queries.fetch_add(1, Ordering::Relaxed);
        if let Some(d) = domain {
            stats.record_dns_query(d);
        }
        device.push_tx(dns_reply_pkt);
        return false;
    }

    if let Some(reflected) = try_reflect_local_dev_packet(&pkt) {
        device.push_tx(reflected);
        return false;
    }

    if let Some((udp_flow, udp_payload)) = parse_udp_packet(&pkt) {
        udp_relay.dispatch(udp_flow, udp_payload.to_vec());
        return false;
    }

    if let Some(flow_key) = parse_tcp_syn(&pkt) {
        tcp_relay.accept_syn(flow_key);
    }

    device.push_rx(pkt);
    true
}

async fn poll_and_flush<T: PacketDevice>(
    iface: &mut Interface,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'_>,
    tun: &T,
    stats: &TunnelStats,
    start: Instant,
    always_flush: bool,
) -> bool {
    let mut any_state_changed = false;
    for _ in 0..8 {
        let ts = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        if iface.poll(ts, device, sockets) == PollResult::SocketStateChanged {
            any_state_changed = true;
        }
        let need_more = device.tx_is_full() || (!always_flush && device.has_pending_rx());
        if always_flush || need_more {
            flush_tx(device, tun, stats).await;
        }
        if !need_more {
            break;
        }
    }
    any_state_changed
}

async fn flush_tx<T: PacketDevice>(device: &mut VirtualTunDevice, tun: &T, stats: &TunnelStats) {
    while let Some(tx_pkt) = device.pop_tx() {
        stats
            .bytes_rx
            .fetch_add(tx_pkt.len() as u64, Ordering::Relaxed);
        if let Err(err) = tun.write_packet(&tx_pkt).await {
            warn!(error = %err, "TUN write error");
        }
        device.recycle_buf(tx_pkt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::FakeIpPool;
    use crate::outbound::{AsyncReadWrite, DirectOutbound, Outbound, TargetAddr};
    use crate::router::RouterConfig;
    use crate::stack::tcp::MAX_TCP_SESSIONS;
    use async_trait::async_trait;
    use smoltcp::socket::tcp::{self, State as TcpState};
    use smoltcp::wire::IpEndpoint;
    use std::collections::HashMap;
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

        async fn write_packet<'a>(&'a self, ip_packet: &'a [u8]) -> io::Result<usize> {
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
            tokio::spawn(async move {
                let _hold = server;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            Ok(Box::new(client))
        }
    }

    async fn pump_client_until(
        iface: &mut Interface,
        dev: &mut VirtualTunDevice,
        sockets: &mut SocketSet<'_>,
        ch: (&mpsc::Sender<Vec<u8>>, &mut mpsc::Receiver<Vec<u8>>),
        start: Instant,
        timeout: Duration,
        mut done: impl FnMut(&SocketSet<'_>) -> bool,
    ) -> bool {
        let (c2t_tx, t2c_rx) = ch;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let ts = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(ts, dev, sockets);
            while let Some(pkt) = dev.pop_tx() {
                let _ = c2t_tx.send(pkt).await;
            }
            while let Ok(pkt) = t2c_rx.try_recv() {
                dev.push_rx(pkt);
            }
            if done(sockets) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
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

        for i in 0..MAX_TCP_SESSIONS {
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 512]),
                tcp::SocketBuffer::new(vec![0u8; 512]),
            );
            let remote = IpEndpoint::new(IpAddress::v4(203, 0, 113, 1), 8080);
            sock.connect(iface.context(), remote, 20000 + i as u16)
                .unwrap();
            sockets.add(sock);
        }

        let filled = pump_client_until(
            &mut iface,
            &mut dev,
            &mut sockets,
            (&c2t_tx, &mut t2c_rx),
            start,
            Duration::from_secs(3),
            |_| stats.active_tcp_sessions.load(Ordering::Relaxed) >= MAX_TCP_SESSIONS as u64,
        )
        .await;
        assert!(filled);

        let mut extra = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 512]),
            tcp::SocketBuffer::new(vec![0u8; 512]),
        );
        extra
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::v4(203, 0, 113, 1), 8080),
                40000,
            )
            .unwrap();
        let extra_handle = sockets.add(extra);

        let saw_rst = pump_client_until(
            &mut iface,
            &mut dev,
            &mut sockets,
            (&c2t_tx, &mut t2c_rx),
            start,
            Duration::from_millis(500),
            |s| s.get::<tcp::Socket>(extra_handle).state() == TcpState::Closed,
        )
        .await;
        assert!(
            saw_rst,
            "extra SYN past MAX_TCP_SESSIONS must fail fast with RST, got {:?}",
            sockets.get::<tcp::Socket>(extra_handle).state()
        );

        let _ = shutdown_tx.send(true);
        let _ = tunnel_task.await;
    }
}
