use super::device::{VirtualTunDevice, MTU};
use super::packet::{
    parse_tcp_syn, parse_udp_packet, try_handle_dns_udp_packet_with_domain,
    try_reflect_localhost_packet,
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

/// How long the loop sleeps when smoltcp has no timer pending.
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Packets taken from the TUN per wake-up before smoltcp gets to run, so a busy TUN cannot
/// starve the stack.
const RX_BATCH: usize = 64;
/// Relay messages and UDP replies drained per wake-up, for the same reason.
const BRIDGE_BATCH: usize = 256;
const UDP_REPLY_BATCH: usize = 64;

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

    let reflect_localhost = router.localhost_enabled();
    let mut device = VirtualTunDevice::new();
    let mut iface = new_interface(&mut device, now_smol(start_instant));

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
    let sleep = tokio::time::sleep(IDLE_POLL_INTERVAL);
    tokio::pin!(sleep);

    loop {
        flush_tx(&mut device, &tun, &stats).await;

        let poll_delay = iface
            .poll_delay(now_smol(start_instant), &tcp_relay.sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or(IDLE_POLL_INTERVAL);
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
            first = tun.read_packet(&mut read_scratch) => {
                let mut ingest = |pkt| {
                    dispatch_inbound(
                        pkt,
                        &mut device,
                        &mut tcp_relay,
                        &mut udp_relay,
                        &dns,
                        &stats,
                        reflect_localhost,
                    )
                };
                had_rx_packet |= ingest(first.map_err(tun_read_failed)?);
                for _ in 1..RX_BATCH {
                    match tun.try_read_packet(&mut read_scratch).map_err(tun_read_failed)? {
                        Some(pkt) => had_rx_packet |= ingest(pkt),
                        None => break,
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

        for _ in 0..BRIDGE_BATCH {
            match bridge_rx.try_recv() {
                Ok(msg) => {
                    tcp_relay.apply(msg);
                    needs_service = true;
                }
                Err(_) => break,
            }
        }
        for _ in 0..UDP_REPLY_BATCH {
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

/// The stack's own interface: it answers for every destination (`any_ip`) so smoltcp terminates
/// each TCP flow locally and the relay can re-dial it through an outbound.
fn new_interface(device: &mut VirtualTunDevice, now: SmolInstant) -> Interface {
    let mut config = IfaceConfig::new(HardwareAddress::Ip);
    config.random_seed = 0x4b61_6973_656e_3031;

    let mut iface = Interface::new(config, device, now);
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
    iface
}

fn tun_read_failed(err: io::Error) -> io::Error {
    warn!(error = %err, "TUN read error, stopping tunnel loop");
    err
}

/// Handles one packet read from the TUN. Returns whether it was handed to smoltcp, which then
/// needs a poll; DNS, Localhost reflection and UDP are answered or relayed without it.
fn dispatch_inbound(
    pkt: Vec<u8>,
    device: &mut VirtualTunDevice,
    tcp_relay: &mut TcpRelay<'_>,
    udp_relay: &mut UdpRelay,
    dns: &DnsDispatcher,
    stats: &TunnelStats,
    reflect_localhost: bool,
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

    if reflect_localhost {
        if let Some(reflected) = try_reflect_localhost_packet(&pkt) {
            device.push_tx(reflected);
            return false;
        }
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
    use crate::stack::packet::build_ipv4_udp_packet;
    use crate::stack::tcp::MAX_TCP_SESSIONS;
    use async_trait::async_trait;
    use smoltcp::socket::tcp::{self, State as TcpState};
    use smoltcp::wire::{IpEndpoint, Ipv4Packet};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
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
            Some(Arc::clone(&direct)),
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

    async fn send_localhost_peer_packet(localhost: Option<Arc<dyn Outbound>>) -> Option<Vec<u8>> {
        let (c2t_tx, c2t_rx) = mpsc::channel::<Vec<u8>>(8);
        let (t2c_tx, mut t2c_rx) = mpsc::channel::<Vec<u8>>(8);
        let idle: Arc<dyn Outbound> = Arc::new(IdleHoldOutbound);
        let router = Arc::new(Router::new(
            RouterConfig::default(),
            localhost,
            Arc::clone(&idle),
            Arc::clone(&idle),
            idle,
        ));
        let dns = Arc::new(DnsDispatcher::new(
            Arc::new(FakeIpPool::default()),
            HashMap::new(),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tunnel_task = tokio::spawn(run_tunnel_loop(
            TestChannelTun {
                rx: Mutex::new(c2t_rx),
                tx: t2c_tx,
            },
            router,
            dns,
            Arc::new(TunnelStats::default()),
            shutdown_rx,
        ));

        let peer_packet = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            51000,
            Ipv4Addr::new(10, 7, 0, 1),
            62078,
            b"rsd-quic",
        );
        c2t_tx.send(peer_packet).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_millis(300), t2c_rx.recv())
            .await
            .ok()
            .flatten();

        let _ = shutdown_tx.send(true);
        let _ = tunnel_task.await;
        reply
    }

    #[tokio::test]
    async fn test_localhost_reflection_needs_localhost_outbound() {
        let idle: Arc<dyn Outbound> = Arc::new(IdleHoldOutbound);
        let reflected = send_localhost_peer_packet(Some(idle))
            .await
            .expect("expected reflection");
        let ip = Ipv4Packet::new_checked(&reflected).unwrap();
        assert_eq!(ip.src_addr(), Ipv4Addr::new(10, 7, 0, 1));
        assert_eq!(ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 1));

        assert!(send_localhost_peer_packet(None).await.is_none());
    }
}
