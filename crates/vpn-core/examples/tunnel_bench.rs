use async_trait::async_trait;
use kaisen_vpn_core::dns::{DnsDispatcher, FakeIpPool};
use kaisen_vpn_core::outbound::{AsyncReadWrite, DirectOutbound, Outbound, TargetAddr};
use kaisen_vpn_core::router::{Router, RouterConfig};
use kaisen_vpn_core::stack::{run_tunnel_loop, TunnelStats, VirtualTunDevice, MTU};
use kaisen_vpn_core::tun::PacketDevice;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};

struct ChannelTun {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl PacketDevice for ChannelTun {
    async fn read_packet<'a>(&'a self, _scratch: &'a mut [u8]) -> io::Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))
    }

    async fn write_packet<'a>(&'a self, ip_packet: &'a [u8]) -> io::Result<usize> {
        self.tx
            .send(ip_packet.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))?;
        Ok(ip_packet.len())
    }

    fn try_read_packet(&self, _scratch: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        let Ok(mut rx) = self.rx.try_lock() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(pkt) => Ok(Some(pkt)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))
            }
        }
    }
}

/// Outbound that redirects any target IP to `127.0.0.1:<target.port>`.
struct LoopbackRedirectOutbound;

#[async_trait]
impl Outbound for LoopbackRedirectOutbound {
    fn name(&self) -> &'static str {
        "bench-loopback"
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target.port());
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

fn peak_rss_mb() -> f64 {
    #[cfg(unix)]
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            #[cfg(target_os = "macos")]
            {
                return usage.ru_maxrss as f64 / (1024.0 * 1024.0);
            }
            #[cfg(not(target_os = "macos"))]
            {
                return usage.ru_maxrss as f64 / 1024.0;
            }
        }
    }
    0.0
}

struct ClientStack {
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    start: Instant,
    to_tun: mpsc::Sender<Vec<u8>>,
    from_tun: mpsc::Receiver<Vec<u8>>,
    next_port: u16,
}

impl ClientStack {
    fn new(to_tun: mpsc::Sender<Vec<u8>>, from_tun: mpsc::Receiver<Vec<u8>>) -> Self {
        let start = Instant::now();
        let mut device = VirtualTunDevice::new();
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x1234_5678_9abc_def0;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 10), 15));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));
        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            start,
            to_tun,
            from_tun,
            next_port: 20000,
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port += 1;
        p
    }

    fn connect(&mut self, dst_port: u16) -> SocketHandle {
        let rx = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
        let tx = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
        let mut sock = tcp::Socket::new(rx, tx);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let local_port = self.alloc_port();
        let remote = IpEndpoint::new(IpAddress::v4(203, 0, 113, 1), dst_port);
        let cx = self.iface.context();
        sock.connect(cx, remote, local_port)
            .expect("client connect");
        self.sockets.add(sock)
    }

    async fn poll_and_flush(&mut self) {
        let ts = self.now();
        self.iface.poll(ts, &mut self.device, &mut self.sockets);
        while let Some(pkt) = self.device.pop_tx() {
            let _ = self.to_tun.send(pkt).await;
        }
    }

    async fn step(&mut self) {
        let mut got_any = false;
        while let Ok(pkt) = self.from_tun.try_recv() {
            self.device.push_rx(pkt);
            got_any = true;
        }
        self.poll_and_flush().await;
        if !got_any {
            let wait = self
                .iface
                .poll_delay(self.now(), &self.sockets)
                .map(|d| Duration::from_millis(d.total_millis().clamp(1, 5)))
                .unwrap_or(Duration::from_millis(1));
            tokio::select! {
                Some(pkt) = self.from_tun.recv() => {
                    self.device.push_rx(pkt);
                    while let Ok(p) = self.from_tun.try_recv() {
                        self.device.push_rx(p);
                    }
                }
                _ = tokio::time::sleep(wait) => {}
            }
            self.poll_and_flush().await;
        }
    }

    async fn drain_closed(&mut self, handles: &[SocketHandle]) {
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if handles
                .iter()
                .all(|&h| self.sockets.get::<tcp::Socket>(h).state() == TcpState::Closed)
            {
                break;
            }
            self.step().await;
        }
        for &h in handles {
            self.sockets.remove(h);
        }
        // Let server side clean up.
        tokio::time::sleep(Duration::from_millis(10)).await;
        while self.from_tun.try_recv().is_ok() {}
    }
}

async fn bench_download(
    client: &mut ClientStack,
    flows: usize,
    bytes_per_flow: usize,
) -> (f64, Duration) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let payload = Arc::new(vec![0xABu8; 64 * 1024]);

    let server = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(flows);
        for _ in 0..flows {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.set_nodelay(true);
            let buf = Arc::clone(&payload);
            tasks.push(tokio::spawn(async move {
                let mut remaining = bytes_per_flow;
                while remaining > 0 {
                    let n = remaining.min(buf.len());
                    stream.write_all(&buf[..n]).await.unwrap();
                    remaining -= n;
                }
                let _ = stream.shutdown().await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    });

    let t0 = Instant::now();
    let handles: Vec<SocketHandle> = (0..flows).map(|_| client.connect(port)).collect();
    let mut recvd = vec![0usize; flows];
    let total_target = flows * bytes_per_flow;
    let mut total_recvd = 0usize;

    while total_recvd < total_target {
        client.step().await;
        for (i, &h) in handles.iter().enumerate() {
            if recvd[i] >= bytes_per_flow {
                continue;
            }
            let sock = client.sockets.get_mut::<tcp::Socket>(h);
            while sock.can_recv() {
                let n = sock.recv(|data| (data.len(), data.len())).unwrap_or(0);
                if n == 0 {
                    break;
                }
                recvd[i] += n;
                total_recvd += n;
            }
            if recvd[i] >= bytes_per_flow {
                sock.close();
            }
        }
        client.poll_and_flush().await;
    }

    let elapsed = t0.elapsed();
    server.await.unwrap();
    client.drain_closed(&handles).await;
    let mb_s = (total_target as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    (mb_s, elapsed)
}

async fn bench_upload(
    client: &mut ClientStack,
    flows: usize,
    bytes_per_flow: usize,
    rate_limit_bps: Option<u64>,
) -> (f64, Duration) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(flows);
        for _ in 0..flows {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.set_nodelay(true);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut total = 0usize;
                let start = Instant::now();
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(bps) = rate_limit_bps {
                        let expected = Duration::from_secs_f64(total as f64 / bps as f64);
                        let actual = start.elapsed();
                        if expected > actual {
                            tokio::time::sleep(expected - actual).await;
                        }
                    }
                }
                assert_eq!(total, bytes_per_flow);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    });

    let chunk = vec![0xCDu8; 32 * 1024];
    let t0 = Instant::now();
    let handles: Vec<SocketHandle> = (0..flows).map(|_| client.connect(port)).collect();
    let mut sent = vec![0usize; flows];
    let mut closed = vec![false; flows];
    let total_target = flows * bytes_per_flow;
    let mut total_sent = 0usize;

    while total_sent < total_target || closed.iter().any(|&c| !c) {
        client.step().await;
        for (i, &h) in handles.iter().enumerate() {
            let sock = client.sockets.get_mut::<tcp::Socket>(h);
            while sent[i] < bytes_per_flow && sock.can_send() {
                let rem = (bytes_per_flow - sent[i]).min(chunk.len());
                let n = sock.send_slice(&chunk[..rem]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                sent[i] += n;
                total_sent += n;
            }
            if sent[i] >= bytes_per_flow && !closed[i] {
                sock.close();
                closed[i] = true;
            }
        }
        client.poll_and_flush().await;
    }

    // Wait for server to receive EOF on all flows.
    while !server.is_finished() {
        client.step().await;
    }
    let elapsed = t0.elapsed();
    server.await.unwrap();
    client.drain_closed(&handles).await;
    let mb_s = (total_target as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    (mb_s, elapsed)
}

async fn bench_small_rtt(client: &mut ClientStack, iters: usize) -> (f64, f64, f64) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.set_nodelay(true);
        let mut buf = [0u8; 64];
        for _ in 0..iters {
            stream.read_exact(&mut buf).await.unwrap();
            // Two sub-MSS writes (e.g. TLS record header + body) to expose Nagle / delayed-ACK stalls.
            stream.write_all(&buf[..16]).await.unwrap();
            tokio::task::yield_now().await;
            stream.write_all(&buf[16..]).await.unwrap();
        }
    });

    let handle = client.connect(port);
    // Wait for Established
    loop {
        if client.sockets.get::<tcp::Socket>(handle).state() == TcpState::Established {
            break;
        }
        client.step().await;
    }

    let req = [0x42u8; 64];
    let mut rtts = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        {
            let sock = client.sockets.get_mut::<tcp::Socket>(handle);
            let n = sock.send_slice(&req).unwrap();
            assert_eq!(n, 64);
        }
        client.poll_and_flush().await;

        let mut got = 0usize;
        while got < 64 {
            client.step().await;
            let sock = client.sockets.get_mut::<tcp::Socket>(handle);
            if sock.can_recv() {
                let n = sock
                    .recv(|d| {
                        let take = d.len().min(64 - got);
                        (take, take)
                    })
                    .unwrap_or(0);
                got += n;
            }
        }
        rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    client.sockets.get_mut::<tcp::Socket>(handle).close();
    server.await.unwrap();
    client.drain_closed(&[handle]).await;

    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let p50 = rtts[rtts.len() / 2];
    let p99 = rtts[(rtts.len() * 99) / 100];
    (avg, p50, p99)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let (client_to_tun_tx, client_to_tun_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tun_to_client_tx, tun_to_client_rx) = mpsc::channel::<Vec<u8>>(512);

    let tun = ChannelTun {
        rx: Mutex::new(client_to_tun_rx),
        tx: tun_to_client_tx,
    };

    let direct: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
    let loopback: Arc<dyn Outbound> = Arc::new(LoopbackRedirectOutbound);
    let router = Arc::new(Router::new(
        RouterConfig::default(),
        Some(Arc::clone(&direct)),
        Arc::clone(&direct),
        loopback,
        direct,
    ));
    let dns = Arc::new(DnsDispatcher::new(
        Arc::new(FakeIpPool::default()),
        HashMap::new(),
    ));
    let stats = Arc::new(TunnelStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let tunnel_task = tokio::spawn(run_tunnel_loop(tun, router, dns, stats, shutdown_rx));

    let mut client = ClientStack::new(client_to_tun_tx, tun_to_client_rx);

    println!("=== Kaisen Tunnel Benchmark (MTU={MTU}) ===");
    for (label, flows, per_flow) in [
        ("download_1   (1x16MiB):", 1, 16 * 1024 * 1024),
        ("download_16  (16x1MiB):", 16, 1024 * 1024),
        ("download_128 (128x128K):", 128, 128 * 1024),
    ] {
        let (mb_s, dt) = bench_download(&mut client, flows, per_flow).await;
        println!("{label:<26} {mb_s:7.2} MiB/s ({:.2}s)", dt.as_secs_f64());
    }
    for (label, flows, per_flow, limit) in [
        ("upload_1     (1x16MiB):", 1, 16 * 1024 * 1024, None),
        ("upload_16    (16x1MiB):", 16, 1024 * 1024, None),
        ("upload_128   (128x128K):", 128, 128 * 1024, None),
        (
            "upload_slow  (1x2MiB@2M):",
            1,
            2 * 1024 * 1024,
            Some(2 * 1024 * 1024),
        ),
    ] {
        let (mb_s, dt) = bench_upload(&mut client, flows, per_flow, limit).await;
        println!("{label:<26} {mb_s:7.2} MiB/s ({:.2}s)", dt.as_secs_f64());
    }

    let (avg, p50, p99) = bench_small_rtt(&mut client, 200).await;
    println!("rtt_64b      (200 iters): avg={avg:.3}ms p50={p50:.3}ms p99={p99:.3}ms");
    println!("peak_rss:                 {:.2} MiB", peak_rss_mb());

    let _ = shutdown_tx.send(true);
    let _ = tunnel_task.await;
}
