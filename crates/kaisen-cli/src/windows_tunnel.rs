#[cfg(target_os = "windows")]
mod windows {
    use kaisen_ffi::{KaisenConfig, KaisenEngine, ProxyProfile, ProxyProtocol};
    use kaisen_vpn_core::tun::PacketDevice;
    use std::env;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::process::Command;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    const ADAPTER_NAME: &str = "Kaisen";
    const TUNNEL_TYPE: &str = "Kaisen";
    const RING_CAPACITY: u32 = 0x40_0000; // 4 MiB ring buffer

    struct WintunDevice {
        session: Arc<wintun::Session>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<io::Result<Vec<u8>>>>,
    }

    impl WintunDevice {
        fn new(session: Arc<wintun::Session>) -> Self {
            let (tx, rx) = tokio::sync::mpsc::channel(256);
            let rx_session = Arc::clone(&session);
            let _ = thread::Builder::new()
                .name("kaisen-wintun-rx".to_string())
                .spawn(move || loop {
                    match rx_session.receive_blocking() {
                        Ok(pkt) => {
                            if tx.blocking_send(Ok(pkt.bytes().to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(Err(io::Error::other(format!(
                                "wintun receive_blocking: {e}"
                            ))));
                            break;
                        }
                    }
                });

            Self {
                session,
                rx: tokio::sync::Mutex::new(rx),
            }
        }
    }

    impl Drop for WintunDevice {
        fn drop(&mut self) {
            let _ = self.session.shutdown();
        }
    }

    impl PacketDevice for WintunDevice {
        /// Cancel-safe packet read: a single dedicated reader thread feeds a bounded `mpsc` channel,
        /// so `tokio::select!` timeouts in `run_tunnel_loop` never drop or steal packets.
        async fn read_packet(&self, _scratch: &mut [u8]) -> io::Result<Vec<u8>> {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(res) => res,
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wintun reader channel closed",
                )),
            }
        }

        async fn write_packet_with_scratch(
            &self,
            ip_packet: &[u8],
            _scratch: &mut Vec<u8>,
        ) -> io::Result<usize> {
            let len = u16::try_from(ip_packet.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("IP packet too large for Wintun: {} bytes", ip_packet.len()),
                )
            })?;
            let mut pkt = self
                .session
                .allocate_send_packet(len)
                .map_err(|e| io::Error::other(format!("wintun allocate_send_packet: {e}")))?;
            pkt.bytes_mut().copy_from_slice(ip_packet);
            self.session.send_packet(pkt);
            Ok(ip_packet.len())
        }
    }

    fn configure_adapter(adapter: &wintun::Adapter) -> Result<(), Box<dyn std::error::Error>> {
        adapter.set_network_addresses_tuple(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(255, 254, 0, 0)),
            None,
        )?;
        // Only register 198.18.0.2 as a system DNS server when explicitly requested,
        // so outbound proxy hostname lookups don't loop back into Fake-IP DNS.
        if env::var("KAISEN_SET_DNS").ok().as_deref() == Some("1") {
            adapter.set_dns_servers(&[IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))])?;
        }

        // Route 10.7.0.0/24 (local-dev loopback bridge) into Kaisen adapter by interface index.
        if let Ok(if_idx) = adapter.get_adapter_index() {
            let route_exe = env::var("SystemRoot")
                .map(|root| format!(r"{root}\System32\route.exe"))
                .unwrap_or_else(|_| r"C:\Windows\System32\route.exe".to_string());
            match Command::new(&route_exe)
                .args([
                    "ADD",
                    "10.7.0.0",
                    "MASK",
                    "255.255.255.0",
                    "198.18.0.1",
                    "IF",
                    &if_idx.to_string(),
                ])
                .status()
            {
                Ok(status) if status.success() => {}
                Ok(status) => eprintln!("warning: `{route_exe}` exited with {status}"),
                Err(err) => eprintln!("warning: failed to run `{route_exe}`: {err}"),
            }
        }
        Ok(())
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        println!("Loading wintun.dll (requires Administrator privileges)...");
        let wintun = unsafe {
            match env::var("KAISEN_WINTUN_DLL") {
                Ok(path) if !path.trim().is_empty() => wintun::load_from_path(path)?,
                _ => wintun::load()?,
            }
        };

        let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, None)?,
        };

        // Start session first so Windows brings the virtual interface link UP before setting IPs/routes.
        let session = Arc::new(adapter.start_session(RING_CAPACITY)?);
        configure_adapter(&adapter)?;
        let device = WintunDevice::new(Arc::clone(&session));

        let default_proxy = env::var("KAISEN_PROXY_HOST")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|host| {
                let port: u16 = env::var("KAISEN_PROXY_PORT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(443);
                let protocol = if matches!(
                    env::var("KAISEN_PROXY_H3").ok().as_deref(),
                    Some("1" | "true" | "yes")
                ) {
                    ProxyProtocol::Http3
                } else {
                    ProxyProtocol::Http2
                };
                ProxyProfile {
                    name: "proxy".to_string(),
                    host,
                    port,
                    protocol,
                    username: env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty()),
                    password: env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty()),
                    sni: env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty()),
                    dialer_proxy: None,
                    doh_url: env::var("KAISEN_DOH_URL").ok().filter(|s| !s.is_empty()),
                }
            });

        let config = KaisenConfig {
            local_dev_cidr: "10.7.0.0/24".to_string(),
            local_dev_ports: vec![],
            port_forwards: vec![],
            tailnet_proxy: default_proxy.clone(),
            default_proxy,
            proxy_profiles: vec![],
            default_proxy_name: None,
            rules: vec![],
            geoip_db_path: None,
            bypass_domains: vec!["local".to_string()],
            tailscale_auth_key: env::var("TS_AUTH_KEY").ok().filter(|s| !s.is_empty()),
            tailscale_hostname: Some("kaisen-windows".to_string()),
            state_dir: None,
        };

        let engine = KaisenEngine::new(config, None)?;
        engine.start_with_device(device)?;

        println!("KaisenEngine running on Wintun adapter '{ADAPTER_NAME}'!");
        println!("  - Fake-IP DNS:  198.18.0.2:53");
        println!("  - Localhost:    10.7.0.0/24 -> 127.0.0.1:<port>");
        println!("  - Press Ctrl+C to stop.");

        loop {
            thread::sleep(Duration::from_secs(5));
            let s = engine.stats();
            println!(
                "[stats] tx={}B rx={}B active_tcp={} total_tcp={} dns={}",
                s.bytes_tx, s.bytes_rx, s.active_tcp_sessions, s.total_tcp_sessions, s.dns_queries
            );
        }
    }
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    {
        windows::run()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("windows_tunnel only runs on Windows".into())
    }
}
