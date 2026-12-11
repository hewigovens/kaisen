use crate::builder::build_routing;
use crate::log_buffer;
use crate::types::{
    ConnectionEvent, DnsQueryEvent, FfiProtectorAdapter, KaisenConfig, KaisenError,
    SocketProtector, TrafficDetails, TunnelStats,
};
use kaisen_vpn_core::dns::{DnsDispatcher, FakeIpPool};
use kaisen_vpn_core::outbound::SocketProtector as CoreSocketProtector;
use kaisen_vpn_core::router::Router;
use kaisen_vpn_core::stack::{run_tunnel_loop, TunnelStats as CoreTunnelStats};
#[cfg(unix)]
use kaisen_vpn_core::tun::AsyncTun;
use kaisen_vpn_core::tun::PacketDevice;
use parking_lot::Mutex;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

const LOCALHOST_BRIDGE_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);

struct RunningTunnel {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(uniffi::Object)]
pub struct KaisenEngine {
    runtime: Option<Runtime>,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    stats: Arc<CoreTunnelStats>,
    #[cfg(feature = "native-tailscale")]
    tailscale: Option<Arc<kaisen_tailscale_outbound::TailscaleOutbound>>,
    running: Arc<Mutex<Option<RunningTunnel>>>,
    needs_shutdown: AtomicBool,
    last_error: Arc<Mutex<Option<String>>>,
}

#[uniffi::export]
impl KaisenEngine {
    #[uniffi::constructor]
    pub fn new(
        config: KaisenConfig,
        protector: Option<Box<dyn SocketProtector>>,
    ) -> Result<Arc<Self>, KaisenError> {
        log_buffer::init_logging();
        kaisen_proxy::ensure_crypto_provider();
        info!(
            profiles = config.proxy_profiles.len(),
            default_proxy = config.default_proxy_name.as_deref().unwrap_or("none"),
            rules = config.rules.len(),
            geoip = config.geoip_db_path.is_some(),
            "initializing KaisenEngine"
        );
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(6)
            .thread_name("kaisen-rt")
            .enable_all()
            .build()
            .map_err(|e| KaisenError::RuntimeFailed {
                reason: e.to_string(),
            })?;

        let protector = protector
            .map(|p| Arc::new(FfiProtectorAdapter { inner: p }) as Arc<dyn CoreSocketProtector>);
        let routing = build_routing(&config, protector)?;
        let dns = local_dns(routing.router.localhost_enabled());

        Ok(Arc::new(Self {
            runtime: Some(runtime),
            router: routing.router,
            dns: Arc::new(dns),
            stats: Arc::new(CoreTunnelStats::default()),
            #[cfg(feature = "native-tailscale")]
            tailscale: routing.tailscale,
            running: Arc::new(Mutex::new(None)),
            needs_shutdown: AtomicBool::new(false),
            last_error: Arc::new(Mutex::new(None)),
        }))
    }

    pub fn start(&self, tun_fd: i32) -> Result<(), KaisenError> {
        #[cfg(unix)]
        {
            let tun = self
                .rt()
                .block_on(async move { AsyncTun::from_raw_fd_dup(tun_fd) })
                .map_err(|e| KaisenError::StartFailed {
                    reason: format!("failed to wrap tun_fd {tun_fd}: {e}"),
                })?;
            self.start_with_device(tun)
        }
        #[cfg(not(unix))]
        {
            let _ = tun_fd;
            Err(KaisenError::StartFailed {
                reason: "start(tun_fd) is only supported on Unix; use start_with_device on Windows"
                    .to_string(),
            })
        }
    }

    pub fn stop(&self) {
        if let Some(running) = self.running.lock().take() {
            let _ = running.shutdown_tx.send(true);
            running.task.abort();
        }
        // Shut down the router once if the engine was ever started (even if the tunnel loop
        // already exited on its own), but never for a never-started engine (e.g. failed hot-reload
        // on Android where shutting down Tailscale would clear the live engine's global dialer).
        if self.needs_shutdown.swap(false, Ordering::SeqCst) {
            let router = Arc::clone(&self.router);
            self.rt().block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), router.shutdown()).await;
            });
        }
    }

    pub fn on_network_changed(&self) {
        let _guard = self.rt().enter();
        self.router.on_network_changed();
        if self.is_running() {
            self.spawn_prewarm();
        }
    }

    pub fn stats(&self) -> TunnelStats {
        let s = self.stats.snapshot();
        TunnelStats {
            bytes_tx: s.bytes_tx,
            bytes_rx: s.bytes_rx,
            active_tcp_sessions: s.active_tcp_sessions,
            total_tcp_sessions: s.total_tcp_sessions,
            dns_queries: s.dns_queries,
        }
    }

    pub fn traffic_details(&self) -> TrafficDetails {
        let stats = self.stats();
        let active_connections = self
            .stats
            .active_connections()
            .into_iter()
            .map(|c| ConnectionEvent {
                timestamp: c.timestamp,
                target: c.target,
                route: c.route,
                outbound: c.outbound,
                active: true,
            })
            .collect();
        let recent_connections = self
            .stats
            .recent_connections()
            .into_iter()
            .map(|c| ConnectionEvent {
                timestamp: c.timestamp,
                target: c.target,
                route: c.route,
                outbound: c.outbound,
                active: c.active,
            })
            .collect();
        let recent_dns = self
            .stats
            .recent_dns_queries()
            .into_iter()
            .map(|d| DnsQueryEvent {
                timestamp: d.timestamp,
                domain: d.domain,
            })
            .collect();
        TrafficDetails {
            stats,
            active_connections,
            recent_connections,
            recent_dns,
        }
    }

    pub fn tailnet_lock_command(&self) -> Option<String> {
        #[cfg(feature = "native-tailscale")]
        {
            self.tailscale
                .as_ref()
                .and_then(|ts| ts.tailnet_lock_command())
        }
        #[cfg(not(feature = "native-tailscale"))]
        {
            None
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().is_some()
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }
}

impl KaisenEngine {
    fn rt(&self) -> &Runtime {
        self.runtime.as_ref().expect("runtime active until Drop")
    }

    fn spawn_prewarm(&self) {
        let router = Arc::clone(&self.router);
        self.rt().spawn(async move {
            router.prewarm().await;
        });
    }

    /// Start the tunnel loop using any platform `PacketDevice` (Unix `AsyncTun` or Windows Wintun).
    pub fn start_with_device<T: PacketDevice>(&self, tun: T) -> Result<(), KaisenError> {
        let mut guard = self.running.lock();
        if guard.is_some() {
            return Err(KaisenError::AlreadyRunning);
        }
        *self.last_error.lock() = None;

        let router = Arc::clone(&self.router);
        let dns = Arc::clone(&self.dns);
        let stats = Arc::clone(&self.stats);
        let running_ref = Arc::clone(&self.running);
        let last_error_ref = Arc::clone(&self.last_error);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = self.rt().spawn(async move {
            if let Err(err) = run_tunnel_loop(tun, router, dns, stats, shutdown_rx).await {
                warn!(error = %err, "kaisen tunnel loop exited with error");
                *last_error_ref.lock() = Some(err.to_string());
            }
            running_ref.lock().take();
        });

        self.needs_shutdown.store(true, Ordering::SeqCst);
        self.spawn_prewarm();
        *guard = Some(RunningTunnel { shutdown_tx, task });
        Ok(())
    }
}

/// Answers `kaisen.local` with the loopback bridge while it is on; everything else gets a
/// fake IP.
fn local_dns(localhost: bool) -> DnsDispatcher {
    let local_hosts = localhost
        .then(|| ("kaisen.local".to_string(), LOCALHOST_BRIDGE_IP))
        .into_iter()
        .collect();
    DnsDispatcher::new(Arc::new(FakeIpPool::default()), local_hosts)
}

impl Drop for KaisenEngine {
    fn drop(&mut self) {
        self.stop();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::base_config;
    use kaisen_vpn_core::outbound::Outbound;
    use kaisen_vpn_core::router::RouterConfig;
    use std::collections::HashMap;

    #[test]
    fn test_engine_constructs_and_reports_stats() {
        let engine = KaisenEngine::new(base_config(), None).unwrap();
        assert!(!engine.is_running());
        assert_eq!(engine.stats().bytes_tx, 0);
        engine.on_network_changed();
        engine.stop();
    }

    struct FailingDevice;

    impl PacketDevice for FailingDevice {
        async fn read_packet<'a>(&'a self, _scratch: &'a mut [u8]) -> std::io::Result<Vec<u8>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tun device closed",
            ))
        }

        async fn write_packet<'a>(&'a self, ip_packet: &'a [u8]) -> std::io::Result<usize> {
            Ok(ip_packet.len())
        }
    }

    struct SpyOutbound {
        shutdown_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Outbound for SpyOutbound {
        fn name(&self) -> &str {
            "spy"
        }

        async fn dial_tcp(
            &self,
            _target: kaisen_vpn_core::outbound::TargetAddr,
        ) -> std::io::Result<Box<dyn kaisen_vpn_core::outbound::AsyncReadWrite>> {
            Err(std::io::Error::other("unused in test"))
        }

        async fn shutdown(&self) {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn engine_with_spy() -> (KaisenEngine, Arc<std::sync::atomic::AtomicUsize>) {
        let shutdown_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spy: Arc<dyn Outbound> = Arc::new(SpyOutbound {
            shutdown_calls: Arc::clone(&shutdown_calls),
        });
        let router = Arc::new(Router::new(
            RouterConfig::default(),
            Some(Arc::clone(&spy)),
            Arc::clone(&spy),
            Arc::clone(&spy),
            spy,
        ));
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let engine = KaisenEngine {
            runtime: Some(runtime),
            router,
            dns: Arc::new(DnsDispatcher::new(
                Arc::new(FakeIpPool::default()),
                HashMap::new(),
            )),
            stats: Arc::new(CoreTunnelStats::default()),
            #[cfg(feature = "native-tailscale")]
            tailscale: None,
            running: Arc::new(Mutex::new(None)),
            needs_shutdown: AtomicBool::new(false),
            last_error: Arc::new(Mutex::new(None)),
        };
        (engine, shutdown_calls)
    }

    #[test]
    fn test_tunnel_loop_error_clears_running_and_records_last_error() {
        let (engine, shutdown_calls) = engine_with_spy();
        engine.start_with_device(FailingDevice).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while engine.is_running() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert!(
            !engine.is_running(),
            "is_running should clear when tunnel loop exits"
        );
        let err = engine.last_error().expect("last_error should be recorded");
        assert!(
            err.contains("tun device closed"),
            "unexpected last_error: {err}"
        );
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 0);

        // Calling stop() after the tunnel loop already died must still shut down the router once.
        engine.stop();
        assert!(!engine.is_running());
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 4);

        // Second stop() / Drop must not shut down the router again.
        engine.stop();
        drop(engine);
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn test_stop_on_never_started_engine_does_not_shutdown_router() {
        let (engine, shutdown_calls) = engine_with_spy();
        engine.stop();
        drop(engine);
        assert_eq!(shutdown_calls.load(Ordering::SeqCst), 0);
    }
}
