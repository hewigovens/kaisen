use crate::types::{
    FfiProtectorAdapter, KaisenConfig, KaisenError, ProxyProfile, SocketProtector, TunnelStats,
};
use kaisen_local_dev::{LocalDevConfig, LocalDevOutbound};
use kaisen_proxy_h2::{H2ProxyConfig, H2ProxyOutbound};
use kaisen_vpn_core::dns::{DnsDispatcher, FakeIpPool};
use kaisen_vpn_core::outbound::{DirectOutbound, Outbound, SocketProtector as CoreSocketProtector};
use kaisen_vpn_core::router::{IpCidr, Router, RouterConfig};
use kaisen_vpn_core::stack::{run_tunnel_loop, TunnelStats as CoreTunnelStats};
use kaisen_vpn_core::tun::AsyncTun;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

struct RunningTunnel {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(uniffi::Object)]
pub struct KaisenEngine {
    runtime: Runtime,
    router: Arc<Router>,
    dns: Arc<DnsDispatcher>,
    stats: Arc<CoreTunnelStats>,
    running: Mutex<Option<RunningTunnel>>,
}

#[uniffi::export]
impl KaisenEngine {
    #[uniffi::constructor]
    pub fn new(
        config: KaisenConfig,
        protector: Option<Box<dyn SocketProtector>>,
    ) -> Result<Arc<Self>, KaisenError> {
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .thread_name("kaisen-rt")
            .enable_all()
            .build()
            .map_err(|e| KaisenError::RuntimeFailed {
                message: e.to_string(),
            })?;

        let core_protector: Option<Arc<dyn CoreSocketProtector>> = protector
            .map(|p| Arc::new(FfiProtectorAdapter { inner: p }) as Arc<dyn CoreSocketProtector>);

        let local_dev_cidr: IpCidr =
            config
                .local_dev_cidr
                .parse()
                .map_err(|e| KaisenError::InvalidConfig {
                    message: format!("local_dev_cidr: {e}"),
                })?;

        let mut port_forwards = HashMap::new();
        for pf in &config.port_forwards {
            port_forwards.insert(pf.virtual_port, pf.local_port);
        }

        let local_dev_outbound: Arc<dyn Outbound> =
            Arc::new(LocalDevOutbound::new(LocalDevConfig {
                cidr: config.local_dev_cidr.clone(),
                loopback_ip: std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                port_forwards,
            }));

        let direct_outbound: Arc<dyn Outbound> =
            Arc::new(DirectOutbound::new(core_protector.clone()));

        let proxy_outbound: Arc<dyn Outbound> = match &config.default_proxy {
            Some(profile) => build_h2_outbound(profile, core_protector.clone())?,
            None => Arc::clone(&direct_outbound),
        };

        let tailnet_outbound: Arc<dyn Outbound> = {
            #[cfg(feature = "native-tailscale")]
            {
                if let Some(auth_key) = config.tailscale_auth_key.as_ref().filter(|k| !k.is_empty())
                {
                    let state_dir = config
                        .state_dir
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| std::env::temp_dir().join("kaisen-tailscale"));
                    let ts_cfg = kaisen_tailscale_outbound::TailscaleConfig::new(
                        state_dir,
                        Some(auth_key.clone()),
                    );
                    Arc::new(kaisen_tailscale_outbound::TailscaleOutbound::from_config(
                        ts_cfg,
                    ))
                } else if let Some(profile) = &config.tailnet_proxy {
                    build_h2_outbound(profile, core_protector.clone())?
                } else {
                    Arc::clone(&proxy_outbound)
                }
            }
            #[cfg(not(feature = "native-tailscale"))]
            {
                match &config.tailnet_proxy {
                    Some(profile) => build_h2_outbound(profile, core_protector.clone())?,
                    None => Arc::clone(&proxy_outbound),
                }
            }
        };

        let router_cfg = RouterConfig {
            local_dev_cidrs: vec![local_dev_cidr],
            local_dev_ports: config.local_dev_ports.clone(),
            bypass_domains: config.bypass_domains.clone(),
            ..RouterConfig::default()
        };

        let router = Arc::new(Router::new(
            router_cfg,
            local_dev_outbound,
            tailnet_outbound,
            proxy_outbound,
            direct_outbound,
        ));

        let mut local_hosts = HashMap::new();
        local_hosts.insert("localdev".to_string(), Ipv4Addr::new(10, 7, 0, 1));
        local_hosts.insert("kaisen.local".to_string(), Ipv4Addr::new(10, 7, 0, 1));
        let dns = Arc::new(DnsDispatcher::new(
            Arc::new(FakeIpPool::default()),
            local_hosts,
        ));

        Ok(Arc::new(Self {
            runtime,
            router,
            dns,
            stats: Arc::new(CoreTunnelStats::default()),
            running: Mutex::new(None),
        }))
    }

    pub fn start(&self, tun_fd: i32) -> Result<(), KaisenError> {
        let mut guard = self.running.lock();
        if guard.is_some() {
            return Err(KaisenError::AlreadyRunning);
        }

        let router = Arc::clone(&self.router);
        let dns = Arc::clone(&self.dns);
        let stats = Arc::clone(&self.stats);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tun = self
            .runtime
            .block_on(async move { AsyncTun::from_raw_fd_dup(tun_fd) })
            .map_err(|e| KaisenError::StartFailed {
                message: format!("failed to wrap tun_fd {tun_fd}: {e}"),
            })?;

        let task = self.runtime.spawn(async move {
            if let Err(err) = run_tunnel_loop(tun, router, dns, stats, shutdown_rx).await {
                warn!(error = %err, "kaisen tunnel loop exited with error");
            }
        });

        *guard = Some(RunningTunnel { shutdown_tx, task });
        Ok(())
    }

    pub fn stop(&self) {
        let running = self.running.lock().take();
        if let Some(running) = running {
            let _ = running.shutdown_tx.send(true);
            running.task.abort();
            let router = Arc::clone(&self.router);
            self.runtime.block_on(async move {
                router.shutdown().await;
            });
        }
    }

    pub fn on_network_changed(&self) {
        let router = Arc::clone(&self.router);
        let _guard = self.runtime.enter();
        router.on_network_changed();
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

    pub fn is_running(&self) -> bool {
        self.running.lock().is_some()
    }
}

impl Drop for KaisenEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_h2_outbound(
    profile: &ProxyProfile,
    protector: Option<Arc<dyn CoreSocketProtector>>,
) -> Result<Arc<dyn Outbound>, KaisenError> {
    if profile.host.trim().is_empty() || profile.port == 0 {
        return Err(KaisenError::InvalidConfig {
            message: format!("proxy profile '{}' has invalid host/port", profile.name),
        });
    }
    let mut cfg = H2ProxyConfig::new(profile.name.clone(), profile.host.clone(), profile.port);
    cfg.sni = profile.sni.clone();
    cfg.username = profile.username.clone();
    cfg.password = profile.password.clone();

    let outbound =
        H2ProxyOutbound::new(cfg, protector).map_err(|e| KaisenError::InvalidConfig {
            message: format!("failed to initialize H2 proxy '{}': {e}", profile.name),
        })?;
    Ok(Arc::new(outbound))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PortForward;

    #[test]
    fn test_engine_constructs_and_reports_stats() {
        let cfg = KaisenConfig {
            local_dev_cidr: "10.7.0.0/24".to_string(),
            local_dev_ports: vec![],
            port_forwards: vec![PortForward {
                virtual_port: 8080,
                local_port: 8080,
            }],
            tailnet_proxy: Some(ProxyProfile {
                name: "home-router".to_string(),
                host: "router.example.com".to_string(),
                port: 443,
                sni: None,
                username: Some("admin".to_string()),
                password: Some("secret".to_string()),
            }),
            default_proxy: Some(ProxyProfile {
                name: "vps".to_string(),
                host: "vps.example.com".to_string(),
                port: 443,
                sni: None,
                username: None,
                password: None,
            }),
            bypass_domains: vec!["local".to_string()],
            tailscale_auth_key: None,
            state_dir: None,
        };

        let engine = KaisenEngine::new(cfg, None).unwrap();
        assert!(!engine.is_running());
        assert_eq!(engine.stats().bytes_tx, 0);
        engine.on_network_changed();
        engine.stop();
    }
}
