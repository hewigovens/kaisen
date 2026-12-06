use crate::builder::{build_proxy_map, compile_rules};
use crate::log_buffer;
use crate::types::{
    ConnectionEvent, DnsQueryEvent, FfiProtectorAdapter, KaisenConfig, KaisenError,
    SocketProtector, TrafficDetails, TunnelStats,
};
use kaisen_local_dev::{LocalDevConfig, LocalDevOutbound};
use kaisen_vpn_core::dns::{DnsDispatcher, FakeIpPool};
use kaisen_vpn_core::outbound::{DirectOutbound, Outbound, SocketProtector as CoreSocketProtector};
use kaisen_vpn_core::router::{IpCidr, Router, RouterConfig};
use kaisen_vpn_core::rules::LazyDnsResolver;
use kaisen_vpn_core::stack::{run_tunnel_loop, TunnelStats as CoreTunnelStats};
#[cfg(unix)]
use kaisen_vpn_core::tun::AsyncTun;
use kaisen_vpn_core::tun::PacketDevice;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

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
    #[cfg(feature = "native-tailscale")]
    tailscale: Option<Arc<kaisen_tailscale_outbound::TailscaleOutbound>>,
    running: Mutex<Option<RunningTunnel>>,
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
            .thread_name("kaisen-rt")
            .enable_all()
            .build()
            .map_err(|e| KaisenError::RuntimeFailed {
                reason: e.to_string(),
            })?;

        let core_protector: Option<Arc<dyn CoreSocketProtector>> = protector
            .map(|p| Arc::new(FfiProtectorAdapter { inner: p }) as Arc<dyn CoreSocketProtector>);

        let local_dev_cidr: IpCidr =
            config
                .local_dev_cidr
                .parse()
                .map_err(|e| KaisenError::InvalidConfig {
                    reason: format!("local_dev_cidr: {e}"),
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

        let mut all_profiles = config.proxy_profiles.clone();
        if let Some(ref dp) = config.default_proxy {
            if !all_profiles.iter().any(|p| p.name == dp.name) {
                all_profiles.push(dp.clone());
            }
        }
        if let Some(ref tp) = config.tailnet_proxy {
            if !all_profiles.iter().any(|p| p.name == tp.name) {
                all_profiles.push(tp.clone());
            }
        }

        let named_proxies = build_proxy_map(&all_profiles, core_protector.clone())?;

        let proxy_outbound: Arc<dyn Outbound> =
            if let Some(default_name) = config
                .default_proxy_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                named_proxies.get(default_name).cloned().ok_or_else(|| {
                    KaisenError::InvalidConfig {
                        reason: format!("default_proxy_name '{default_name}' not found"),
                    }
                })?
            } else if let Some(ref profile) = config.default_proxy {
                named_proxies.get(&profile.name).cloned().ok_or_else(|| {
                    KaisenError::InvalidConfig {
                        reason: format!("default_proxy '{}' failed to build", profile.name),
                    }
                })?
            } else {
                Arc::clone(&direct_outbound)
            };

        #[cfg(feature = "native-tailscale")]
        let mut tailscale_handle: Option<
            Arc<kaisen_tailscale_outbound::TailscaleOutbound>,
        > = None;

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
                    let mut ts_cfg = kaisen_tailscale_outbound::TailscaleConfig::new(
                        state_dir,
                        Some(auth_key.clone()),
                    );
                    if let Some(host) = config
                        .tailscale_hostname
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ts_cfg.hostname = Some(host.to_string());
                    }
                    let ts_dialer = config
                        .tailnet_proxy
                        .as_ref()
                        .and_then(|p| named_proxies.get(&p.name).cloned())
                        .or_else(|| {
                            core_protector
                                .as_ref()
                                .map(|_| Arc::clone(&direct_outbound))
                        });
                    let ts = Arc::new(
                        kaisen_tailscale_outbound::TailscaleOutbound::from_config(ts_cfg)
                            .with_transport_dialer(ts_dialer),
                    );
                    tailscale_handle = Some(Arc::clone(&ts));
                    ts
                } else if let Some(profile) = &config.tailnet_proxy {
                    named_proxies
                        .get(&profile.name)
                        .cloned()
                        .unwrap_or_else(|| Arc::clone(&proxy_outbound))
                } else {
                    Arc::clone(&proxy_outbound)
                }
            }
            #[cfg(not(feature = "native-tailscale"))]
            {
                match &config.tailnet_proxy {
                    Some(profile) => named_proxies
                        .get(&profile.name)
                        .cloned()
                        .unwrap_or_else(|| Arc::clone(&proxy_outbound)),
                    None => Arc::clone(&proxy_outbound),
                }
            }
        };

        let active_doh_url: Option<&str> = config
            .default_proxy_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| all_profiles.iter().find(|p| p.name.trim() == name))
            .or(config.default_proxy.as_ref())
            .and_then(|p| p.doh_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let compiled_rules = compile_rules(
            &config.rules,
            config.geoip_db_path.as_deref(),
            &named_proxies,
        )?;
        let lazy_dns = if compiled_rules.has_geoip_rules() {
            let resolver =
                if let Some(doh_url) = active_doh_url {
                    let doh = kaisen_proxy::DohClient::new(doh_url, core_protector.clone())
                        .map_err(|e| KaisenError::InvalidConfig {
                            reason: format!("invalid DoH URL '{doh_url}': {e}"),
                        })?;
                    info!(doh = %doh_url, "using DoH for lazy GeoIP DNS resolution");
                    LazyDnsResolver::with_transport(Arc::new(doh))
                } else {
                    LazyDnsResolver::new(core_protector.clone())
                };
            Some(Arc::new(resolver))
        } else {
            None
        };

        let router_cfg = RouterConfig {
            local_dev_cidrs: vec![local_dev_cidr],
            local_dev_ports: config.local_dev_ports.clone(),
            bypass_domains: config.bypass_domains.clone(),
            ..RouterConfig::default()
        };

        let router = Arc::new(
            Router::new(
                router_cfg,
                local_dev_outbound,
                tailnet_outbound,
                proxy_outbound,
                direct_outbound,
            )
            .with_rules(compiled_rules, named_proxies, lazy_dns),
        );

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
            #[cfg(feature = "native-tailscale")]
            tailscale: tailscale_handle,
            running: Mutex::new(None),
        }))
    }

    pub fn start(&self, tun_fd: i32) -> Result<(), KaisenError> {
        #[cfg(unix)]
        {
            let tun = self
                .runtime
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
}

impl KaisenEngine {
    /// Start the tunnel loop using any platform `PacketDevice` (Unix `AsyncTun` or Windows Wintun).
    pub fn start_with_device<T: PacketDevice>(&self, tun: T) -> Result<(), KaisenError> {
        let mut guard = self.running.lock();
        if guard.is_some() {
            return Err(KaisenError::AlreadyRunning);
        }

        let router = Arc::clone(&self.router);
        let dns = Arc::clone(&self.dns);
        let stats = Arc::clone(&self.stats);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = self.runtime.spawn(async move {
            if let Err(err) = run_tunnel_loop(tun, router, dns, stats, shutdown_rx).await {
                warn!(error = %err, "kaisen tunnel loop exited with error");
            }
        });

        *guard = Some(RunningTunnel { shutdown_tx, task });
        Ok(())
    }
}

impl Drop for KaisenEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PortForward, ProxyProfile, RoutingRuleConfig, RuleActionKind, RuleKind};
    use kaisen_proxy::ProxyProtocol;

    fn sample_proxy(name: &str, host: &str, dialer: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.to_string(),
            host: host.to_string(),
            port: 443,
            protocol: ProxyProtocol::Http2,
            sni: None,
            username: None,
            password: None,
            dialer_proxy: dialer.map(ToString::to_string),
            doh_url: None,
        }
    }

    fn base_config() -> KaisenConfig {
        KaisenConfig {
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
                protocol: ProxyProtocol::Http2,
                sni: None,
                username: Some("admin".to_string()),
                password: Some("secret".to_string()),
                dialer_proxy: None,
                doh_url: None,
            }),
            default_proxy: Some(sample_proxy("vps", "vps.example.com", None)),
            proxy_profiles: vec![],
            default_proxy_name: None,
            rules: vec![],
            geoip_db_path: None,
            bypass_domains: vec!["local".to_string()],
            tailscale_auth_key: None,
            tailscale_hostname: None,
            state_dir: None,
        }
    }

    #[test]
    fn test_engine_constructs_and_reports_stats() {
        let engine = KaisenEngine::new(base_config(), None).unwrap();
        assert!(!engine.is_running());
        assert_eq!(engine.stats().bytes_tx, 0);
        engine.on_network_changed();
        engine.stop();
    }

    #[test]
    fn test_proxy_chain_topological_build_and_cycle_detection() {
        // Valid 2-hop chain declared out of order (exit listed before entry).
        let mut cfg = base_config();
        cfg.default_proxy = None;
        cfg.proxy_profiles = vec![
            sample_proxy("us-exit", "us.example.com", Some("jp-entry")),
            sample_proxy("jp-entry", "jp.example.com", None),
        ];
        cfg.default_proxy_name = Some("us-exit".to_string());
        let engine = KaisenEngine::new(cfg, None).unwrap();
        engine.stop();

        // Cycle a -> b -> a must be rejected.
        let mut cycle_cfg = base_config();
        cycle_cfg.default_proxy = None;
        cycle_cfg.proxy_profiles = vec![
            sample_proxy("a", "a.example.com", Some("b")),
            sample_proxy("b", "b.example.com", Some("a")),
        ];
        cycle_cfg.default_proxy_name = Some("a".to_string());
        assert!(KaisenEngine::new(cycle_cfg, None).is_err());

        // Unknown dialer must be rejected.
        let mut missing_cfg = base_config();
        missing_cfg.default_proxy = None;
        missing_cfg.proxy_profiles = vec![sample_proxy("a", "a.example.com", Some("ghost"))];
        missing_cfg.default_proxy_name = Some("a".to_string());
        assert!(KaisenEngine::new(missing_cfg, None).is_err());
    }

    #[test]
    fn test_rules_and_geoip_compilation() {
        let mut cfg = base_config();
        cfg.proxy_profiles = vec![
            sample_proxy("jp", "jp.example.com", None),
            sample_proxy("us", "us.example.com", Some("jp")),
        ];
        cfg.default_proxy_name = Some("us".to_string());
        cfg.rules = vec![
            RoutingRuleConfig {
                kind: RuleKind::DomainSuffix,
                value: "cn".to_string(),
                action: RuleActionKind::Direct,
                target_proxy: None,
            },
            RoutingRuleConfig {
                kind: RuleKind::GeoIp,
                value: "JP".to_string(),
                action: RuleActionKind::Direct,
                target_proxy: None,
            },
            RoutingRuleConfig {
                kind: RuleKind::IpCidr,
                value: "203.0.113.0/24".to_string(),
                action: RuleActionKind::Proxy,
                target_proxy: Some("jp".to_string()),
            },
        ];

        let engine = KaisenEngine::new(cfg, None).unwrap();
        engine.stop();
    }

    #[test]
    fn test_http3_proxy_profile_and_chaining_rules() {
        // Standalone HTTP/3, Auto, and HTTP/2 exit chained over HTTP/3 entry should succeed.
        let mut h3_entry = sample_proxy("jp-h3", "jp.example.com", None);
        h3_entry.protocol = ProxyProtocol::Http3;
        let mut auto_proxy = sample_proxy("sg-auto", "sg.example.com", None);
        auto_proxy.protocol = ProxyProtocol::Auto;
        let h2_exit = sample_proxy("us-h2", "us.example.com", Some("jp-h3"));

        let mut cfg = base_config();
        cfg.default_proxy = None;
        cfg.proxy_profiles = vec![h2_exit, h3_entry.clone(), auto_proxy];
        cfg.default_proxy_name = Some("sg-auto".to_string());
        let engine = KaisenEngine::new(cfg, None).unwrap();
        engine.stop();

        // HTTP/3 profile with dialer_proxy must be rejected (QUIC uses UDP).
        let mut bad_h3 = sample_proxy("bad-h3", "us.example.com", Some("jp-h3"));
        bad_h3.protocol = ProxyProtocol::Http3;
        let mut bad_cfg = base_config();
        bad_cfg.default_proxy = None;
        bad_cfg.proxy_profiles = vec![h3_entry, bad_h3];
        bad_cfg.default_proxy_name = Some("bad-h3".to_string());
        assert!(KaisenEngine::new(bad_cfg, None).is_err());
    }
}
