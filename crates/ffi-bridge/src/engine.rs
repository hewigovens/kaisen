use crate::log_buffer;
use crate::types::{
    ConnectionEvent, DnsQueryEvent, FfiProtectorAdapter, KaisenConfig, KaisenError, ProxyProfile,
    ProxyValidationResult, RoutingRuleConfig, RuleActionKind, RuleKind, SocketProtector,
    TrafficDetails, TunnelStats,
};
use kaisen_local_dev::{LocalDevConfig, LocalDevOutbound};
use kaisen_proxy_h2::{H2ProxyConfig, H2ProxyOutbound};
use kaisen_vpn_core::dns::{DnsDispatcher, FakeIpPool};
use kaisen_vpn_core::outbound::{
    DirectOutbound, Outbound, SocketProtector as CoreSocketProtector, TargetAddr,
};
use kaisen_vpn_core::router::{IpCidr, Router, RouterConfig};
use kaisen_vpn_core::rules::{
    parse_country_code, CompiledRuleSet, GeoIpTable, LazyDnsResolver, RoutingRule, RuleAction,
    RuleMatcher,
};
use kaisen_vpn_core::stack::{run_tunnel_loop, TunnelStats as CoreTunnelStats};
use kaisen_vpn_core::tun::AsyncTun;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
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
        kaisen_proxy_h2::ensure_crypto_provider();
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
                    let ts = Arc::new(kaisen_tailscale_outbound::TailscaleOutbound::from_config(
                        ts_cfg,
                    ));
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

        let compiled_rules = compile_rules(
            &config.rules,
            config.geoip_db_path.as_deref(),
            &named_proxies,
        )?;
        let lazy_dns = if compiled_rules.has_geoip_rules() {
            Some(Arc::new(LazyDnsResolver::new(core_protector.clone())))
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
                reason: format!("failed to wrap tun_fd {tun_fd}: {e}"),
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

/// Validate an HTTP/2 proxy profile (including any `dialer_proxy` chain in `all_profiles`)
/// by performing a live TLS + ALPN `h2` + `CONNECT` probe with a 6-second timeout.
pub fn validate_proxy_profile(
    mut profile: ProxyProfile,
    all_profiles: Vec<ProxyProfile>,
) -> ProxyValidationResult {
    log_buffer::init_logging();
    kaisen_proxy_h2::ensure_crypto_provider();

    if profile.name.trim().is_empty() {
        profile.name = profile.host.trim().to_string();
    }
    let target_name = profile.name.trim().to_string();
    if profile.host.trim().is_empty() || profile.port == 0 {
        return ProxyValidationResult {
            ok: false,
            latency_ms: 0,
            message: "Invalid host or port".to_string(),
        };
    }

    let mut profiles: Vec<ProxyProfile> = all_profiles
        .into_iter()
        .filter(|p| p.name.trim() != target_name && !p.host.trim().is_empty())
        .collect();
    profiles.push(profile);

    let proxy_map = match build_proxy_map(&profiles, None) {
        Ok(m) => m,
        Err(e) => {
            return ProxyValidationResult {
                ok: false,
                latency_ms: 0,
                message: e.to_string(),
            };
        }
    };

    let Some(outbound) = proxy_map.get(&target_name).cloned() else {
        return ProxyValidationResult {
            ok: false,
            latency_ms: 0,
            message: "Failed to build proxy profile".to_string(),
        };
    };

    let rt = match RuntimeBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            return ProxyValidationResult {
                ok: false,
                latency_ms: 0,
                message: format!("Runtime error: {e}"),
            };
        }
    };

    let start = std::time::Instant::now();
    let probe_target = TargetAddr::Domain("example.com".to_string(), 443);
    let res = rt.block_on(async move {
        tokio::time::timeout(
            std::time::Duration::from_secs(6),
            outbound.dial_tcp(probe_target),
        )
        .await
    });
    let elapsed_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;

    match res {
        Ok(Ok(_stream)) => ProxyValidationResult {
            ok: true,
            latency_ms: elapsed_ms,
            message: format!("Connected ({elapsed_ms} ms)"),
        },
        Ok(Err(e)) => ProxyValidationResult {
            ok: false,
            latency_ms: elapsed_ms,
            message: e.to_string(),
        },
        Err(_) => ProxyValidationResult {
            ok: false,
            latency_ms: elapsed_ms,
            message: "Timed out after 6s".to_string(),
        },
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
    dialer: Option<Arc<dyn Outbound>>,
) -> Result<Arc<dyn Outbound>, KaisenError> {
    if profile.host.trim().is_empty() || profile.port == 0 {
        return Err(KaisenError::InvalidConfig {
            reason: format!("proxy profile '{}' has invalid host/port", profile.name),
        });
    }
    let mut cfg = H2ProxyConfig::new(profile.name.clone(), profile.host.clone(), profile.port);
    cfg.sni = profile.sni.clone();
    cfg.username = profile.username.clone();
    cfg.password = profile.password.clone();

    let outbound = H2ProxyOutbound::with_dialer(cfg, protector, dialer).map_err(|e| {
        KaisenError::InvalidConfig {
            reason: format!("failed to initialize H2 proxy '{}': {e}", profile.name),
        }
    })?;
    Ok(Arc::new(outbound))
}

/// Build all named proxy profiles in topological dependency order (`dialer_proxy` first)
/// and reject cycles or unknown dialer references.
fn build_proxy_map(
    profiles: &[ProxyProfile],
    protector: Option<Arc<dyn CoreSocketProtector>>,
) -> Result<HashMap<String, Arc<dyn Outbound>>, KaisenError> {
    let mut by_name: HashMap<&str, &ProxyProfile> = HashMap::with_capacity(profiles.len());
    for p in profiles {
        let name = p.name.trim();
        if name.is_empty() {
            return Err(KaisenError::InvalidConfig {
                reason: "proxy profile name cannot be empty".to_string(),
            });
        }
        if by_name.insert(name, p).is_some() {
            return Err(KaisenError::InvalidConfig {
                reason: format!("duplicate proxy profile name '{name}'"),
            });
        }
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = built
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(by_name.len());
    let mut built: HashMap<String, Arc<dyn Outbound>> = HashMap::with_capacity(by_name.len());

    fn visit<'a>(
        name: &'a str,
        by_name: &HashMap<&'a str, &'a ProxyProfile>,
        protector: &Option<Arc<dyn CoreSocketProtector>>,
        state: &mut HashMap<&'a str, u8>,
        built: &mut HashMap<String, Arc<dyn Outbound>>,
    ) -> Result<(), KaisenError> {
        match state.get(name).copied().unwrap_or(0) {
            2 => return Ok(()),
            1 => {
                return Err(KaisenError::InvalidConfig {
                    reason: format!("proxy chain cycle detected involving '{name}'"),
                });
            }
            _ => {}
        }

        state.insert(name, 1);
        let profile = by_name[name];

        let dialer = if let Some(dialer_name) = profile
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some((&dep_key, _)) = by_name.get_key_value(dialer_name) else {
                return Err(KaisenError::InvalidConfig {
                    reason: format!(
                        "proxy '{}' references unknown dialer_proxy '{}'",
                        profile.name, dialer_name
                    ),
                });
            };
            visit(dep_key, by_name, protector, state, built)?;
            built.get(dep_key).cloned()
        } else {
            None
        };

        let outbound = build_h2_outbound(profile, protector.clone(), dialer)?;
        built.insert(name.to_string(), outbound);
        state.insert(name, 2);
        Ok(())
    }

    for &name in by_name.keys() {
        visit(name, &by_name, &protector, &mut state, &mut built)?;
    }

    Ok(built)
}

fn compile_rules(
    rule_configs: &[RoutingRuleConfig],
    geoip_db_path: Option<&str>,
    named_proxies: &HashMap<String, Arc<dyn Outbound>>,
) -> Result<CompiledRuleSet, KaisenError> {
    if rule_configs.is_empty() {
        return Ok(CompiledRuleSet::default());
    }

    let mut rules = Vec::with_capacity(rule_configs.len());
    for rc in rule_configs {
        let value = rc.value.trim();
        if value.is_empty() {
            return Err(KaisenError::InvalidConfig {
                reason: "routing rule value cannot be empty".to_string(),
            });
        }

        let matcher = match rc.kind {
            RuleKind::DomainExact => RuleMatcher::DomainExact(value.to_string()),
            RuleKind::DomainSuffix => RuleMatcher::DomainSuffix(value.to_string()),
            RuleKind::IpCidr => {
                let cidr: IpCidr = value.parse().map_err(|e| KaisenError::InvalidConfig {
                    reason: format!("invalid rule IP CIDR '{value}': {e}"),
                })?;
                RuleMatcher::IpCidr(cidr)
            }
            RuleKind::GeoIp => {
                let cc = parse_country_code(value).map_err(|e| KaisenError::InvalidConfig {
                    reason: format!("invalid GeoIP rule '{value}': {e}"),
                })?;
                RuleMatcher::GeoIp(cc)
            }
        };

        let action = match rc.action {
            RuleActionKind::Direct => RuleAction::Direct,
            RuleActionKind::Tailnet => RuleAction::Tailnet,
            RuleActionKind::Reject => RuleAction::Reject,
            RuleActionKind::Proxy => {
                let target = rc
                    .target_proxy
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or_default();
                if !target.is_empty() && !named_proxies.contains_key(target) {
                    return Err(KaisenError::InvalidConfig {
                        reason: format!("routing rule references unknown proxy '{target}'"),
                    });
                }
                RuleAction::Proxy(target.to_string())
            }
        };

        rules.push(RoutingRule { matcher, action });
    }

    let referenced_countries = CompiledRuleSet::referenced_countries(&rules);
    let geoip_table = if !referenced_countries.is_empty() {
        match geoip_db_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(path) => match GeoIpTable::from_file(Path::new(path), Some(&referenced_countries))
            {
                Ok(table) => Some(table),
                Err(err) => {
                    warn!(
                        path = %path,
                        error = %err,
                        "failed to load GeoIP database; GeoIP rules will be skipped"
                    );
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    Ok(CompiledRuleSet::compile(rules, geoip_table))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PortForward;

    fn sample_proxy(name: &str, host: &str, dialer: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.to_string(),
            host: host.to_string(),
            port: 443,
            sni: None,
            username: None,
            password: None,
            dialer_proxy: dialer.map(ToString::to_string),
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
                sni: None,
                username: Some("admin".to_string()),
                password: Some("secret".to_string()),
                dialer_proxy: None,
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
}
