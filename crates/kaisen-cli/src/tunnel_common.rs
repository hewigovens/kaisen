use crate::env_config::{var, ProxyEnv};
use kaisen_ffi::{KaisenConfig, KaisenEngine};
use std::error::Error;
use std::thread;
use std::time::Duration;

/// Engine config for `kaisen tunnel`: the env proxy, when set, carries both internet and
/// tailnet traffic.
pub fn config_from_env(tailscale_hostname: &str) -> Result<KaisenConfig, Box<dyn Error>> {
    let default_proxy = ProxyEnv::load()?.map(|proxy| proxy.profile("proxy"));
    Ok(KaisenConfig {
        localhost_cidr: Some("10.7.0.0/24".to_string()),
        localhost_ports: vec![],
        port_forwards: vec![],
        tailnet_proxy: default_proxy.clone(),
        default_proxy,
        proxy_profiles: vec![],
        default_proxy_name: None,
        rules: vec![],
        geoip_db_path: None,
        bypass_domains: vec!["local".to_string()],
        tailscale_auth_key: var("TS_AUTH_KEY"),
        tailscale_hostname: Some(tailscale_hostname.to_string()),
        state_dir: None,
    })
}

pub fn report_stats_forever(engine: &KaisenEngine) -> ! {
    loop {
        thread::sleep(Duration::from_secs(5));
        let s = engine.stats();
        println!(
            "[stats] tx={}B rx={}B active_tcp={} total_tcp={} dns={}",
            s.bytes_tx, s.bytes_rx, s.active_tcp_sessions, s.total_tcp_sessions, s.dns_queries
        );
    }
}
