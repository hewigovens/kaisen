use super::proxies::build_proxy_map;
use super::rules::compile_rules;
use crate::types::{non_blank, KaisenConfig, KaisenError, ProxyProfile};
use kaisen_localhost::{LocalhostConfig, LocalhostOutbound};
#[cfg(feature = "native-tailscale")]
use kaisen_tailscale_outbound::{TailscaleConfig, TailscaleOutbound};
use kaisen_vpn_core::outbound::{DirectOutbound, Outbound, SocketProtector as CoreSocketProtector};
use kaisen_vpn_core::router::{IpCidr, Router, RouterConfig};
use kaisen_vpn_core::rules::LazyDnsResolver;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tracing::info;

type NamedProxies = HashMap<String, Arc<dyn Outbound>>;

pub(crate) struct Routing {
    pub(crate) router: Arc<Router>,
    #[cfg(feature = "native-tailscale")]
    pub(crate) tailscale: Option<Arc<TailscaleOutbound>>,
}

/// Turns a `KaisenConfig` into the router and every outbound it dispatches to.
pub(crate) fn build_routing(
    config: &KaisenConfig,
    protector: Option<Arc<dyn CoreSocketProtector>>,
) -> Result<Routing, KaisenError> {
    let localhost = config
        .localhost_cidr
        .as_deref()
        .map(|cidr| localhost(cidr, config))
        .transpose()?;
    let direct: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(protector.clone()));

    let profiles = all_profiles(config);
    let named_proxies = build_proxy_map(&profiles, protector.clone())?;
    let proxy = default_proxy(config, &named_proxies, &direct)?;

    #[cfg(feature = "native-tailscale")]
    let tailscale = native_tailscale(config, &named_proxies, &direct, protector.is_some());
    #[cfg(feature = "native-tailscale")]
    let tailnet = match &tailscale {
        Some(tailscale) => Arc::clone(tailscale) as Arc<dyn Outbound>,
        None => tailnet_proxy(config, &named_proxies, &proxy),
    };
    #[cfg(not(feature = "native-tailscale"))]
    let tailnet = tailnet_proxy(config, &named_proxies, &proxy);

    let rules = compile_rules(
        &config.rules,
        config.geoip_db_path.as_deref(),
        &named_proxies,
    )?;
    let lazy_dns = if rules.has_ip_rules() {
        let doh_url = active_doh_url(config, &profiles);
        Some(Arc::new(lazy_dns_resolver(doh_url, protector)?))
    } else {
        None
    };

    let (localhost_cidrs, localhost) = localhost.unzip();
    let router_config = RouterConfig {
        localhost_cidrs: localhost_cidrs.into_iter().collect(),
        localhost_ports: config.localhost_ports.clone(),
        bypass_domains: config.bypass_domains.clone(),
        ..RouterConfig::default()
    };
    let router = Router::new(router_config, localhost, tailnet, proxy, direct).with_rules(
        rules,
        named_proxies,
        lazy_dns,
    );

    Ok(Routing {
        router: Arc::new(router),
        #[cfg(feature = "native-tailscale")]
        tailscale,
    })
}

fn localhost(
    cidr: &str,
    config: &KaisenConfig,
) -> Result<(IpCidr, Arc<dyn Outbound>), KaisenError> {
    let parsed: IpCidr = cidr
        .parse()
        .map_err(|e| KaisenError::invalid_config(format!("localhost_cidr: {e}")))?;
    let outbound = LocalhostOutbound::new(LocalhostConfig {
        cidr: cidr.to_string(),
        loopback_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_forwards: config
            .port_forwards
            .iter()
            .map(|pf| (pf.virtual_port, pf.local_port))
            .collect(),
    });
    Ok((parsed, Arc::new(outbound)))
}

/// `proxy_profiles` plus the default and tailnet profiles when they are not already listed by name.
fn all_profiles(config: &KaisenConfig) -> Vec<ProxyProfile> {
    let mut profiles = config.proxy_profiles.clone();
    for extra in [&config.default_proxy, &config.tailnet_proxy]
        .into_iter()
        .flatten()
    {
        if !profiles.iter().any(|p| p.name == extra.name) {
            profiles.push(extra.clone());
        }
    }
    profiles
}

/// The outbound for general internet traffic: `default_proxy_name` wins over `default_proxy`,
/// and with neither set traffic goes direct.
fn default_proxy(
    config: &KaisenConfig,
    named_proxies: &NamedProxies,
    direct: &Arc<dyn Outbound>,
) -> Result<Arc<dyn Outbound>, KaisenError> {
    if let Some(name) = non_blank(config.default_proxy_name.as_deref()) {
        return named_proxies.get(name).cloned().ok_or_else(|| {
            KaisenError::invalid_config(format!("default_proxy_name '{name}' not found"))
        });
    }
    match &config.default_proxy {
        Some(profile) => named_proxies.get(&profile.name).cloned().ok_or_else(|| {
            KaisenError::invalid_config(format!("default_proxy '{}' failed to build", profile.name))
        }),
        None => Ok(Arc::clone(direct)),
    }
}

/// Tailnet traffic without native Tailscale: the dedicated tailnet proxy, else the default proxy.
fn tailnet_proxy(
    config: &KaisenConfig,
    named_proxies: &NamedProxies,
    proxy: &Arc<dyn Outbound>,
) -> Arc<dyn Outbound> {
    config
        .tailnet_proxy
        .as_ref()
        .and_then(|profile| named_proxies.get(&profile.name).cloned())
        .unwrap_or_else(|| Arc::clone(proxy))
}

#[cfg(feature = "native-tailscale")]
fn native_tailscale(
    config: &KaisenConfig,
    named_proxies: &NamedProxies,
    direct: &Arc<dyn Outbound>,
    has_protector: bool,
) -> Option<Arc<TailscaleOutbound>> {
    let auth_key = config
        .tailscale_auth_key
        .as_ref()
        .filter(|k| !k.is_empty())?;
    let state_dir = config
        .state_dir
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("kaisen-tailscale"));
    let mut tailscale_config = TailscaleConfig::new(state_dir, Some(auth_key.clone()));
    if let Some(hostname) = non_blank(config.tailscale_hostname.as_deref()) {
        tailscale_config.hostname = Some(hostname.to_string());
    }
    // Control-plane and DERP connections go through the tailnet proxy when there is one, else
    // through the protected direct outbound so they stay outside the tunnel.
    let transport_dialer = config
        .tailnet_proxy
        .as_ref()
        .and_then(|profile| named_proxies.get(&profile.name).cloned())
        .or_else(|| has_protector.then(|| Arc::clone(direct)));
    Some(Arc::new(
        TailscaleOutbound::from_config(tailscale_config).with_transport_dialer(transport_dialer),
    ))
}

/// DoH endpoint of the profile acting as the default proxy, if it has one.
fn active_doh_url<'a>(config: &'a KaisenConfig, profiles: &'a [ProxyProfile]) -> Option<&'a str> {
    let default_profile = non_blank(config.default_proxy_name.as_deref())
        .and_then(|name| profiles.iter().find(|p| p.name.trim() == name))
        .or(config.default_proxy.as_ref())?;
    non_blank(default_profile.doh_url.as_deref())
}

/// Resolver for IP-based rules on domain targets: over DoH when the default proxy offers it,
/// else plain DNS on a protected socket.
fn lazy_dns_resolver(
    doh_url: Option<&str>,
    protector: Option<Arc<dyn CoreSocketProtector>>,
) -> Result<LazyDnsResolver, KaisenError> {
    let Some(doh_url) = doh_url else {
        return Ok(LazyDnsResolver::new(protector));
    };
    let doh = kaisen_proxy::DohClient::new(doh_url, protector)
        .map_err(|e| KaisenError::invalid_config(format!("invalid DoH URL '{doh_url}': {e}")))?;
    info!(doh = %doh_url, "using DoH for lazy GeoIP DNS resolution");
    Ok(LazyDnsResolver::with_transport(Arc::new(doh)))
}
