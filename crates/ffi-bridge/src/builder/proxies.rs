use crate::types::{non_blank, KaisenError, ProxyProfile};
use kaisen_proxy::{
    AutoProxyOutbound, H2ProxyConfig, H2ProxyOutbound, H3ProxyOutbound, ProxyProtocol,
};
use kaisen_vpn_core::outbound::{Outbound, SocketProtector as CoreSocketProtector};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub(crate) fn build_proxy_outbound(
    profile: &ProxyProfile,
    protector: Option<Arc<dyn CoreSocketProtector>>,
    dialer: Option<Arc<dyn Outbound>>,
) -> Result<Arc<dyn Outbound>, KaisenError> {
    let name = &profile.name;
    if profile.host.trim().is_empty() || profile.port == 0 {
        return Err(KaisenError::invalid_config(format!(
            "proxy profile '{name}' has invalid host/port"
        )));
    }
    let mut cfg = H2ProxyConfig::new(name.clone(), profile.host.clone(), profile.port);
    cfg.sni = profile.sni.clone();
    cfg.username = profile.username.clone();
    cfg.password = profile.password.clone();
    cfg.doh_url = profile.doh_url.clone();

    let (label, built): (_, std::io::Result<Arc<dyn Outbound>>) = match profile.protocol {
        ProxyProtocol::Http2 => (
            "HTTP/2",
            H2ProxyOutbound::with_dialer(cfg, protector, dialer).map(|o| Arc::new(o) as _),
        ),
        ProxyProtocol::Http3 => {
            if dialer.is_some() {
                return Err(KaisenError::invalid_config(format!(
                    "HTTP/3 (QUIC) proxy '{name}' cannot chain through another dialer_proxy (QUIC uses UDP)"
                )));
            }
            (
                "HTTP/3",
                H3ProxyOutbound::new(cfg, protector).map(|o| Arc::new(o) as _),
            )
        }
        ProxyProtocol::Auto => {
            if dialer.is_some() {
                return Err(KaisenError::invalid_config(format!(
                    "Auto (H3 -> H2) proxy '{name}' cannot chain through another dialer_proxy"
                )));
            }
            (
                "Auto",
                AutoProxyOutbound::new(cfg, protector).map(|o| Arc::new(o) as _),
            )
        }
    };
    built.map_err(|e| {
        KaisenError::invalid_config(format!("failed to initialize {label} proxy '{name}': {e}"))
    })
}

/// Builds profiles depth-first so each proxy's `dialer_proxy` exists before the proxy itself.
struct ProxyGraph<'a> {
    profiles: HashMap<&'a str, &'a ProxyProfile>,
    protector: Option<Arc<dyn CoreSocketProtector>>,
    /// Names whose build has started; meeting one again before it is built means a cycle.
    visiting: HashSet<&'a str>,
    built: HashMap<String, Arc<dyn Outbound>>,
}

impl<'a> ProxyGraph<'a> {
    fn build(&mut self, name: &'a str) -> Result<Arc<dyn Outbound>, KaisenError> {
        if let Some(outbound) = self.built.get(name) {
            return Ok(Arc::clone(outbound));
        }
        if !self.visiting.insert(name) {
            return Err(KaisenError::invalid_config(format!(
                "proxy chain cycle detected involving '{name}'"
            )));
        }

        let profile = self.profiles[name];
        let dialer = match non_blank(profile.dialer_proxy.as_deref()) {
            Some(dialer_name) => {
                let Some((&dialer_key, _)) = self.profiles.get_key_value(dialer_name) else {
                    return Err(KaisenError::invalid_config(format!(
                        "proxy '{}' references unknown dialer_proxy '{dialer_name}'",
                        profile.name
                    )));
                };
                Some(self.build(dialer_key)?)
            }
            None => None,
        };

        let outbound = build_proxy_outbound(profile, self.protector.clone(), dialer)?;
        self.built.insert(name.to_string(), Arc::clone(&outbound));
        Ok(outbound)
    }
}

/// Build all named proxy profiles in topological dependency order (`dialer_proxy` first)
/// and reject cycles or unknown dialer references.
pub(crate) fn build_proxy_map(
    profiles: &[ProxyProfile],
    protector: Option<Arc<dyn CoreSocketProtector>>,
) -> Result<HashMap<String, Arc<dyn Outbound>>, KaisenError> {
    let mut by_name: HashMap<&str, &ProxyProfile> = HashMap::with_capacity(profiles.len());
    for profile in profiles {
        let name = profile.name.trim();
        if name.is_empty() {
            return Err(KaisenError::invalid_config(
                "proxy profile name cannot be empty",
            ));
        }
        if by_name.insert(name, profile).is_some() {
            return Err(KaisenError::invalid_config(format!(
                "duplicate proxy profile name '{name}'"
            )));
        }
    }

    let names: Vec<&str> = by_name.keys().copied().collect();
    let mut graph = ProxyGraph {
        profiles: by_name,
        protector,
        visiting: HashSet::with_capacity(names.len()),
        built: HashMap::with_capacity(names.len()),
    };
    for name in names {
        graph.build(name)?;
    }
    Ok(graph.built)
}
