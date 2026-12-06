use crate::dns::is_fake_ip;
use crate::outbound::{Outbound, TargetAddr};
use crate::rules::{CompiledRuleSet, LazyDnsResolver, RuleAction};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpCidr::V4(net, prefix), IpAddr::V4(addr)) => {
                if prefix == 0 {
                    return true;
                }
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpCidr::V6(net, prefix), IpAddr::V6(addr)) => {
                if prefix == 0 {
                    return true;
                }
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{s}': missing '/'"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid CIDR IP '{ip_str}': {e}"))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|e| format!("invalid CIDR prefix '{prefix_str}': {e}"))?;

        match ip {
            IpAddr::V4(v4) if prefix <= 32 => Ok(IpCidr::V4(v4, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => Ok(IpCidr::V6(v6, prefix)),
            _ => Err(format!("CIDR prefix out of range in '{s}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    LocalDev,
    Tailnet,
    Proxy,
    Direct,
    Reject,
}

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub local_dev_cidrs: Vec<IpCidr>,
    pub local_dev_ports: Vec<u16>,
    pub tailnet_cidrs: Vec<IpCidr>,
    pub tailnet_domain_suffixes: Vec<String>,
    pub direct_cidrs: Vec<IpCidr>,
    pub bypass_domains: Vec<String>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            local_dev_cidrs: vec!["10.7.0.0/24".parse().unwrap()],
            local_dev_ports: Vec::new(),
            tailnet_cidrs: vec![
                "100.64.0.0/10".parse().unwrap(),
                "fd7a:115c:a1e0::/48".parse().unwrap(),
            ],
            tailnet_domain_suffixes: vec!["ts.net".to_string()],
            direct_cidrs: vec![
                "192.168.0.0/16".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
                "172.16.0.0/12".parse().unwrap(),
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "fe80::/10".parse().unwrap(),
            ],
            bypass_domains: Vec::new(),
        }
    }
}

pub struct Router {
    config: RouterConfig,
    local_dev: Arc<dyn Outbound>,
    tailnet: Arc<dyn Outbound>,
    proxy: Arc<dyn Outbound>,
    direct: Arc<dyn Outbound>,
    named_proxies: HashMap<String, Arc<dyn Outbound>>,
    rules: CompiledRuleSet,
    lazy_dns: Option<Arc<LazyDnsResolver>>,
}

impl Router {
    pub fn new(
        config: RouterConfig,
        local_dev: Arc<dyn Outbound>,
        tailnet: Arc<dyn Outbound>,
        proxy: Arc<dyn Outbound>,
        direct: Arc<dyn Outbound>,
    ) -> Self {
        Self {
            config,
            local_dev,
            tailnet,
            proxy,
            direct,
            named_proxies: HashMap::new(),
            rules: CompiledRuleSet::default(),
            lazy_dns: None,
        }
    }

    pub fn with_rules(
        mut self,
        rules: CompiledRuleSet,
        named_proxies: HashMap<String, Arc<dyn Outbound>>,
        lazy_dns: Option<Arc<LazyDnsResolver>>,
    ) -> Self {
        self.rules = rules;
        self.named_proxies = named_proxies;
        self.lazy_dns = lazy_dns;
        self
    }

    /// Evaluate `(dst_ip, resolved_domain, dst_port)` against ordered rules per DESIGN.md §4.2.
    pub fn decide(&self, dst_ip: IpAddr, domain: Option<&str>, dst_port: u16) -> RouteKind {
        // 0. Reject TCP connections to the virtual DNS IP (e.g. Android Private DNS DoT on :853)
        // so the OS immediately falls back to plain UDP/53 Fake-IP DNS.
        if dst_ip == IpAddr::V4(crate::dns::VIRTUAL_DNS_IP) {
            return RouteKind::Reject;
        }

        // 1. LocalDevOutbound (checked before 10.0.0.0/8 direct CIDR!)
        if self
            .config
            .local_dev_cidrs
            .iter()
            .any(|c| c.contains(dst_ip))
            || self.config.local_dev_ports.contains(&dst_port)
        {
            return RouteKind::LocalDev;
        }

        // 2. TailnetOutbound
        if self.config.tailnet_cidrs.iter().any(|c| c.contains(dst_ip)) {
            return RouteKind::Tailnet;
        }
        if let Some(d) = domain {
            if matches_any_suffix(d, &self.config.tailnet_domain_suffixes) {
                return RouteKind::Tailnet;
            }
        }

        // 3. DirectOutbound (LAN subnets + explicit bypass domains)
        if self.config.direct_cidrs.iter().any(|c| c.contains(dst_ip)) {
            return RouteKind::Direct;
        }
        if let Some(d) = domain {
            if matches_any_suffix(d, &self.config.bypass_domains) {
                return RouteKind::Direct;
            }
        }

        // 4. Compiled rule engine (domain, IP CIDR, and non-Fake-IP GeoIP)
        if let Some((_, action)) = self.rules.match_fast(dst_ip, domain) {
            return match action {
                RuleAction::Direct => RouteKind::Direct,
                RuleAction::Tailnet => RouteKind::Tailnet,
                RuleAction::Proxy(_) => RouteKind::Proxy,
                RuleAction::Reject => RouteKind::Reject,
            };
        }

        // 5. ProxyOutbound (default internet / Fake-IP traffic)
        RouteKind::Proxy
    }

    pub fn route(
        &self,
        dst_ip: IpAddr,
        domain: Option<String>,
        dst_port: u16,
    ) -> Option<(RouteKind, Arc<dyn Outbound>, TargetAddr)> {
        let kind = self.decide(dst_ip, domain.as_deref(), dst_port);
        if kind == RouteKind::Reject {
            return None;
        }

        let outbound = match kind {
            RouteKind::LocalDev => Arc::clone(&self.local_dev),
            RouteKind::Tailnet => Arc::clone(&self.tailnet),
            RouteKind::Direct => Arc::clone(&self.direct),
            RouteKind::Proxy => {
                if let Some((_, RuleAction::Proxy(name))) =
                    self.rules.match_fast(dst_ip, domain.as_deref())
                {
                    self.named_proxies
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| Arc::clone(&self.proxy))
                } else {
                    Arc::clone(&self.proxy)
                }
            }
            RouteKind::Reject => return None,
        };

        let target = match (kind, domain) {
            (RouteKind::LocalDev, _) => TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
            (_, Some(d)) => TargetAddr::Domain(d, dst_port),
            (_, None) => TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
        };

        Some((kind, outbound, target))
    }

    /// Async routing entry point supporting lazy DNS resolution for GeoIP rules on Fake-IP domains.
    pub async fn route_async(
        &self,
        dst_ip: IpAddr,
        domain: Option<String>,
        dst_port: u16,
    ) -> Option<(RouteKind, Arc<dyn Outbound>, TargetAddr)> {
        if dst_ip == IpAddr::V4(crate::dns::VIRTUAL_DNS_IP) {
            return None;
        }
        // Check built-in rules first (LocalDev, Tailnet, LAN, bypass domains).
        if self
            .config
            .local_dev_cidrs
            .iter()
            .any(|c| c.contains(dst_ip))
            || self.config.local_dev_ports.contains(&dst_port)
        {
            return Some((
                RouteKind::LocalDev,
                Arc::clone(&self.local_dev),
                TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
            ));
        }

        if self.config.tailnet_cidrs.iter().any(|c| c.contains(dst_ip))
            || domain
                .as_deref()
                .is_some_and(|d| matches_any_suffix(d, &self.config.tailnet_domain_suffixes))
        {
            let target = match domain {
                Some(d) => TargetAddr::Domain(d, dst_port),
                None => TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
            };
            return Some((RouteKind::Tailnet, Arc::clone(&self.tailnet), target));
        }

        if self.config.direct_cidrs.iter().any(|c| c.contains(dst_ip))
            || domain
                .as_deref()
                .is_some_and(|d| matches_any_suffix(d, &self.config.bypass_domains))
        {
            let target = match domain {
                Some(d) => TargetAddr::Domain(d, dst_port),
                None => TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
            };
            return Some((RouteKind::Direct, Arc::clone(&self.direct), target));
        }

        // Fast-path compiled rules (domain exact/suffix, real-IP CIDR/GeoIP).
        if let Some((_, action)) = self.rules.match_fast(dst_ip, domain.as_deref()) {
            return self.resolve_action(action, dst_ip, domain, dst_port);
        }

        // Lazy GeoIP path for Fake-IP domains when GeoIP rules are active.
        if is_fake_ip(dst_ip) && self.rules.has_geoip_rules() {
            if let (Some(ref d), Some(ref resolver)) = (&domain, &self.lazy_dns) {
                if let Some(real_ip) = resolver.resolve_a(d).await {
                    if let Some((_, action)) = self.rules.match_resolved_ip(real_ip) {
                        return self.resolve_action(action, real_ip, domain, dst_port);
                    }
                }
            }
        }

        // Default proxy outbound.
        let target = match domain {
            Some(d) => TargetAddr::Domain(d, dst_port),
            None => TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port)),
        };
        Some((RouteKind::Proxy, Arc::clone(&self.proxy), target))
    }

    fn resolve_action(
        &self,
        action: &RuleAction,
        ip: IpAddr,
        domain: Option<String>,
        port: u16,
    ) -> Option<(RouteKind, Arc<dyn Outbound>, TargetAddr)> {
        match action {
            RuleAction::Reject => None,
            RuleAction::Direct => {
                let target = if !is_fake_ip(ip) {
                    TargetAddr::Ip(SocketAddr::new(ip, port))
                } else if let Some(d) = domain {
                    TargetAddr::Domain(d, port)
                } else {
                    TargetAddr::Ip(SocketAddr::new(ip, port))
                };
                Some((RouteKind::Direct, Arc::clone(&self.direct), target))
            }
            RuleAction::Tailnet => {
                let target = match domain {
                    Some(d) => TargetAddr::Domain(d, port),
                    None => TargetAddr::Ip(SocketAddr::new(ip, port)),
                };
                Some((RouteKind::Tailnet, Arc::clone(&self.tailnet), target))
            }
            RuleAction::Proxy(name) => {
                let outbound = self
                    .named_proxies
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| Arc::clone(&self.proxy));
                let target = match domain {
                    Some(d) => TargetAddr::Domain(d, port),
                    None => TargetAddr::Ip(SocketAddr::new(ip, port)),
                };
                Some((RouteKind::Proxy, outbound, target))
            }
        }
    }

    pub fn on_network_changed(&self) {
        self.local_dev.on_network_changed();
        self.tailnet.on_network_changed();
        self.proxy.on_network_changed();
        self.direct.on_network_changed();
        for p in self.named_proxies.values() {
            p.on_network_changed();
        }
        if let Some(ref dns) = self.lazy_dns {
            dns.on_network_changed();
        }
    }

    pub async fn shutdown(&self) {
        self.local_dev.shutdown().await;
        self.tailnet.shutdown().await;
        self.proxy.shutdown().await;
        self.direct.shutdown().await;
        for p in self.named_proxies.values() {
            p.shutdown().await;
        }
    }
}

fn matches_any_suffix(domain: &str, suffixes: &[String]) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    for s in suffixes {
        let suffix = s
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if d == suffix || d.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DirectOutbound;

    fn make_test_router() -> Router {
        let mut cfg = RouterConfig::default();
        cfg.bypass_domains.push("internal.corp".to_string());
        let dummy: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
        Router::new(
            cfg,
            Arc::clone(&dummy),
            Arc::clone(&dummy),
            Arc::clone(&dummy),
            dummy,
        )
    }

    #[test]
    fn test_routing_priority_rules() {
        let router = make_test_router();

        // 10.7.0.1 must match LocalDev, NOT 10.0.0.0/8 Direct!
        assert_eq!(
            router.decide("10.7.0.1".parse().unwrap(), None, 49152),
            RouteKind::LocalDev
        );

        // Other 10.x LAN addresses match Direct.
        assert_eq!(
            router.decide("10.0.0.5".parse().unwrap(), None, 80),
            RouteKind::Direct
        );

        // Tailnet IPv4 CGNAT + IPv6 ULA + *.ts.net Fake-IP
        assert_eq!(
            router.decide("100.64.1.2".parse().unwrap(), None, 22),
            RouteKind::Tailnet
        );
        assert_eq!(
            router.decide("fd7a:115c:a1e0::1".parse().unwrap(), None, 443),
            RouteKind::Tailnet
        );
        assert_eq!(
            router.decide(
                "198.18.0.15".parse().unwrap(),
                Some("nas.my-tailnet.ts.net"),
                443
            ),
            RouteKind::Tailnet
        );

        // LAN direct + bypass domain
        assert_eq!(
            router.decide("192.168.1.1".parse().unwrap(), None, 80),
            RouteKind::Direct
        );
        assert_eq!(
            router.decide(
                "198.18.0.20".parse().unwrap(),
                Some("git.internal.corp"),
                443
            ),
            RouteKind::Direct
        );

        // General internet / Fake-IP -> Proxy
        assert_eq!(
            router.decide("198.18.0.21".parse().unwrap(), Some("github.com"), 443),
            RouteKind::Proxy
        );
        assert_eq!(
            router.decide("1.1.1.1".parse().unwrap(), None, 443),
            RouteKind::Proxy
        );
    }
}
