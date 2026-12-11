use super::cidr::IpCidr;
use super::config::{RouteKind, RouterConfig};
use crate::dns::{is_fake_ip, VIRTUAL_DNS_IP};
use crate::outbound::{Outbound, TargetAddr};
use crate::rules::{CompiledRuleSet, LazyDnsResolver, RuleAction};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Where a flow goes: the kind of route, the outbound that dials it, and the address to dial.
pub type Route = (RouteKind, Arc<dyn Outbound>, TargetAddr);

pub struct Router {
    config: RouterConfig,
    /// `None` turns Localhost off: nothing routes to the loopback bridge and the tunnel loop
    /// skips the L3 reflector.
    localhost: Option<Arc<dyn Outbound>>,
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
        localhost: Option<Arc<dyn Outbound>>,
        tailnet: Arc<dyn Outbound>,
        proxy: Arc<dyn Outbound>,
        direct: Arc<dyn Outbound>,
    ) -> Self {
        Self {
            config,
            localhost,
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

    pub fn localhost_enabled(&self) -> bool {
        self.localhost.is_some()
    }

    /// Classifies a destination without resolving anything: built-in routes, then compiled
    /// rules, then the default proxy. [`Self::route_async`] additionally applies IP rules to
    /// Fake-IP domains.
    pub fn decide(&self, dst_ip: IpAddr, domain: Option<&str>, dst_port: u16) -> RouteKind {
        if let Some(kind) = self.builtin_kind(dst_ip, domain, dst_port) {
            return kind;
        }
        match self.rules.match_fast(dst_ip, domain) {
            Some((_, RuleAction::Direct)) => RouteKind::Direct,
            Some((_, RuleAction::Tailnet)) => RouteKind::Tailnet,
            Some((_, RuleAction::Reject)) => RouteKind::Reject,
            Some((_, RuleAction::Proxy(_))) | None => RouteKind::Proxy,
        }
    }

    /// Picks the outbound and dial target for a flow, or `None` when it must be rejected.
    /// IP rules (CIDR / GeoIP) also apply to Fake-IP domains, via a lazy DNS lookup.
    pub async fn route_async(
        &self,
        dst_ip: IpAddr,
        domain: Option<String>,
        dst_port: u16,
    ) -> Option<Route> {
        if let Some(kind) = self.builtin_kind(dst_ip, domain.as_deref(), dst_port) {
            let outbound = match kind {
                RouteKind::Reject => return None,
                RouteKind::Localhost => self.localhost.as_ref()?,
                RouteKind::Tailnet => &self.tailnet,
                RouteKind::Direct => &self.direct,
                RouteKind::Proxy => &self.proxy,
            };
            // Localhost targets the virtual address itself; its outbound maps it to loopback.
            let target = if kind == RouteKind::Localhost {
                TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port))
            } else {
                domain_or_ip(domain, dst_ip, dst_port)
            };
            return Some((kind, Arc::clone(outbound), target));
        }

        let fast_match = self.rules.match_fast(dst_ip, domain.as_deref());
        if let Some((action, real_ip)) = self
            .lazy_ip_match(fast_match, dst_ip, domain.as_deref())
            .await
        {
            return self.resolve_action(action, real_ip, domain, dst_port);
        }
        match fast_match {
            Some((_, action)) => self.resolve_action(action, dst_ip, domain, dst_port),
            None => Some((
                RouteKind::Proxy,
                Arc::clone(&self.proxy),
                domain_or_ip(domain, dst_ip, dst_port),
            )),
        }
    }

    /// Routes that always win over user rules: the virtual DNS address, Localhost, the tailnet,
    /// and LAN ranges / bypass domains.
    fn builtin_kind(
        &self,
        dst_ip: IpAddr,
        domain: Option<&str>,
        dst_port: u16,
    ) -> Option<RouteKind> {
        let config = &self.config;
        // TCP to the virtual DNS address (e.g. Android Private DNS DoT on :853) is refused so
        // the OS falls back to plain UDP/53 Fake-IP DNS at once.
        if dst_ip == IpAddr::V4(VIRTUAL_DNS_IP) {
            return Some(RouteKind::Reject);
        }
        // Localhost goes first: its subnet sits inside the 10.0.0.0/8 LAN range below.
        if self.localhost.is_some()
            && (any_contains(&config.localhost_cidrs, dst_ip)
                || config.localhost_ports.contains(&dst_port))
        {
            return Some(RouteKind::Localhost);
        }
        if any_contains(&config.tailnet_cidrs, dst_ip)
            || domain.is_some_and(|d| matches_any_suffix(d, &config.tailnet_domain_suffixes))
        {
            return Some(RouteKind::Tailnet);
        }
        if any_contains(&config.direct_cidrs, dst_ip)
            || domain.is_some_and(|d| matches_any_suffix(d, &config.bypass_domains))
        {
            return Some(RouteKind::Direct);
        }
        None
    }

    /// For a Fake-IP destination, resolves the real address when an IP rule could outrank
    /// `fast_match`, and returns that rule's action with the address if it does.
    async fn lazy_ip_match(
        &self,
        fast_match: Option<(u32, &RuleAction)>,
        dst_ip: IpAddr,
        domain: Option<&str>,
    ) -> Option<(&RuleAction, IpAddr)> {
        if !is_fake_ip(dst_ip) {
            return None;
        }
        let outranks_fast_match =
            |priority: u32| fast_match.is_none_or(|(fast_priority, _)| priority < fast_priority);
        if !outranks_fast_match(self.rules.min_ip_rule_priority()?) {
            return None;
        }
        let real_ip = self.lazy_dns.as_ref()?.resolve_a(domain?).await?;
        let (priority, action) = self.rules.match_resolved_ip(real_ip)?;
        outranks_fast_match(priority).then_some((action, real_ip))
    }

    fn resolve_action(
        &self,
        action: &RuleAction,
        ip: IpAddr,
        domain: Option<String>,
        port: u16,
    ) -> Option<Route> {
        let (kind, outbound) = match action {
            RuleAction::Reject => return None,
            RuleAction::Direct => (RouteKind::Direct, &self.direct),
            RuleAction::Tailnet => (RouteKind::Tailnet, &self.tailnet),
            RuleAction::Proxy(name) => (
                RouteKind::Proxy,
                self.named_proxies.get(name).unwrap_or(&self.proxy),
            ),
        };
        // A Direct rule that matched a real address dials it as-is instead of resolving the
        // name a second time.
        let target = if kind == RouteKind::Direct && !is_fake_ip(ip) {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            domain_or_ip(domain, ip, port)
        };
        Some((kind, Arc::clone(outbound), target))
    }

    pub async fn prewarm(&self) {
        self.proxy.prewarm().await;
    }

    pub fn on_network_changed(&self) {
        if let Some(localhost) = &self.localhost {
            localhost.on_network_changed();
        }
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
        if let Some(localhost) = &self.localhost {
            localhost.shutdown().await;
        }
        self.tailnet.shutdown().await;
        self.proxy.shutdown().await;
        self.direct.shutdown().await;
        for p in self.named_proxies.values() {
            p.shutdown().await;
        }
    }
}

fn any_contains(cidrs: &[IpCidr], ip: IpAddr) -> bool {
    cidrs.iter().any(|cidr| cidr.contains(ip))
}

fn domain_or_ip(domain: Option<String>, ip: IpAddr, port: u16) -> TargetAddr {
    match domain {
        Some(domain) => TargetAddr::Domain(domain, port),
        None => TargetAddr::Ip(SocketAddr::new(ip, port)),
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
