use super::{RouteKind, Router, RouterConfig};
use crate::outbound::{DirectOutbound, Outbound, TargetAddr};
use crate::rules::{
    CompiledRuleSet, DnsTransport, LazyDnsResolver, RoutingRule, RuleAction, RuleMatcher,
};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

fn make_test_router() -> Router {
    let mut cfg = RouterConfig::default();
    cfg.bypass_domains.push("internal.corp".to_string());
    let dummy: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
    Router::new(
        cfg,
        Some(Arc::clone(&dummy)),
        Arc::clone(&dummy),
        Arc::clone(&dummy),
        dummy,
    )
}

#[test]
fn test_routing_priority_rules() {
    let router = make_test_router();

    // 10.7.0.1 must match Localhost, NOT 10.0.0.0/8 Direct!
    assert_eq!(
        router.decide("10.7.0.1".parse().unwrap(), None, 49152),
        RouteKind::Localhost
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

struct FixedDnsTransport(Ipv4Addr);

#[async_trait::async_trait]
impl DnsTransport for FixedDnsTransport {
    async fn query(&self, wire_query: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut resp = wire_query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&self.0.octets());
        Ok(resp)
    }
}

#[tokio::test]
async fn test_route_async_ip_cidr_rule_without_geoip_and_priority_order() {
    // Rule 0: IpCidr 203.0.113.0/24 -> Direct (no GeoIP rule present)
    // Rule 1: DomainSuffix example.com -> Proxy
    let rules = CompiledRuleSet::compile(
        vec![
            RoutingRule {
                matcher: RuleMatcher::IpCidr("203.0.113.0/24".parse().unwrap()),
                action: RuleAction::Direct,
            },
            RoutingRule {
                matcher: RuleMatcher::DomainSuffix("example.com".to_string()),
                action: RuleAction::Proxy(String::new()),
            },
        ],
        None,
    );
    let resolver = Arc::new(LazyDnsResolver::with_transport(Arc::new(
        FixedDnsTransport(Ipv4Addr::new(203, 0, 113, 42)),
    )));
    let router = make_test_router().with_rules(rules, HashMap::new(), Some(resolver));

    let (kind, _, target) = router
        .route_async(
            "198.18.0.55".parse().unwrap(),
            Some("app.example.com".to_string()),
            443,
        )
        .await
        .unwrap();
    assert_eq!(kind, RouteKind::Direct);
    assert_eq!(target, TargetAddr::Ip("203.0.113.42:443".parse().unwrap()));
}

#[test]
fn test_localhost_off_without_outbound() {
    let mut cfg = RouterConfig::default();
    cfg.localhost_ports.push(8080);
    let dummy: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(None));
    let router = Router::new(cfg, None, Arc::clone(&dummy), Arc::clone(&dummy), dummy);

    assert!(!router.localhost_enabled());
    // The Localhost subnet is plain 10.0.0.0/8 LAN again, and its ports route like any other.
    assert_eq!(
        router.decide("10.7.0.1".parse().unwrap(), None, 49152),
        RouteKind::Direct
    );
    assert_eq!(
        router.decide("198.18.0.21".parse().unwrap(), Some("github.com"), 8080),
        RouteKind::Proxy
    );
}
