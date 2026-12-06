use crate::dns::is_fake_ip;
use crate::router::IpCidr;
use crate::rules::geoip::{CountryCode, GeoIpTable};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    Direct,
    Tailnet,
    Proxy(String),
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatcher {
    DomainExact(String),
    DomainSuffix(String),
    IpCidr(IpCidr),
    GeoIp(CountryCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRule {
    pub matcher: RuleMatcher,
    pub action: RuleAction,
}

#[derive(Debug, Clone)]
struct V4CidrEntry {
    start: u32,
    end: u32,
    priority: u32,
    action: RuleAction,
}

#[derive(Debug, Clone)]
struct V6CidrEntry {
    start: u128,
    end: u128,
    priority: u32,
    action: RuleAction,
}

/// Immutable, pre-compiled routing rule index for sub-microsecond matching.
#[derive(Debug, Default)]
pub struct CompiledRuleSet {
    domain_exact: HashMap<String, (u32, RuleAction)>,
    domain_suffix: HashMap<String, (u32, RuleAction)>,
    v4_cidrs: Vec<V4CidrEntry>,
    v6_cidrs: Vec<V6CidrEntry>,
    geoip_rules: HashMap<CountryCode, (u32, RuleAction)>,
    geoip_table: Option<GeoIpTable>,
    min_ip_priority: Option<u32>,
}

impl CompiledRuleSet {
    pub fn compile(rules: Vec<RoutingRule>, geoip_table: Option<GeoIpTable>) -> Self {
        let mut domain_exact = HashMap::new();
        let mut domain_suffix = HashMap::new();
        let mut v4_cidrs = Vec::new();
        let mut v6_cidrs = Vec::new();
        let mut geoip_rules = HashMap::new();

        for (idx, rule) in rules.into_iter().enumerate() {
            let priority = idx as u32;
            match rule.matcher {
                RuleMatcher::DomainExact(d) => {
                    let norm = normalize_domain(&d);
                    if !norm.is_empty() {
                        domain_exact.entry(norm).or_insert((priority, rule.action));
                    }
                }
                RuleMatcher::DomainSuffix(d) => {
                    let norm = normalize_domain(&d);
                    if !norm.is_empty() {
                        domain_suffix.entry(norm).or_insert((priority, rule.action));
                    }
                }
                RuleMatcher::IpCidr(IpCidr::V4(net, prefix)) => {
                    let (start, end) = v4_cidr_bounds(net, prefix);
                    v4_cidrs.push(V4CidrEntry {
                        start,
                        end,
                        priority,
                        action: rule.action,
                    });
                }
                RuleMatcher::IpCidr(IpCidr::V6(net, prefix)) => {
                    let (start, end) = v6_cidr_bounds(net, prefix);
                    v6_cidrs.push(V6CidrEntry {
                        start,
                        end,
                        priority,
                        action: rule.action,
                    });
                }
                RuleMatcher::GeoIp(cc) => {
                    geoip_rules.entry(cc).or_insert((priority, rule.action));
                }
            }
        }

        v4_cidrs.sort_unstable_by_key(|e| (e.start, e.priority));
        v6_cidrs.sort_unstable_by_key(|e| (e.start, e.priority));

        let has_geoip = !geoip_rules.is_empty() && geoip_table.is_some();
        let min_ip_priority = [
            v4_cidrs.iter().map(|e| e.priority).min(),
            v6_cidrs.iter().map(|e| e.priority).min(),
            if has_geoip {
                geoip_rules.values().map(|(p, _)| *p).min()
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        .min();

        Self {
            domain_exact,
            domain_suffix,
            v4_cidrs,
            v6_cidrs,
            geoip_rules,
            geoip_table,
            min_ip_priority,
        }
    }

    /// Collect all ISO-3166 country codes referenced by `GeoIp` rules.
    pub fn referenced_countries(rules: &[RoutingRule]) -> HashSet<CountryCode> {
        rules
            .iter()
            .filter_map(|r| match r.matcher {
                RuleMatcher::GeoIp(cc) => Some(cc),
                _ => None,
            })
            .collect()
    }

    /// True if any IP-based rule (`IpCidr` or active `GeoIp`) is compiled.
    pub fn has_ip_rules(&self) -> bool {
        self.min_ip_priority.is_some()
    }

    /// Lowest priority index among all active IP-based rules (`IpCidr` or `GeoIp`).
    pub fn min_ip_rule_priority(&self) -> Option<u32> {
        self.min_ip_priority
    }

    /// Fast synchronous evaluation of domain, IP CIDR, and non-Fake-IP GeoIP rules.
    /// Returns `(priority_index, &RuleAction)` for the highest-priority (lowest index) match.
    pub fn match_fast(&self, dst_ip: IpAddr, domain: Option<&str>) -> Option<(u32, &RuleAction)> {
        let mut best: Option<(u32, &RuleAction)> = None;

        if let Some(d) = domain {
            let norm = normalize_domain(d);
            if let Some((prio, act)) = self.domain_exact.get(&norm) {
                pick_best(&mut best, *prio, act);
            }
            if !self.domain_suffix.is_empty() && !norm.is_empty() {
                let mut rest = norm.as_str();
                loop {
                    if let Some((prio, act)) = self.domain_suffix.get(rest) {
                        pick_best(&mut best, *prio, act);
                    }
                    match rest.split_once('.') {
                        Some((_, tail)) => rest = tail,
                        None => break,
                    }
                }
            }
        }

        if !is_fake_ip(dst_ip) {
            if let Some((prio, act)) = self.match_ip_cidr(dst_ip) {
                pick_best(&mut best, prio, act);
            }
            if let Some((prio, act)) = self.match_geoip(dst_ip) {
                pick_best(&mut best, prio, act);
            }
        }

        best
    }

    /// Evaluate IP CIDR + GeoIP rules against a real IP (e.g., resolved lazily from a Fake-IP domain).
    pub fn match_resolved_ip(&self, ip: IpAddr) -> Option<(u32, &RuleAction)> {
        let mut best = self.match_ip_cidr(ip);
        if let Some((prio, act)) = self.match_geoip(ip) {
            pick_best(&mut best, prio, act);
        }
        best
    }

    pub fn match_geoip(&self, ip: IpAddr) -> Option<(u32, &RuleAction)> {
        let table = self.geoip_table.as_ref()?;
        let cc = table.lookup(ip)?;
        let (prio, act) = self.geoip_rules.get(&cc)?;
        Some((*prio, act))
    }

    fn match_ip_cidr(&self, ip: IpAddr) -> Option<(u32, &RuleAction)> {
        let mut best: Option<(u32, &RuleAction)> = None;
        match ip {
            IpAddr::V4(v4) => {
                let val = u32::from(v4);
                let upper = self.v4_cidrs.partition_point(|e| e.start <= val);
                for entry in &self.v4_cidrs[..upper] {
                    if val <= entry.end {
                        pick_best(&mut best, entry.priority, &entry.action);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let val = u128::from(v6);
                let upper = self.v6_cidrs.partition_point(|e| e.start <= val);
                for entry in &self.v6_cidrs[..upper] {
                    if val <= entry.end {
                        pick_best(&mut best, entry.priority, &entry.action);
                    }
                }
            }
        }
        best
    }
}

fn pick_best<'a>(best: &mut Option<(u32, &'a RuleAction)>, prio: u32, act: &'a RuleAction) {
    if best.is_none_or(|(b_prio, _)| prio < b_prio) {
        *best = Some((prio, act));
    }
}

fn normalize_domain(d: &str) -> String {
    d.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn v4_cidr_bounds(net: Ipv4Addr, prefix: u8) -> (u32, u32) {
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    let start = u32::from(net) & mask;
    let end = start | !mask;
    (start, end)
}

fn v6_cidr_bounds(net: Ipv6Addr, prefix: u8) -> (u128, u128) {
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    let start = u128::from(net) & mask;
    let end = start | !mask;
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::geoip::V4GeoRange;

    #[test]
    fn test_rule_priority_domain_cidr_and_geoip() {
        let geoip = GeoIpTable::from_ranges(
            vec![
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(114, 114, 114, 0)),
                    end: u32::from(Ipv4Addr::new(114, 114, 114, 255)),
                    country: *b"CN",
                },
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(133, 1, 0, 0)),
                    end: u32::from(Ipv4Addr::new(133, 1, 255, 255)),
                    country: *b"JP",
                },
            ],
            vec![],
        );

        let rules = vec![
            RoutingRule {
                matcher: RuleMatcher::DomainExact("api.openai.com".into()),
                action: RuleAction::Proxy("us-chain".into()),
            },
            RoutingRule {
                matcher: RuleMatcher::DomainSuffix("cn".into()),
                action: RuleAction::Direct,
            },
            RoutingRule {
                matcher: RuleMatcher::GeoIp(*b"CN"),
                action: RuleAction::Direct,
            },
            RoutingRule {
                matcher: RuleMatcher::GeoIp(*b"JP"),
                action: RuleAction::Direct,
            },
            RoutingRule {
                matcher: RuleMatcher::IpCidr("203.0.113.0/24".parse().unwrap()),
                action: RuleAction::Reject,
            },
        ];

        let compiled = CompiledRuleSet::compile(rules, Some(geoip));

        assert_eq!(
            compiled.match_fast("198.18.0.10".parse().unwrap(), Some("api.openai.com")),
            Some((0, &RuleAction::Proxy("us-chain".into())))
        );
        assert_eq!(
            compiled.match_fast("198.18.0.11".parse().unwrap(), Some("www.baidu.cn")),
            Some((1, &RuleAction::Direct))
        );
        assert_eq!(
            compiled.match_fast("114.114.114.114".parse().unwrap(), None),
            Some((2, &RuleAction::Direct))
        );
        assert_eq!(
            compiled.match_resolved_ip("133.1.2.3".parse().unwrap()),
            Some((3, &RuleAction::Direct))
        );
        assert_eq!(
            compiled.match_fast("203.0.113.5".parse().unwrap(), None),
            Some((4, &RuleAction::Reject))
        );
        assert_eq!(
            compiled.match_fast("1.1.1.1".parse().unwrap(), Some("example.com")),
            None
        );
    }
}
