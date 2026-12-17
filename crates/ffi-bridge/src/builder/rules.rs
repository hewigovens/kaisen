use crate::types::{non_blank, KaisenError, RoutingRuleConfig};
use kaisen_settings::{RuleActionKind, RuleKind};
use kaisen_vpn_core::outbound::Outbound;
use kaisen_vpn_core::router::IpCidr;
use kaisen_vpn_core::rules::{
    parse_country_code, CompiledRuleSet, GeoIpTable, RoutingRule, RuleAction, RuleMatcher,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;

pub(super) fn compile_rules(
    rule_configs: &[RoutingRuleConfig],
    geoip_db_path: Option<&str>,
    named_proxies: &HashMap<String, Arc<dyn Outbound>>,
) -> Result<CompiledRuleSet, KaisenError> {
    if rule_configs.is_empty() {
        return Ok(CompiledRuleSet::default());
    }

    let rules = rule_configs
        .iter()
        .map(|config| {
            Ok(RoutingRule {
                matcher: matcher(config)?,
                action: action(config, named_proxies)?,
            })
        })
        .collect::<Result<Vec<_>, KaisenError>>()?;

    let geoip_table = load_geoip(geoip_db_path, &rules);
    Ok(CompiledRuleSet::compile(rules, geoip_table))
}

fn matcher(config: &RoutingRuleConfig) -> Result<RuleMatcher, KaisenError> {
    let value = config.value.trim();
    if value.is_empty() {
        return Err(KaisenError::invalid_config(
            "routing rule value cannot be empty",
        ));
    }
    Ok(match config.kind {
        RuleKind::DomainExact => RuleMatcher::DomainExact(value.to_string()),
        RuleKind::DomainSuffix => RuleMatcher::DomainSuffix(value.to_string()),
        RuleKind::IpCidr => {
            let cidr: IpCidr = value.parse().map_err(|e| {
                KaisenError::invalid_config(format!("invalid rule IP CIDR '{value}': {e}"))
            })?;
            RuleMatcher::IpCidr(cidr)
        }
        RuleKind::GeoIp => {
            let country = parse_country_code(value).map_err(|e| {
                KaisenError::invalid_config(format!("invalid GeoIP rule '{value}': {e}"))
            })?;
            RuleMatcher::GeoIp(country)
        }
    })
}

fn action(
    config: &RoutingRuleConfig,
    named_proxies: &HashMap<String, Arc<dyn Outbound>>,
) -> Result<RuleAction, KaisenError> {
    Ok(match config.action {
        RuleActionKind::Direct => RuleAction::Direct,
        RuleActionKind::Tailnet => RuleAction::Tailnet,
        RuleActionKind::Reject => RuleAction::Reject,
        RuleActionKind::Proxy => {
            // A blank target means the default proxy.
            let target = non_blank(config.target_proxy.as_deref()).unwrap_or_default();
            if !target.is_empty() && !named_proxies.contains_key(target) {
                return Err(KaisenError::invalid_config(format!(
                    "routing rule references unknown proxy '{target}'"
                )));
            }
            RuleAction::Proxy(target.to_string())
        }
    })
}

/// Loads only the countries the rules reference. A missing or unreadable database is not fatal:
/// GeoIP rules are skipped and the rest still apply.
fn load_geoip(geoip_db_path: Option<&str>, rules: &[RoutingRule]) -> Option<GeoIpTable> {
    let countries = CompiledRuleSet::referenced_countries(rules);
    if countries.is_empty() {
        return None;
    }
    let path = non_blank(geoip_db_path)?;
    match GeoIpTable::from_file(Path::new(path), Some(&countries)) {
        Ok(table) => Some(table),
        Err(err) => {
            warn!(
                path = %path,
                error = %err,
                "failed to load GeoIP database; GeoIP rules will be skipped"
            );
            None
        }
    }
}
