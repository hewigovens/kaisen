use crate::log_buffer;
use crate::types::{
    KaisenError, ProxyProfile, ProxyValidationResult, RoutingRuleConfig, RuleActionKind, RuleKind,
};
use kaisen_proxy::{DohClient, H2ProxyConfig, H2ProxyOutbound, H3ProxyOutbound, ProxyProtocol};
use kaisen_vpn_core::outbound::{Outbound, SocketProtector as CoreSocketProtector, TargetAddr};
use kaisen_vpn_core::router::IpCidr;
use kaisen_vpn_core::rules::{
    decode_first_a_record, encode_dns_a_query, parse_country_code, CompiledRuleSet, DnsTransport,
    GeoIpTable, RoutingRule, RuleAction, RuleMatcher,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::runtime::Builder as RuntimeBuilder;
use tracing::warn;

fn build_proxy_outbound(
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
    cfg.doh_url = profile.doh_url.clone();

    match profile.protocol {
        ProxyProtocol::Http2 => {
            let outbound = H2ProxyOutbound::with_dialer(cfg, protector, dialer).map_err(|e| {
                KaisenError::InvalidConfig {
                    reason: format!("failed to initialize HTTP/2 proxy '{}': {e}", profile.name),
                }
            })?;
            Ok(Arc::new(outbound))
        }
        ProxyProtocol::Http3 => {
            if dialer.is_some() {
                return Err(KaisenError::InvalidConfig {
                    reason: format!(
                        "HTTP/3 (QUIC) proxy '{}' cannot chain through another dialer_proxy (QUIC uses UDP)",
                        profile.name
                    ),
                });
            }
            let outbound =
                H3ProxyOutbound::new(cfg, protector).map_err(|e| KaisenError::InvalidConfig {
                    reason: format!("failed to initialize HTTP/3 proxy '{}': {e}", profile.name),
                })?;
            Ok(Arc::new(outbound))
        }
    }
}

/// Build all named proxy profiles in topological dependency order (`dialer_proxy` first)
/// and reject cycles or unknown dialer references.
pub(crate) fn build_proxy_map(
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

        let outbound = build_proxy_outbound(profile, protector.clone(), dialer)?;
        built.insert(name.to_string(), outbound);
        state.insert(name, 2);
        Ok(())
    }

    for &name in by_name.keys() {
        visit(name, &by_name, &protector, &mut state, &mut built)?;
    }

    Ok(built)
}

pub(crate) fn compile_rules(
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

/// Validate an HTTP/2 or HTTP/3 proxy profile (including any `dialer_proxy` chain in `all_profiles`)
/// by performing a live TLS/QUIC + `CONNECT` probe with a 6-second timeout.
pub fn validate_proxy_profile(
    mut profile: ProxyProfile,
    all_profiles: Vec<ProxyProfile>,
) -> ProxyValidationResult {
    log_buffer::init_logging();
    kaisen_proxy::ensure_crypto_provider();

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

    let doh_url = profile
        .doh_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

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
        let connect_res = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            outbound.dial_tcp(probe_target),
        )
        .await;
        let _stream = match connect_res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("Timed out after 6s".to_string()),
        };

        if let Some(url) = doh_url {
            let doh = DohClient::new(&url, None).map_err(|e| format!("DoH config error: {e}"))?;
            let query = encode_dns_a_query(0x4b53, "example.com");
            let resp = doh
                .query(&query)
                .await
                .map_err(|e| format!("Proxy OK, but DoH failed: {e}"))?;
            if decode_first_a_record(&resp).is_none() {
                return Err("Proxy OK, but DoH returned no A record".to_string());
            }
            return Ok(true);
        }
        Ok(false)
    });
    let elapsed_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;

    match res {
        Ok(true) => ProxyValidationResult {
            ok: true,
            latency_ms: elapsed_ms,
            message: format!("Connected ({elapsed_ms} ms) · DoH OK"),
        },
        Ok(false) => ProxyValidationResult {
            ok: true,
            latency_ms: elapsed_ms,
            message: format!("Connected ({elapsed_ms} ms)"),
        },
        Err(msg) => ProxyValidationResult {
            ok: false,
            latency_ms: elapsed_ms,
            message: msg,
        },
    }
}
