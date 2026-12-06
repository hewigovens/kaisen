use crate::log_buffer;
use crate::types::{
    KaisenError, ProxyProfile, ProxyValidationResult, RoutingRuleConfig, RuleActionKind, RuleKind,
};
use kaisen_proxy::{
    AutoProxyOutbound, DohClient, H2ProxyConfig, H2ProxyOutbound, H3ProxyOutbound, ProxyProtocol,
};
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
        ProxyProtocol::Auto => {
            if dialer.is_some() {
                return Err(KaisenError::InvalidConfig {
                    reason: format!(
                        "Auto (H3 -> H2) proxy '{}' cannot chain through another dialer_proxy",
                        profile.name
                    ),
                });
            }
            let outbound =
                AutoProxyOutbound::new(cfg, protector).map_err(|e| KaisenError::InvalidConfig {
                    reason: format!("failed to initialize Auto proxy '{}': {e}", profile.name),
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

const H2_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);
const H3_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

struct ProbeOutcome {
    resolved_protocol: ProxyProtocol,
    latency_ms: u32,
    fell_back: bool,
    doh_ok: bool,
}

fn elapsed_ms(start: std::time::Instant) -> u32 {
    start.elapsed().as_millis().min(u32::MAX as u128) as u32
}

async fn probe_connect(
    outbound: &dyn Outbound,
    target: TargetAddr,
    timeout: std::time::Duration,
) -> Result<u32, String> {
    let start = std::time::Instant::now();
    match tokio::time::timeout(timeout, outbound.dial_tcp(target)).await {
        Ok(Ok(_stream)) => Ok(elapsed_ms(start)),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("Timed out after {}s", timeout.as_secs())),
    }
}

async fn probe_doh(url: &str) -> Result<(), String> {
    let doh = DohClient::new(url, None).map_err(|e| format!("DoH config error: {e}"))?;
    let query = encode_dns_a_query(0x4b53, "example.com");
    let resp = doh
        .query(&query)
        .await
        .map_err(|e| format!("Proxy OK, but DoH failed: {e}"))?;
    if decode_first_a_record(&resp).is_none() {
        return Err("Proxy OK, but DoH returned no A record".to_string());
    }
    Ok(())
}

async fn probe_with_fallback(
    requested_protocol: ProxyProtocol,
    primary: Arc<dyn Outbound>,
    fallback_h2: Option<Arc<dyn Outbound>>,
    doh_url: Option<String>,
    target: TargetAddr,
) -> Result<ProbeOutcome, (u32, String)> {
    let total_start = std::time::Instant::now();
    let primary_timeout = if matches!(
        requested_protocol,
        ProxyProtocol::Http3 | ProxyProtocol::Auto
    ) {
        H3_PROBE_TIMEOUT
    } else {
        H2_PROBE_TIMEOUT
    };

    let (resolved_protocol, latency_ms, fell_back) =
        match probe_connect(primary.as_ref(), target.clone(), primary_timeout).await {
            Ok(ms) => (requested_protocol, ms, false),
            Err(primary_err) => {
                let Some(h2) = fallback_h2 else {
                    return Err((elapsed_ms(total_start), primary_err));
                };
                match probe_connect(h2.as_ref(), target, H2_PROBE_TIMEOUT).await {
                    Ok(ms) => {
                        let resolved = if requested_protocol == ProxyProtocol::Auto {
                            ProxyProtocol::Auto
                        } else {
                            ProxyProtocol::Http2
                        };
                        (resolved, ms, true)
                    }
                    Err(h2_err) => {
                        return Err((
                            elapsed_ms(total_start),
                            format!(
                                "HTTP/3 failed ({primary_err}); HTTP/2 fallback failed ({h2_err})"
                            ),
                        ));
                    }
                }
            }
        };

    let doh_ok = match doh_url.as_deref() {
        Some(url) => {
            probe_doh(url).await.map_err(|e| (latency_ms, e))?;
            true
        }
        None => false,
    };

    Ok(ProbeOutcome {
        resolved_protocol,
        latency_ms,
        fell_back,
        doh_ok,
    })
}

fn format_validation_message(outcome: &ProbeOutcome) -> String {
    let base = if outcome.fell_back {
        if outcome.resolved_protocol == ProxyProtocol::Auto {
            format!(
                "HTTP/3 unavailable; using HTTP/2 (Auto, {} ms)",
                outcome.latency_ms
            )
        } else {
            format!(
                "HTTP/3 unavailable; fell back to HTTP/2 ({} ms)",
                outcome.latency_ms
            )
        }
    } else {
        let proto = match outcome.resolved_protocol {
            ProxyProtocol::Http2 => "HTTP/2",
            ProxyProtocol::Http3 => "HTTP/3",
            ProxyProtocol::Auto => "HTTP/3 (Auto)",
        };
        format!("Connected via {proto} ({} ms)", outcome.latency_ms)
    };
    if outcome.doh_ok {
        format!("{base} · DoH OK")
    } else {
        base
    }
}

/// Validate an HTTP/2 or HTTP/3 proxy profile (including any `dialer_proxy` chain in `all_profiles`)
/// by performing a live TLS/QUIC + `CONNECT` probe. When validating an `Http3` profile against a
/// server that does not support QUIC, automatically falls back to probing `Http2` and reports
/// `resolved_protocol = ProxyProtocol::Http2`.
pub fn validate_proxy_profile(
    mut profile: ProxyProfile,
    all_profiles: Vec<ProxyProfile>,
) -> ProxyValidationResult {
    log_buffer::init_logging();
    kaisen_proxy::ensure_crypto_provider();

    let requested_protocol = profile.protocol;
    let fail = |latency_ms, message| ProxyValidationResult {
        ok: false,
        latency_ms,
        message,
        resolved_protocol: requested_protocol,
    };

    if profile.name.trim().is_empty() {
        profile.name = profile.host.trim().to_string();
    }
    let target_name = profile.name.trim().to_string();
    if profile.host.trim().is_empty() || profile.port == 0 {
        return fail(0, "Invalid host or port".to_string());
    }

    let doh_url = profile
        .doh_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let fallback_h2 = if matches!(
        requested_protocol,
        ProxyProtocol::Http3 | ProxyProtocol::Auto
    ) {
        let mut h2_profile = profile.clone();
        h2_profile.protocol = ProxyProtocol::Http2;
        build_proxy_outbound(&h2_profile, None, None).ok()
    } else {
        None
    };

    // For Auto validation, probe H3 directly as primary so we know whether H3 or H2 answered.
    if requested_protocol == ProxyProtocol::Auto {
        profile.protocol = ProxyProtocol::Http3;
    }

    let mut profiles: Vec<ProxyProfile> = all_profiles
        .into_iter()
        .filter(|p| p.name.trim() != target_name && !p.host.trim().is_empty())
        .collect();
    profiles.push(profile);

    let proxy_map = match build_proxy_map(&profiles, None) {
        Ok(m) => m,
        Err(e) => return fail(0, e.to_string()),
    };

    let Some(outbound) = proxy_map.get(&target_name).cloned() else {
        return fail(0, "Failed to build proxy profile".to_string());
    };

    let rt = match RuntimeBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return fail(0, format!("Runtime error: {e}")),
    };

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    match rt.block_on(probe_with_fallback(
        requested_protocol,
        outbound,
        fallback_h2,
        doh_url,
        target,
    )) {
        Ok(outcome) => ProxyValidationResult {
            ok: true,
            latency_ms: outcome.latency_ms,
            message: format_validation_message(&outcome),
            resolved_protocol: outcome.resolved_protocol,
        },
        Err((latency_ms, msg)) => fail(latency_ms, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use kaisen_vpn_core::outbound::AsyncReadWrite;
    use std::io;

    struct StubOutbound {
        fail_msg: Option<&'static str>,
    }

    #[async_trait]
    impl Outbound for StubOutbound {
        fn name(&self) -> &str {
            "stub"
        }

        async fn dial_tcp(&self, _target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
            if let Some(msg) = self.fail_msg {
                return Err(io::Error::other(msg));
            }
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn test_probe_with_fallback_h3_to_h2() {
        let h3_fail: Arc<dyn Outbound> = Arc::new(StubOutbound {
            fail_msg: Some("QUIC handshake timed out"),
        });
        let h2_ok: Arc<dyn Outbound> = Arc::new(StubOutbound { fail_msg: None });

        let outcome = probe_with_fallback(
            ProxyProtocol::Http3,
            h3_fail,
            Some(h2_ok),
            None,
            TargetAddr::Domain("example.com".to_string(), 443),
        )
        .await
        .expect("should fall back to HTTP/2");

        assert_eq!(outcome.resolved_protocol, ProxyProtocol::Http2);
        assert!(outcome.fell_back);
        assert!(format_validation_message(&outcome)
            .starts_with("HTTP/3 unavailable; fell back to HTTP/2"));
    }

    #[tokio::test]
    async fn test_probe_with_fallback_both_fail_reports_both_errors() {
        let h3_fail: Arc<dyn Outbound> = Arc::new(StubOutbound {
            fail_msg: Some("QUIC refused"),
        });
        let h2_fail: Arc<dyn Outbound> = Arc::new(StubOutbound {
            fail_msg: Some("TLS rejected"),
        });

        let (_, err) = probe_with_fallback(
            ProxyProtocol::Http3,
            h3_fail,
            Some(h2_fail),
            None,
            TargetAddr::Domain("example.com".to_string(), 443),
        )
        .await
        .err()
        .expect("expected combined failure");

        assert!(err.contains("QUIC refused"));
        assert!(err.contains("TLS rejected"));
    }
}
