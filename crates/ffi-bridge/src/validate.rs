use crate::builder::{build_proxy_map, build_proxy_outbound};
use crate::log_buffer;
use crate::types::{non_blank, ProxyProfile, ProxyValidationResult};
use kaisen_proxy::DohClient;
use kaisen_settings::ProxyProtocol;
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use kaisen_vpn_core::rules::{decode_first_a_record, encode_dns_a_query, DnsTransport};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Builder as RuntimeBuilder;

const H2_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const H3_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

struct ProbeOutcome {
    resolved_protocol: ProxyProtocol,
    latency_ms: u32,
    fell_back: bool,
    doh_ok: bool,
}

/// A failed probe: the time spent and the message to show.
type ProbeFailure = (u32, String);

fn prefers_h3(protocol: ProxyProtocol) -> bool {
    matches!(protocol, ProxyProtocol::Http3 | ProxyProtocol::Auto)
}

fn elapsed_ms(start: Instant) -> u32 {
    start.elapsed().as_millis().min(u32::MAX as u128) as u32
}

async fn probe_connect(
    outbound: &dyn Outbound,
    target: TargetAddr,
    timeout: Duration,
) -> Result<u32, String> {
    let start = Instant::now();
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

/// Probes `primary`, then `fallback_h2` if that fails. Returns the protocol that answered, its
/// latency, and whether the fallback was needed.
async fn probe_transport(
    requested_protocol: ProxyProtocol,
    primary: &dyn Outbound,
    fallback_h2: Option<&dyn Outbound>,
    target: TargetAddr,
) -> Result<(ProxyProtocol, u32, bool), ProbeFailure> {
    let start = Instant::now();
    let primary_timeout = if prefers_h3(requested_protocol) {
        H3_PROBE_TIMEOUT
    } else {
        H2_PROBE_TIMEOUT
    };
    let primary_err = match probe_connect(primary, target.clone(), primary_timeout).await {
        Ok(latency_ms) => return Ok((requested_protocol, latency_ms, false)),
        Err(err) => err,
    };
    let Some(h2) = fallback_h2 else {
        return Err((elapsed_ms(start), primary_err));
    };
    match probe_connect(h2, target, H2_PROBE_TIMEOUT).await {
        // An Auto profile stays Auto: it keeps working over HTTP/2 until HTTP/3 is reachable.
        Ok(latency_ms) if requested_protocol == ProxyProtocol::Auto => {
            Ok((ProxyProtocol::Auto, latency_ms, true))
        }
        Ok(latency_ms) => Ok((ProxyProtocol::Http2, latency_ms, true)),
        Err(h2_err) => Err((
            elapsed_ms(start),
            format!("HTTP/3 failed ({primary_err}); HTTP/2 fallback failed ({h2_err})"),
        )),
    }
}

async fn probe_with_fallback(
    requested_protocol: ProxyProtocol,
    primary: Arc<dyn Outbound>,
    fallback_h2: Option<Arc<dyn Outbound>>,
    doh_url: Option<String>,
    target: TargetAddr,
) -> Result<ProbeOutcome, ProbeFailure> {
    let (resolved_protocol, latency_ms, fell_back) = probe_transport(
        requested_protocol,
        primary.as_ref(),
        fallback_h2.as_deref(),
        target,
    )
    .await?;

    if let Some(url) = doh_url.as_deref() {
        probe_doh(url).await.map_err(|e| (latency_ms, e))?;
    }

    Ok(ProbeOutcome {
        resolved_protocol,
        latency_ms,
        fell_back,
        doh_ok: doh_url.is_some(),
    })
}

fn format_validation_message(outcome: &ProbeOutcome) -> String {
    let latency_ms = outcome.latency_ms;
    let base = match (outcome.fell_back, outcome.resolved_protocol) {
        (true, ProxyProtocol::Auto) => {
            format!("HTTP/3 unavailable; using HTTP/2 (Auto, {latency_ms} ms)")
        }
        (true, _) => format!("HTTP/3 unavailable; fell back to HTTP/2 ({latency_ms} ms)"),
        (false, ProxyProtocol::Http2) => format!("Connected via HTTP/2 ({latency_ms} ms)"),
        (false, ProxyProtocol::Http3) => format!("Connected via HTTP/3 ({latency_ms} ms)"),
        (false, ProxyProtocol::Auto) => format!("Connected via HTTP/3 (Auto) ({latency_ms} ms)"),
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
#[uniffi::export]
pub fn validate_proxy(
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

    let doh_url = non_blank(profile.doh_url.as_deref()).map(ToString::to_string);

    let fallback_h2 = if prefers_h3(requested_protocol) {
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
