use crate::dotenv::parse_target;
use kaisen_ffi::{validate_proxy, ProxyProfile, ProxyProtocol};
use kaisen_proxy::{DohClient, H2ProxyConfig, H2ProxyOutbound, H3ProxyOutbound};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use kaisen_vpn_core::rules::{decode_first_a_record, encode_dns_a_query, DnsTransport};
use std::env;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn run_doh(
    url: String,
    domain: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    kaisen_proxy::ensure_crypto_provider();
    let domain = domain.unwrap_or_else(|| "example.com".to_string());
    let doh = DohClient::new(&url, None)?;
    let t0 = Instant::now();
    let query = encode_dns_a_query(0x4b53, &domain);
    let resp = doh.query(&query).await?;
    let ip = decode_first_a_record(&resp)
        .ok_or_else(|| format!("no A record returned for '{domain}'"))?;
    println!("DoH {url} -> {domain} = {ip} in {:?}", t0.elapsed());
    Ok(())
}

pub async fn run_validate(force_h3: bool) -> Result<(), Box<dyn std::error::Error>> {
    let host = env::var("KAISEN_PROXY_HOST")
        .map_err(|_| "KAISEN_PROXY_HOST is required (set in .env or shell)")?;
    let port: u16 = env::var("KAISEN_PROXY_PORT")
        .or_else(|_| env::var("KAISEN_PORT"))
        .unwrap_or_else(|_| "443".to_string())
        .parse()?;
    let use_h3 = force_h3
        || matches!(
            env::var("KAISEN_PROXY_H3").ok().as_deref(),
            Some("1" | "true" | "yes")
        )
        || matches!(
            env::var("KAISEN_PROXY_PROTOCOL")
                .ok()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("h3" | "http3" | "quic")
        );

    let profile = ProxyProfile {
        name: "cli-validate".to_string(),
        host: host.clone(),
        port,
        protocol: if use_h3 {
            ProxyProtocol::Http3
        } else {
            ProxyProtocol::Http2
        },
        sni: env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty()),
        username: env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty()),
        password: env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty()),
        dialer_proxy: None,
        doh_url: env::var("KAISEN_DOH_URL").ok().filter(|s| !s.is_empty()),
    };

    println!(
        "Validating {host}:{port} via FFI (requested {:?})...",
        profile.protocol
    );
    let result = tokio::task::spawn_blocking(move || validate_proxy(profile, vec![])).await?;
    println!(
        "ok={} resolved={:?} latency={}ms message={}",
        result.ok, result.resolved_protocol, result.latency_ms, result.message
    );
    if !result.ok {
        return Err(result.message.into());
    }
    Ok(())
}

pub async fn run(
    target_arg: Option<String>,
    force_h3: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    kaisen_proxy::ensure_crypto_provider();

    let host = env::var("KAISEN_PROXY_HOST")
        .map_err(|_| "KAISEN_PROXY_HOST is required (set in .env or shell)")?;
    let port: u16 = env::var("KAISEN_PROXY_PORT")
        .or_else(|_| env::var("KAISEN_PORT"))
        .unwrap_or_else(|_| "443".to_string())
        .parse()?;
    let use_h3 = force_h3
        || matches!(
            env::var("KAISEN_PROXY_H3").ok().as_deref(),
            Some("1" | "true" | "yes")
        )
        || matches!(
            env::var("KAISEN_PROXY_PROTOCOL")
                .ok()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("h3" | "http3" | "quic")
        );
    let sni = env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty());
    let user = env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty());
    let pass = env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty());

    let target_str = target_arg
        .or_else(|| env::var("KAISEN_TARGET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "ifconfig.me:80".to_string());
    let target = parse_target(&target_str)?;

    let mut cfg = H2ProxyConfig::new("probe", host, port);
    cfg.sni = sni;
    if let Some(u) = user {
        cfg = cfg.with_basic_auth(u, pass.unwrap_or_default());
    }

    let proto_label = if use_h3 { "H3 (QUIC)" } else { "H2" };
    let outbound: Box<dyn Outbound> = if use_h3 {
        Box::new(H3ProxyOutbound::new(cfg, None)?)
    } else {
        Box::new(H2ProxyOutbound::new(cfg, None)?)
    };

    println!("Dialing {target} via {proto_label} proxy (port {port})...");
    let t0 = Instant::now();
    let mut stream = outbound.dial_tcp(target.clone()).await?;
    println!("CONNECT 200 OK in {:?}", t0.elapsed());

    if target.port() == 80 {
        let host_header = match &target {
            TargetAddr::Domain(h, _) => h.clone(),
            TargetAddr::Ip(addr) => addr.ip().to_string(),
        };
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: kaisen-cli/0.1\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.shutdown().await?;

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        let text = String::from_utf8_lossy(&resp);
        println!("--- Response ({} bytes) ---\n{}", resp.len(), text.trim());
    } else {
        let mut buf = [0u8; 512];
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                println!(
                    "--- Banner ({n} bytes) ---\n{}",
                    String::from_utf8_lossy(&buf[..n]).trim()
                );
            }
            Ok(Ok(_)) => println!("Connection opened and closed cleanly (EOF)."),
            Ok(Err(e)) => println!("Read error after CONNECT: {e}"),
            Err(_) => println!("TCP tunnel established (no immediate server banner within 3s)."),
        }
    }

    Ok(())
}
