use kaisen_proxy_h2::{H2ProxyConfig, H2ProxyOutbound};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn load_dotenv() {
    let Ok(content) = fs::read_to_string(".env") else {
        return;
    };
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() && !val.is_empty() && env::var_os(key).is_none() {
                // SAFETY: called once at startup before spawning worker threads.
                unsafe { env::set_var(key, val) };
            }
        }
    }
}

fn parse_target(s: &str) -> Result<TargetAddr, String> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(addr));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid target '{s}', expected host:port"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port in '{s}': {e}"))?;
    Ok(TargetAddr::Domain(host.to_string(), port))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    load_dotenv();

    let host = env::var("KAISEN_PROXY_HOST")
        .map_err(|_| "KAISEN_PROXY_HOST is required (set in .env or shell)")?;
    let port: u16 = env::var("KAISEN_PROXY_PORT")
        .or_else(|_| env::var("KAISEN_PORT"))
        .unwrap_or_else(|_| "443".to_string())
        .parse()?;
    let sni = env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty());
    let user = env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty());
    let pass = env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty());

    let target_str = env::args()
        .nth(1)
        .or_else(|| env::var("KAISEN_TARGET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "ifconfig.me:80".to_string());
    let target = parse_target(&target_str)?;

    let mut cfg = H2ProxyConfig::new("probe", host, port);
    cfg.sni = sni;
    if let Some(u) = user {
        cfg = cfg.with_basic_auth(u, pass.unwrap_or_default());
    }

    let outbound = H2ProxyOutbound::new(cfg, None)?;

    println!("Dialing {target} via H2 proxy (port {port})...");
    let t0 = Instant::now();
    let mut stream = outbound.dial_tcp(target.clone()).await?;
    println!("CONNECT 200 OK in {:?}", t0.elapsed());

    if target.port() == 80 {
        let host_header = match &target {
            TargetAddr::Domain(h, _) => h.clone(),
            TargetAddr::Ip(addr) => addr.ip().to_string(),
        };
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: kaisen-probe/0.1\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.shutdown().await?;

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        let text = String::from_utf8_lossy(&resp);
        println!("--- Response ({} bytes) ---\n{}", resp.len(), text.trim());
    } else {
        // For non-HTTP targets (e.g. SSH :22 or Tailnet services), read initial server banner if any.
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
