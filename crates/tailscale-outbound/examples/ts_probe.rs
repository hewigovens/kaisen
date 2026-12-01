use kaisen_tailscale_outbound::{TailscaleConfig, TailscaleOutbound};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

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
                // SAFETY: called once at startup before spawning threads.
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    load_dotenv();

    let auth_key = env::var("TS_AUTH_KEY").ok().filter(|s| !s.is_empty());
    let state_dir = env::var("TS_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir().join("kaisen-ts-probe"));
    let target_str = env::args()
        .nth(1)
        .unwrap_or_else(|| "peer.ts.net:22".to_string());
    let target = parse_target(&target_str)?;

    let mut cfg = TailscaleConfig::new(state_dir, auth_key);
    cfg.hostname = Some("kaisen-probe".to_string());
    cfg.ephemeral = false;

    let outbound = TailscaleOutbound::from_config(cfg);

    println!(
        "1/3 Initializing tailscale-rs device (auth_key present: {})...",
        env::var("TS_AUTH_KEY").is_ok()
    );
    let t0 = Instant::now();
    let dev = outbound.device().await?;
    let my_ip = dev.ipv4_addr().await?;
    let self_node = dev.self_node().await?;
    println!(
        "2/3 Connected to Tailnet as {my_ip} (hostname={}, tags={:?}) in {:?}",
        self_node.hostname,
        self_node.tags,
        t0.elapsed()
    );
    if let TargetAddr::Domain(ref host, _) = target {
        let short = host.split('.').next().unwrap_or(host);
        if let Ok(Some(peer)) = dev.peer_by_name(short).await {
            println!(
                "    Peer lookup '{short}': ipv4={}, status={:?}, tags={:?}",
                peer.tailnet_address.ipv4.addr(),
                peer.status,
                peer.tags
            );
        }
    }

    println!("3/3 Dialing {target} via tailscale-rs...");
    let t1 = Instant::now();
    let mut stream =
        tokio::time::timeout(Duration::from_secs(20), outbound.dial_tcp(target.clone())).await??;
    println!("Connected to {target} in {:?}", t1.elapsed());

    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            println!(
                "--- Banner ({n} bytes) ---\n{}",
                String::from_utf8_lossy(&buf[..n]).trim()
            );
        }
        Ok(Ok(_)) => println!("Connected and closed cleanly (EOF)."),
        Ok(Err(e)) => println!("Read error: {e}"),
        Err(_) => println!("TCP stream open (no immediate banner within 5s)."),
    }

    Ok(())
}
