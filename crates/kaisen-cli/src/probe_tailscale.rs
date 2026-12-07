use crate::dotenv::parse_target;
use crate::env_config::var;
use kaisen_tailscale_outbound::{TailscaleConfig, TailscaleOutbound};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use std::env;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub async fn run(target_arg: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    kaisen_proxy::ensure_crypto_provider();

    let auth_key = var("TS_AUTH_KEY");
    let has_auth_key = auth_key.is_some();
    let state_dir = env::var("TS_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir().join("kaisen-ts-probe"));
    let target_str = target_arg.unwrap_or_else(|| "peer.ts.net:22".to_string());
    let target = parse_target(&target_str)?;

    let mut cfg = TailscaleConfig::new(state_dir, auth_key);
    cfg.hostname = Some("kaisen-cli".to_string());
    cfg.ephemeral = false;

    let outbound = TailscaleOutbound::from_config(cfg);

    println!(
        "1/3 Initializing tailscale-rs device (auth_key present: {})...",
        has_auth_key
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

    if let Some(cmd) = outbound.tailnet_lock_command() {
        println!("WARNING: Tailnet Lock requires signing this node:\n  {cmd}");
    }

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
