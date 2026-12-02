use crate::config::TailscaleConfig;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, TargetAddr};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tailscale::{Config as TsConfig, Device};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

pub struct TailscaleOutbound {
    config: TailscaleConfig,
    device: Mutex<Option<Arc<Device>>>,
    lock_sign_command: std::sync::Mutex<Option<String>>,
}

impl TailscaleOutbound {
    pub fn new(name: impl Into<String>) -> Self {
        Self::from_config(TailscaleConfig {
            name: name.into(),
            auth_key: None,
            state_dir: std::env::temp_dir().join("kaisen-tailscale"),
            hostname: Some("kaisen".to_string()),
            ephemeral: true,
        })
    }

    pub fn from_config(config: TailscaleConfig) -> Self {
        Self {
            config,
            device: Mutex::new(None),
            lock_sign_command: std::sync::Mutex::new(None),
        }
    }

    /// Returns `Some("tailscale lock sign nodekey:...")` when Tailnet Lock is detected
    /// on the tailnet and this device has not yet been signed.
    pub fn tailnet_lock_command(&self) -> Option<String> {
        self.lock_sign_command.lock().ok().and_then(|g| g.clone())
    }

    async fn refresh_lock_status(&self, dev: &Device, peer_ip: Option<IpAddr>) {
        let Ok(Ok(self_node)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), dev.self_node()).await
        else {
            return;
        };

        if self_node.tailnet_lock_key_signature.is_some() {
            if let Ok(mut g) = self.lock_sign_command.lock() {
                *g = None;
            }
            return;
        }

        // Confirm Tailnet Lock is actually enabled on this tailnet by checking whether
        // the target peer (or any peer with a default route) carries a key signature.
        let mut peer_signed = false;
        if let Some(ip) = peer_ip {
            if let Ok(Ok(Some(peer))) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                dev.peer_by_tailnet_ip(ip),
            )
            .await
            {
                peer_signed = peer.tailnet_lock_key_signature.is_some();
            }
        }
        if peer_signed {
            let cmd = format!("tailscale lock sign {}", self_node.node_key);
            if let Ok(mut g) = self.lock_sign_command.lock() {
                if g.as_deref() != Some(cmd.as_str()) {
                    warn!("Tailnet Lock is enabled and this device is unsigned; run: {cmd}");
                    *g = Some(cmd);
                }
            }
        }
    }

    pub async fn device(&self) -> io::Result<Arc<Device>> {
        let mut guard = self.device.lock().await;
        if let Some(dev) = guard.as_ref() {
            return Ok(Arc::clone(dev));
        }

        let key_file = self.config.state_dir.join("tsrs_keys.json");
        let mut ts_cfg = TsConfig::default_with_key_file(&key_file)
            .await
            .map_err(|e| io::Error::other(format!("tailscale key file error: {e}")))?;
        ts_cfg.client_name = Some("kaisen".to_string());
        ts_cfg.requested_hostname = self.config.hostname.clone();
        ts_cfg.ephemeral = self.config.ephemeral;

        info!(
            key_file = %key_file.display(),
            hostname = ?ts_cfg.requested_hostname,
            "initializing tailscale-rs device"
        );
        let dev = Device::new(&ts_cfg, self.config.auth_key.clone())
            .await
            .map_err(|e| io::Error::other(format!("tailscale Device::new failed: {e}")))?;

        match tokio::time::timeout(std::time::Duration::from_secs(15), dev.is_authorized()).await {
            Ok(Ok(tailscale::AuthState::Authorized)) => {
                if let Ok(Ok(ip)) =
                    tokio::time::timeout(std::time::Duration::from_secs(10), dev.ipv4_addr()).await
                {
                    info!(tailnet_ip = %ip, "tailscale-rs connected to tailnet");
                }
                if let Ok(Ok(self_node)) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), dev.self_node()).await
                {
                    if self_node.tailnet_lock_key_signature.is_none() {
                        warn!(
                            node_key = %self_node.node_key,
                            "if Tailnet Lock is enabled, sign this device: tailscale lock sign {}",
                            self_node.node_key
                        );
                    }
                }
            }
            Ok(Ok(tailscale::AuthState::NotAuthorized(url))) => {
                let _ = dev.shutdown(Some(std::time::Duration::from_secs(1))).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("tailscale node not authorized; login URL: {url}"),
                ));
            }
            Ok(Err(e)) => {
                let _ = dev.shutdown(Some(std::time::Duration::from_secs(1))).await;
                return Err(io::Error::other(format!(
                    "tailscale auth check failed: {e}"
                )));
            }
            Err(_) => {
                let _ = dev.shutdown(Some(std::time::Duration::from_secs(1))).await;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for tailscale control server authorization",
                ));
            }
        }

        let dev = Arc::new(dev);
        *guard = Some(Arc::clone(&dev));
        Ok(dev)
    }

    async fn resolve_target(&self, dev: &Device, target: &TargetAddr) -> io::Result<SocketAddr> {
        match target {
            TargetAddr::Ip(addr) => Ok(*addr),
            TargetAddr::Domain(host, port) => {
                let trimmed = host.trim_end_matches('.');
                let candidates: Vec<&str> = match trimmed.split_once('.') {
                    Some((short, _)) => vec![trimmed, short],
                    None => vec![trimmed],
                };
                for name in candidates {
                    if let Ok(Some(node)) = dev.peer_by_name(name).await {
                        if let Some(ip) = pick_node_ip(&node) {
                            debug!(%host, resolved = %ip, "resolved tailnet peer via tailscale-rs");
                            return Ok(SocketAddr::new(ip, *port));
                        }
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("tailnet peer '{host}' not found"),
                ))
            }
        }
    }
}

fn pick_node_ip(node: &tailscale::NodeInfo) -> Option<IpAddr> {
    Some(IpAddr::V4(node.tailnet_address.ipv4.addr()))
}

#[async_trait]
impl Outbound for TailscaleOutbound {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn dial_tcp(&self, target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        let dev = self.device().await?;
        let remote = self.resolve_target(&dev, &target).await?;
        self.refresh_lock_status(&dev, Some(remote.ip())).await;
        debug!(%target, %remote, "dialing TCP over tailscale-rs");
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(15), dev.tcp_connect(remote))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("tailscale tcp_connect({remote}) timed out after 15s"),
                    )
                })?
                .map_err(|e| {
                    io::Error::other(format!("tailscale tcp_connect({remote}) failed: {e}"))
                })?;
        Ok(Box::new(stream))
    }

    async fn shutdown(&self) {
        let dev = self.device.lock().await.take();
        if let Some(dev) = dev {
            if let Ok(owned) = Arc::try_unwrap(dev) {
                let _ = owned
                    .shutdown(Some(std::time::Duration::from_secs(2)))
                    .await;
            }
        }
    }
}
