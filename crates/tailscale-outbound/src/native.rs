use crate::config::TailscaleConfig;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, TargetAddr};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tailscale::{Config as TsConfig, Device};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const INIT_FAILURE_BACKOFF: std::time::Duration = std::time::Duration::from_secs(15);

pub struct TailscaleOutbound {
    config: TailscaleConfig,
    transport_dialer: Option<Arc<dyn Outbound>>,
    device: Mutex<Option<Arc<Device>>>,
    lock_sign_command: std::sync::Mutex<Option<String>>,
    last_init_failure: std::sync::Mutex<Option<(std::time::Instant, String)>>,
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
            transport_dialer: None,
            device: Mutex::new(None),
            lock_sign_command: std::sync::Mutex::new(None),
            last_init_failure: std::sync::Mutex::new(None),
        }
    }

    /// Route Tailscale controlplane and DERP TCP connections through an upstream
    /// [`Outbound`] (for example, an `H2ProxyOutbound` when DERP is blocked, or a
    /// `SocketProtector`-wrapped `DirectOutbound` on Android).
    pub fn with_transport_dialer(mut self, dialer: Option<Arc<dyn Outbound>>) -> Self {
        self.transport_dialer = dialer;
        self
    }

    fn install_transport_dialers(&self) {
        if let Some(ref outbound) = self.transport_dialer {
            info!(
                dialer = outbound.name(),
                "routing tailscale-rs controlplane and DERP through custom outbound"
            );
            let ctrl_out = Arc::clone(outbound);
            ts_control::set_custom_tcp_dialer(Some(Arc::new(move |host, port| {
                let out = Arc::clone(&ctrl_out);
                Box::pin(async move {
                    Ok(Box::new(dial_via_outbound(&out, host, port).await?)
                        as Box<dyn ts_control::AsyncStream>)
                })
            })));

            let derp_out = Arc::clone(outbound);
            ts_derp::dial::set_custom_tcp_dialer(Some(Arc::new(move |host, port| {
                let out = Arc::clone(&derp_out);
                Box::pin(async move {
                    Ok(Box::new(dial_via_outbound(&out, host, port).await?)
                        as Box<dyn ts_derp::dial::AsyncStream>)
                })
            })));
        } else {
            ts_control::set_custom_tcp_dialer(None);
            ts_derp::dial::set_custom_tcp_dialer(None);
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

        if let Ok(fail_guard) = self.last_init_failure.lock() {
            if let Some((at, ref msg)) = *fail_guard {
                if at.elapsed() < INIT_FAILURE_BACKOFF {
                    return Err(io::Error::other(format!(
                        "tailscale init cooling down after recent failure: {msg}"
                    )));
                }
            }
        }

        match self.init_device().await {
            Ok(dev) => {
                *guard = Some(Arc::clone(&dev));
                Ok(dev)
            }
            Err(err) => {
                if let Ok(mut fail_guard) = self.last_init_failure.lock() {
                    *fail_guard = Some((std::time::Instant::now(), err.to_string()));
                }
                Err(err)
            }
        }
    }

    async fn init_device(&self) -> io::Result<Arc<Device>> {
        let key_file = self.config.state_dir.join("tsrs_keys.json");
        let mut ts_cfg = TsConfig::default_with_key_file(&key_file)
            .await
            .map_err(|e| io::Error::other(format!("tailscale key file error: {e}")))?;
        ts_cfg.client_name = Some("kaisen".to_string());
        ts_cfg.requested_hostname = self.config.hostname.clone();
        ts_cfg.ephemeral = self.config.ephemeral;

        self.install_transport_dialers();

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

        Ok(Arc::new(dev))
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

async fn dial_via_outbound(
    outbound: &Arc<dyn Outbound>,
    host: String,
    port: u16,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    let target = match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host, port),
    };
    outbound.dial_tcp(target).await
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

    fn on_network_changed(&self) {
        if let Ok(mut fail_guard) = self.last_init_failure.lock() {
            *fail_guard = None;
        }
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
        ts_control::set_custom_tcp_dialer(None);
        ts_derp::dial::set_custom_tcp_dialer(None);
    }
}
