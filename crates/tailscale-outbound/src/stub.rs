use crate::config::TailscaleConfig;
use async_trait::async_trait;
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, TargetAddr};
use std::io;
use std::sync::Arc;

pub struct TailscaleOutbound {
    name: String,
}

impl TailscaleOutbound {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    pub fn from_config(config: TailscaleConfig) -> Self {
        Self { name: config.name }
    }

    pub fn with_transport_dialer(self, _dialer: Option<Arc<dyn Outbound>>) -> Self {
        self
    }
}

#[async_trait]
impl Outbound for TailscaleOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn dial_tcp(&self, _target: TargetAddr) -> io::Result<Box<dyn AsyncReadWrite>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "build with `--features native-tailscale` to enable tailscale-rs outbound",
        ))
    }
}
