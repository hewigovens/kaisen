mod config;
#[cfg(feature = "native-tailscale")]
mod native;
#[cfg(not(feature = "native-tailscale"))]
mod stub;

pub use config::TailscaleConfig;
#[cfg(feature = "native-tailscale")]
pub use native::TailscaleOutbound;
#[cfg(not(feature = "native-tailscale"))]
pub use stub::TailscaleOutbound;
