mod builder;
mod engine;
mod log_buffer;
mod types;

pub use builder::validate_proxy_profile;
pub use engine::KaisenEngine;
pub use kaisen_proxy::ProxyProtocol;
pub use types::{
    ConnectionEvent, DnsQueryEvent, KaisenConfig, KaisenError, PortForward, ProxyProfile,
    ProxyValidationResult, RoutingRuleConfig, RuleActionKind, RuleKind, SocketProtector,
    TrafficDetails, TunnelStats,
};

#[uniffi::export]
pub fn validate_proxy(
    profile: ProxyProfile,
    all_profiles: Vec<ProxyProfile>,
) -> ProxyValidationResult {
    validate_proxy_profile(profile, all_profiles)
}

#[uniffi::export]
pub fn get_recent_logs() -> Vec<String> {
    log_buffer::recent_logs()
}

#[uniffi::export]
pub fn clear_recent_logs() {
    log_buffer::clear_logs();
}

uniffi::setup_scaffolding!();
