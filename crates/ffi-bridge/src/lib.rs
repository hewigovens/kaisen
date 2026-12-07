mod builder;
mod engine;
mod log_buffer;
#[cfg(test)]
mod test_support;
mod types;
mod validate;

pub use engine::KaisenEngine;
pub use kaisen_proxy::ProxyProtocol;
pub use types::{
    ConnectionEvent, DnsQueryEvent, KaisenConfig, KaisenError, PortForward, ProxyProfile,
    ProxyValidationResult, RoutingRuleConfig, RuleActionKind, RuleKind, SocketProtector,
    TrafficDetails, TunnelStats,
};
pub use validate::validate_proxy;

#[uniffi::export]
pub fn get_recent_logs() -> Vec<String> {
    log_buffer::recent_logs()
}

#[uniffi::export]
pub fn clear_recent_logs() {
    log_buffer::clear_logs();
}

uniffi::setup_scaffolding!();
