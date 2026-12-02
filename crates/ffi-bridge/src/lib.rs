mod engine;
mod log_buffer;
mod types;

pub use engine::KaisenEngine;
pub use types::{
    KaisenConfig, KaisenError, PortForward, ProxyProfile, RoutingRuleConfig, RuleActionKind,
    RuleKind, SocketProtector, TunnelStats,
};

#[uniffi::export]
pub fn get_recent_logs() -> Vec<String> {
    log_buffer::recent_logs()
}

#[uniffi::export]
pub fn clear_recent_logs() {
    log_buffer::clear_logs();
}

uniffi::setup_scaffolding!();
