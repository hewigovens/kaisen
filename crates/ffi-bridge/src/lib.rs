mod builder;
mod engine;
mod log_buffer;
mod settings;
#[cfg(test)]
mod test_support;
mod types;
mod validate;

pub use engine::KaisenEngine;
pub use kaisen_proxy::ProxyProtocol;
pub use kaisen_settings::{PortForward, RuleActionKind, RuleKind};
pub use settings::{
    add_settings_file_passkey, create_settings_file, passkey_prf_input, rekey_settings_file,
    settings_file_max_bytes, settings_file_passkeys, sync_settings_file, SavedSettingsFile,
    SyncedSettingsFile,
};
pub use types::{
    ConnectionEvent, DnsQueryEvent, KaisenConfig, KaisenError, ProxyProfile, ProxyValidationResult,
    RoutingRuleConfig, SocketProtector, TrafficDetails, TunnelStats,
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
