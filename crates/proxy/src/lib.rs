mod auto;
mod config;
mod doh;
pub mod h3;
mod outbound;
mod pool;
mod stream;
#[cfg(test)]
mod test_support;

pub use auto::AutoProxyOutbound;
pub use config::{
    H2ProxyConfig, ProxyProtocol, H2_INITIAL_CONNECTION_WINDOW_SIZE, H2_INITIAL_STREAM_WINDOW_SIZE,
};
pub use doh::{DohClient, DohEndpoint};
pub use h3::H3ProxyOutbound;
pub use outbound::H2ProxyOutbound;

/// Install `ring` as the process-level `rustls` `CryptoProvider` (idempotent).
/// Required when both `ring` and `aws-lc-rs` features are enabled in the workspace.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
pub use stream::H2TunnelStream;
