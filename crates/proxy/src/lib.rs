mod auto;
mod config;
mod doh;
mod factory;
mod h2;
pub mod h3;
mod pool;
#[cfg(test)]
mod test_support;
mod tls;

pub use auto::AutoProxyOutbound;
pub use config::{
    H2ProxyConfig, ProxyProtocol, H2_INITIAL_CONNECTION_WINDOW_SIZE, H2_INITIAL_STREAM_WINDOW_SIZE,
};
pub use doh::{DohClient, DohEndpoint};
pub use factory::{AutoFactory, Http2Factory, Http3Factory};
pub use h2::{H2ProxyOutbound, H2TunnelStream};
pub use h3::H3ProxyOutbound;
pub use tls::ensure_crypto_provider;
