use rustls::{ClientConfig, RootCertStore};
use std::io;
use std::sync::Arc;

/// Install `ring` as the process-level `rustls` `CryptoProvider` (idempotent).
/// Required when both `ring` and `aws-lc-rs` features are enabled in the workspace.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// `custom_roots`, or else the bundled WebPKI roots.
pub(super) fn root_store(custom_roots: Option<&Arc<RootCertStore>>) -> Arc<RootCertStore> {
    match custom_roots {
        Some(roots) => Arc::clone(roots),
        None => Arc::new(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }),
    }
}

/// Client TLS config offering only `alpn`, trusting `custom_roots` or else the bundled WebPKI roots.
pub(crate) fn client_config(
    custom_roots: Option<&Arc<RootCertStore>>,
    alpn: &[u8],
) -> io::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(root_store(custom_roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}
