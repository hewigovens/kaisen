use super::trust_anchors;
use boring::ssl::SslRef;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::io;
use std::sync::Arc;

/// Checks the chain BoringSSL received against the WebPKI roots, so the proxy trusts exactly what
/// the QUIC path does. BoringSSL itself only proves the peer holds the leaf key.
pub(super) struct ServerVerifier(Arc<WebPkiServerVerifier>);

impl ServerVerifier {
    pub(super) fn new(roots: Arc<RootCertStore>) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map(Self)
            .map_err(|e| io::Error::other(format!("certificate verifier config error: {e}")))
    }

    pub(super) fn verify(
        &self,
        ssl: &SslRef,
        server_name: &ServerName<'_>,
    ) -> Result<(), rustls::Error> {
        let mut chain = Vec::new();
        for cert in ssl.peer_cert_chain().into_iter().flatten() {
            let der = cert
                .to_der()
                .map_err(|e| rustls::Error::General(format!("peer certificate encoding: {e}")))?;
            chain.push(CertificateDer::from(der));
        }
        let Some((end_entity, presented)) = chain.split_first() else {
            return Err(rustls::Error::NoCertificatesPresented);
        };
        let intermediates = [presented, trust_anchors::intermediates()].concat();
        self.0
            .verify_server_cert(
                end_entity,
                &intermediates,
                server_name,
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }
}
