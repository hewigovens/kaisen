use super::webpki;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

const ALPN_H2: &[u8] = b"h2";

pub(crate) type TlsStream<S> = tokio_rustls::client::TlsStream<S>;

/// TLS client for the TCP transports. It owns every call into the TLS library, so replacing the
/// library changes only this module.
pub(crate) struct TlsConnector(tokio_rustls::TlsConnector);

impl TlsConnector {
    /// Trusts `custom_roots`, or else the bundled WebPKI roots.
    pub(crate) fn new(custom_roots: Option<&Arc<RootCertStore>>) -> io::Result<Self> {
        let config = webpki::client_config(custom_roots, ALPN_H2)?;
        Ok(Self(tokio_rustls::TlsConnector::from(Arc::new(config))))
    }

    /// Handshakes as `sni` and fails unless the server negotiates ALPN `h2`.
    pub(crate) async fn connect<S>(&self, sni: &str, stream: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let server_name = ServerName::try_from(sni.to_owned()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}"))
        })?;
        let stream = self.0.connect(server_name, stream).await?;
        let negotiated = stream.get_ref().1.alpn_protocol();
        if negotiated != Some(ALPN_H2) {
            let got = negotiated.map(String::from_utf8_lossy);
            return Err(io::Error::other(format!(
                "server did not negotiate ALPN h2 (got {got:?})"
            )));
        }
        Ok(stream)
    }
}
