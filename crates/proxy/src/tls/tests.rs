use super::TlsConnector;
use crate::test_support::self_signed_tls;
use rustls::RootCertStore;
use std::io;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Handshakes with a TLS server offering `alpn`, whose certificate is self-signed for `localhost`.
async fn connect_to_self_signed(trust_server: bool, sni: &str, alpn: &[&[u8]]) -> io::Result<()> {
    let (mut tls, roots) = self_signed_tls();
    tls.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });

    let roots: Option<Arc<RootCertStore>> = trust_server.then_some(roots);
    let connector = TlsConnector::new(roots.as_ref())?;
    let tcp = TcpStream::connect(addr).await?;
    connector.connect(sni, tcp).await.map(drop)
}

#[tokio::test]
async fn trusted_certificate_completes_the_handshake() {
    connect_to_self_signed(true, "localhost", &[b"h2"])
        .await
        .unwrap();
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let err = connect_to_self_signed(false, "localhost", &[b"h2"])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("UnknownIssuer"), "{err}");
}

#[tokio::test]
async fn certificate_for_another_name_is_rejected() {
    let err = connect_to_self_signed(true, "example.com", &[b"h2"])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not valid for name"), "{err}");
}

#[tokio::test]
async fn server_that_negotiates_no_alpn_is_rejected() {
    let err = connect_to_self_signed(true, "localhost", &[])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ALPN"), "{err}");
}
