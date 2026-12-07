use crate::config::H2ProxyConfig;
use bytes::Bytes;
use h2::server::SendResponse;
use h2::RecvStream;
use http::{Request, Response, StatusCode};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Server TLS config for `localhost` plus the root store that trusts it. ALPN is left to the caller.
pub(crate) fn self_signed_tls() -> (ServerConfig, Arc<RootCertStore>) {
    crate::ensure_crypto_provider();
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    (tls, Arc::new(roots))
}

pub(crate) fn quic_server_config(mut tls: ServerConfig) -> quinn::ServerConfig {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ))
}

/// Client config for a mock proxy listening on `addr` with a [`self_signed_tls`] certificate.
pub(crate) fn local_proxy_config(
    name: &str,
    addr: SocketAddr,
    roots: Arc<RootCertStore>,
) -> H2ProxyConfig {
    let mut config = H2ProxyConfig::new(name, "127.0.0.1", addr.port());
    config.sni = Some("localhost".to_string());
    config.custom_roots = Some(roots);
    config
}

pub(crate) fn response(status: StatusCode) -> Response<()> {
    Response::builder().status(status).body(()).unwrap()
}

pub(crate) struct MockH2Server {
    pub(crate) addr: SocketAddr,
    connections: Arc<AtomicUsize>,
}

impl MockH2Server {
    pub(crate) fn connections_accepted(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// Serves TLS + HTTP/2 on a loopback port, running `handle` as its own task for every request.
pub(crate) async fn serve_h2<F, Fut>(mut tls: ServerConfig, handle: F) -> MockH2Server
where
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let handle = handle.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = conn.accept().await {
                    tokio::spawn(handle(request, respond));
                }
            });
        }
    });

    MockH2Server { addr, connections }
}
