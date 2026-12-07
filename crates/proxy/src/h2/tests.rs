use super::{H2ProxyOutbound, H2TunnelStream};
use crate::test_support::{local_proxy_config, response, self_signed_tls, serve_h2, MockH2Server};
use bytes::Bytes;
use h2::server::SendResponse;
use h2::RecvStream;
use http::{Method, Request, StatusCode};
use kaisen_vpn_core::outbound::{AsyncReadWrite, Outbound, TargetAddr};
use rustls::RootCertStore;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BASIC_USER_PASS: &str = "Basic dXNlcjpwYXNz";

/// Answers `CONNECT` with 200 and echoes every DATA frame back prefixed with `<authority>|`.
async fn echo_with_authority(
    expected_auth: Option<&'static str>,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    assert_eq!(request.method(), Method::CONNECT);
    assert!(request.uri().scheme().is_none(), ":scheme MUST be omitted");
    assert!(
        request.uri().path_and_query().is_none(),
        ":path MUST be omitted"
    );
    let authority = request.uri().authority().unwrap().to_string();

    if let Some(expected) = expected_auth {
        let got = request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if got != Some(expected) {
            let rejection = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            let _ = respond.send_response(rejection, true);
            return;
        }
    }

    let Ok(mut send) = respond.send_response(response(StatusCode::OK), false) else {
        return;
    };
    let mut recv = request.into_body();
    while let Some(Ok(data)) = recv.data().await {
        let _ = recv.flow_control().release_capacity(data.len());
        if !data.is_empty() {
            let reply = [authority.as_bytes(), b"|", &data[..]].concat();
            let _ = send.send_data(Bytes::from(reply), false);
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn spawn_echo_proxy(
    expected_auth: Option<&'static str>,
) -> (MockH2Server, Arc<RootCertStore>) {
    let (tls, roots) = self_signed_tls();
    let server = serve_h2(tls, move |request, respond| {
        echo_with_authority(expected_auth, request, respond)
    })
    .await;
    (server, roots)
}

/// A real forwarding proxy: tunnels each `CONNECT` stream to a TCP connection to its authority.
async fn spawn_forwarding_proxy() -> (MockH2Server, Arc<RootCertStore>) {
    let (tls, roots) = self_signed_tls();
    let server = serve_h2(tls, |request, mut respond| async move {
        let authority = request.uri().authority().unwrap().to_string();
        let Ok(mut upstream) = TcpStream::connect(&authority).await else {
            let _ = respond.send_response(response(StatusCode::BAD_GATEWAY), true);
            return;
        };
        let Ok(send) = respond.send_response(response(StatusCode::OK), false) else {
            return;
        };
        let mut tunnel = H2TunnelStream::new(request.into_body(), send);
        let _ = tokio::io::copy_bidirectional(&mut tunnel, &mut upstream).await;
    })
    .await;
    (server, roots)
}

fn domain(host: &str, port: u16) -> TargetAddr {
    TargetAddr::Domain(host.to_string(), port)
}

/// Sends `payload`, half-closes, and returns everything the peer sent back.
async fn round_trip(stream: &mut Box<dyn AsyncReadWrite>, payload: &[u8]) -> Vec<u8> {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    reply
}

#[tokio::test]
async fn test_h2_connect_multiplexing_and_auth() {
    let (server, roots) = spawn_echo_proxy(Some(BASIC_USER_PASS)).await;
    let config =
        local_proxy_config("test-proxy", server.addr, roots).with_basic_auth("user", "pass");
    let outbound = H2ProxyOutbound::new(config, None).unwrap();

    let (mut s1, mut s2) = tokio::try_join!(
        outbound.dial_tcp(domain("nas.tailnet.ts.net", 443)),
        outbound.dial_tcp(TargetAddr::Ip("100.64.0.10:22".parse().unwrap())),
    )
    .unwrap();
    assert_eq!(
        round_trip(&mut s1, b"hello-ts").await,
        b"nas.tailnet.ts.net:443|hello-ts"
    );
    assert_eq!(
        round_trip(&mut s2, b"ssh-banner").await,
        b"100.64.0.10:22|ssh-banner"
    );
    assert_eq!(server.connections_accepted(), 1);

    outbound.on_network_changed();
    let mut s3 = outbound.dial_tcp(domain("example.com", 443)).await.unwrap();
    assert_eq!(round_trip(&mut s3, b"ping").await, b"example.com:443|ping");
    assert_eq!(server.connections_accepted(), 2);
}

#[tokio::test]
async fn test_h2_connect_rejects_bad_auth() {
    let (server, roots) = spawn_echo_proxy(Some(BASIC_USER_PASS)).await;
    let config =
        local_proxy_config("test-proxy", server.addr, roots).with_basic_auth("user", "wrong");
    let outbound = H2ProxyOutbound::new(config, None).unwrap();

    let err = outbound
        .dial_tcp(domain("example.com", 443))
        .await
        .err()
        .expect("expected auth rejection");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn test_h2_proxy_to_proxy_chaining() {
    let (entry_server, entry_roots) = spawn_forwarding_proxy().await;
    let (exit_server, exit_roots) = spawn_echo_proxy(None).await;

    let entry_config = local_proxy_config("entry-jp", entry_server.addr, entry_roots);
    let entry: Arc<dyn Outbound> = Arc::new(H2ProxyOutbound::new(entry_config, None).unwrap());
    let exit_config = local_proxy_config("exit-us", exit_server.addr, exit_roots);
    let exit = H2ProxyOutbound::with_dialer(exit_config, None, Some(entry)).unwrap();

    let mut stream = exit.dial_tcp(domain("api.example.com", 443)).await.unwrap();
    assert_eq!(
        round_trip(&mut stream, b"chained-hello").await,
        b"api.example.com:443|chained-hello"
    );
    assert_eq!(entry_server.connections_accepted(), 1);
    assert_eq!(exit_server.connections_accepted(), 1);
}

#[tokio::test]
async fn test_h2_connect_timeout_evicts_session_without_retry() {
    let (tls, roots) = self_signed_tls();
    let server = serve_h2(tls, |request, mut respond| async move {
        let authority = request.uri().authority().unwrap().to_string();
        if authority.starts_with("slow.example:") {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }
        if let Ok(mut send) = respond.send_response(response(StatusCode::OK), false) {
            let _ = send.send_data(Bytes::from_static(b"ok"), true);
        }
    })
    .await;

    let outbound = H2ProxyOutbound::new(local_proxy_config("h2-timeout", server.addr, roots), None)
        .unwrap()
        .with_stream_connect_timeout(Duration::from_millis(200));

    let mut reply = [0u8; 2];
    let mut s1 = outbound
        .dial_tcp(domain("fast.example", 443))
        .await
        .unwrap();
    s1.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert_eq!(server.connections_accepted(), 1);

    let err = outbound
        .dial_tcp(domain("slow.example", 443))
        .await
        .err()
        .expect("slow target should time out");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        server.connections_accepted(),
        1,
        "CONNECT timeout must not immediately retry on a new session"
    );

    let mut s2 = outbound
        .dial_tcp(domain("fast2.example", 443))
        .await
        .unwrap();
    s2.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert_eq!(
        server.connections_accepted(),
        2,
        "next dial after CONNECT timeout must open a fresh H2 session"
    );
}
