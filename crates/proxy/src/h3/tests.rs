use super::framing::{
    encode_varint, qpack_literal_static_name, read_frame_header, H3_FRAME_DATA, H3_FRAME_HEADERS,
    QPACK_INDEXED_STATIC, QPACK_STATIC_PREFIX, QPACK_STATIC_STATUS_200,
};
use super::H3ProxyOutbound;
use crate::test_support::{local_proxy_config, quic_server_config, self_signed_tls};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use rustls::RootCertStore;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BASIC_USER_PASS: &str = "Basic dXNlcjpwYXNz";
const STATUS_200: [u8; 3] = [
    QPACK_STATIC_PREFIX[0],
    QPACK_STATIC_PREFIX[1],
    QPACK_INDEXED_STATIC | QPACK_STATIC_STATUS_200 as u8,
];

fn frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    encode_varint(&mut out, frame_type);
    encode_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

async fn read_frame(recv: &mut quinn::RecvStream) -> Option<(u64, Vec<u8>)> {
    let (frame_type, len) = read_frame_header(recv).await.ok()??;
    let mut payload = vec![0u8; len as usize];
    recv.read_exact(&mut payload).await.ok()?;
    Some((frame_type, payload))
}

fn example_com() -> TargetAddr {
    TargetAddr::Domain("example.com".to_string(), 443)
}

async fn echo_stream(
    expected_auth: Option<&'static str>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let Some((H3_FRAME_HEADERS, headers)) = read_frame(&mut recv).await else {
        return;
    };
    let authorized =
        expected_auth.is_none_or(|auth| headers.windows(auth.len()).any(|w| w == auth.as_bytes()));
    if !authorized {
        let mut status_407 = QPACK_STATIC_PREFIX.to_vec();
        qpack_literal_static_name(&mut status_407, QPACK_STATIC_STATUS_200, b"407");
        let _ = send.write_all(&frame(H3_FRAME_HEADERS, &status_407)).await;
        let _ = send.finish();
        return;
    }
    if send
        .write_all(&frame(H3_FRAME_HEADERS, &STATUS_200))
        .await
        .is_err()
    {
        return;
    }
    while let Some((H3_FRAME_DATA, data)) = read_frame(&mut recv).await {
        if send.write_all(&frame(H3_FRAME_DATA, &data)).await.is_err() {
            break;
        }
    }
    let _ = send.finish();
}

async fn spawn_echo_proxy(expected_auth: Option<&'static str>) -> (SocketAddr, Arc<RootCertStore>) {
    let (tls, roots) = self_signed_tls();
    let endpoint =
        quinn::Endpoint::server(quic_server_config(tls), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((send, recv)) = conn.accept_bi().await {
                    tokio::spawn(echo_stream(expected_auth, send, recv));
                }
            });
        }
    });

    (addr, roots)
}

async fn echo_once(outbound: &H3ProxyOutbound, target: TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = outbound.dial_tcp(target).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut reply = vec![0u8; payload.len()];
    stream.read_exact(&mut reply).await.unwrap();
    reply
}

#[tokio::test]
async fn test_h3_connect_multiplexing_and_auth() {
    let (addr, roots) = spawn_echo_proxy(Some(BASIC_USER_PASS)).await;
    let config = local_proxy_config("test-h3", addr, roots).with_basic_auth("user", "pass");
    let outbound = H3ProxyOutbound::new(config, None).unwrap();

    let (r1, r2) = tokio::join!(
        echo_once(&outbound, example_com(), b"hello-h3-1"),
        echo_once(
            &outbound,
            TargetAddr::Domain("example.org".to_string(), 80),
            b"hello-h3-2"
        ),
    );
    assert_eq!(r1, b"hello-h3-1");
    assert_eq!(r2, b"hello-h3-2");
    outbound.shutdown().await;
}

#[tokio::test]
async fn test_h3_connect_rejects_bad_auth() {
    let (addr, roots) = spawn_echo_proxy(Some(BASIC_USER_PASS)).await;
    let config = local_proxy_config("test-h3-bad", addr, roots).with_basic_auth("user", "wrong");
    let outbound = H3ProxyOutbound::new(config, None).unwrap();

    let err = outbound
        .dial_tcp(example_com())
        .await
        .err()
        .expect("expected 407 rejection");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("407"));
}

#[tokio::test]
async fn test_h3_download_with_uninit_bytes_mut_read_buf() {
    let (addr, roots) = spawn_echo_proxy(None).await;
    let config = local_proxy_config("test-h3-uninit", addr, roots);
    let outbound = H3ProxyOutbound::new(config, None).unwrap();
    let mut stream = outbound.dial_tcp(example_com()).await.unwrap();

    let payload = vec![0x5Au8; 4096];
    stream.write_all(&payload).await.unwrap();

    let mut received = Vec::new();
    let mut uninit_buf = bytes::BytesMut::with_capacity(16 * 1024);
    while received.len() < payload.len() {
        uninit_buf.clear();
        let n = stream.read_buf(&mut uninit_buf).await.unwrap();
        assert!(n > 0);
        received.extend_from_slice(&uninit_buf);
    }
    assert_eq!(received, payload);
    outbound.shutdown().await;
}

#[tokio::test]
async fn test_h3_upload_drains_tail_past_flow_control_without_flush() {
    const UPLOAD_BYTES: usize = 64 * 1024;
    const ACK: u8 = 0x42;

    // An 8 KiB stream receive window makes the 64 KiB upload hit QUIC flow control.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((8 * 1024u32).into());
    transport.receive_window((16 * 1024u32).into());
    let (tls, roots) = self_signed_tls();
    let mut server_config = quic_server_config(tls);
    server_config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let Ok(conn) = incoming.await else { return };
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let Some((H3_FRAME_HEADERS, _)) = read_frame(&mut recv).await else {
            return;
        };
        let _ = send.write_all(&frame(H3_FRAME_HEADERS, &STATUS_200)).await;

        // Let the client block on the 8 KiB stream window before anything is read.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut received = 0usize;
        while received < UPLOAD_BYTES {
            let Some((frame_type, payload)) = read_frame(&mut recv).await else {
                return;
            };
            if frame_type == H3_FRAME_DATA {
                received += payload.len();
            }
        }
        let _ = send.write_all(&frame(H3_FRAME_DATA, &[ACK])).await;
        let _ = send.finish();
        // Stay connected until the client has read the acknowledgement.
        let _ = conn.closed().await;
    });

    let config = local_proxy_config("test-h3-fc", addr, roots);
    let outbound = H3ProxyOutbound::new(config, None).unwrap();
    let mut stream = outbound.dial_tcp(example_com()).await.unwrap();

    // No flush() or shutdown() after the write, mirroring the tunnel relay.
    stream.write_all(&vec![0xABu8; UPLOAD_BYTES]).await.unwrap();

    let mut ack = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut ack))
        .await
        .expect("upload tail must not stall waiting for flush")
        .unwrap();
    assert_eq!(ack[0], ACK);
    outbound.shutdown().await;
}
