use bytes::BytesMut;
use kaisen_proxy::{H2ProxyConfig, H3ProxyOutbound};
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&(((val as u16) | (0b01 << 14)).to_be_bytes()));
    } else if val < (1 << 30) {
        out.extend_from_slice(&(((val as u32) | (0b10 << 30)).to_be_bytes()));
    } else {
        out.extend_from_slice(&((val | (0b11 << 62)).to_be_bytes()));
    }
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Option<u64> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first).await.ok()?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..len - 1]).await.ok()?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Some(val)
}

async fn spawn_h3_bench_server() -> (SocketAddr, RootCertStore) {
    kaisen_proxy::ensure_crypto_provider();
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];

    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((2 * 1024 * 1024u32).into());
    transport.receive_window((4 * 1024 * 1024u32).into());
    transport.send_window(4 * 1024 * 1024);

    let mut quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
    ));
    quic_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(quic_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let chunk = Arc::new(vec![0x5Au8; 16 * 1024]);

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let chunk = Arc::clone(&chunk);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let chunk = Arc::clone(&chunk);
                    tokio::spawn(async move {
                        let Some(H3_FRAME_HEADERS) = read_varint(&mut recv).await else {
                            return;
                        };
                        let Some(hlen) = read_varint(&mut recv).await else {
                            return;
                        };
                        let mut hbuf = vec![0u8; hlen as usize];
                        if recv.read_exact(&mut hbuf).await.is_err() {
                            return;
                        }
                        let req_str = String::from_utf8_lossy(&hbuf);

                        let resp = [0x01, 0x03, 0x00, 0x00, 0xd9];
                        if send.write_all(&resp).await.is_err() {
                            return;
                        }

                        if req_str.contains("dl.bench:") {
                            let mut rem = if req_str.contains(":32m") {
                                32 * 1024 * 1024usize
                            } else {
                                4 * 1024 * 1024usize
                            };
                            let mut hdr = Vec::with_capacity(10);
                            while rem > 0 {
                                let n = rem.min(chunk.len());
                                hdr.clear();
                                encode_varint(H3_FRAME_DATA, &mut hdr);
                                encode_varint(n as u64, &mut hdr);
                                if send.write_all(&hdr).await.is_err()
                                    || send.write_all(&chunk[..n]).await.is_err()
                                {
                                    return;
                                }
                                rem -= n;
                            }
                            let _ = send.finish();
                        } else {
                            let mut buf = vec![0u8; 32 * 1024];
                            while read_varint(&mut recv).await.is_some() {
                                let Some(fl) = read_varint(&mut recv).await else {
                                    break;
                                };
                                let mut rem = fl as usize;
                                while rem > 0 {
                                    let n = rem.min(buf.len());
                                    if recv.read_exact(&mut buf[..n]).await.is_err() {
                                        return;
                                    }
                                    rem -= n;
                                }
                            }
                            let _ = send.finish();
                        }
                    });
                }
            });
        }
    });

    (addr, roots)
}

async fn run_download(outbound: &Arc<H3ProxyOutbound>, host: &str, flows: usize) {
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(flows);
    for _ in 0..flows {
        let ob = Arc::clone(outbound);
        let h = host.to_string();
        tasks.push(tokio::spawn(async move {
            let mut st = ob.dial_tcp(TargetAddr::Domain(h, 443)).await.unwrap();
            let mut buf = BytesMut::with_capacity(32 * 1024);
            let mut got = 0usize;
            loop {
                buf.clear();
                let n = st.read_buf(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        }));
    }
    let mut total = 0usize;
    for t in tasks {
        total += t.await.unwrap();
    }
    let dt = t0.elapsed();
    let mb_s = (total as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    let label = format!(
        "h3_download_{flows} ({flows}x{}MiB):",
        total / flows / (1024 * 1024)
    );
    println!("{label:<26} {mb_s:7.2} MiB/s ({:.2}s)", dt.as_secs_f64());
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let (addr, roots) = spawn_h3_bench_server().await;
    let mut cfg = H2ProxyConfig::new("h3-bench", addr.ip().to_string(), addr.port());
    cfg.sni = Some("localhost".to_string());
    cfg.custom_roots = Some(Arc::new(roots));
    let outbound = Arc::new(H3ProxyOutbound::new(cfg, None).unwrap());

    println!("=== Kaisen HTTP/3 Benchmark ===");
    let t_cold = Instant::now();
    let mut s = outbound
        .dial_tcp(TargetAddr::Domain("ul.bench".into(), 1))
        .await
        .unwrap();
    println!(
        "h3_cold_dial:             {:7.2} ms",
        t_cold.elapsed().as_secs_f64() * 1000.0
    );
    let _ = s.shutdown().await;

    run_download(&outbound, "dl.bench:32m", 1).await;
    run_download(&outbound, "dl.bench:4m", 8).await;

    let t0 = Instant::now();
    let mut stream = outbound
        .dial_tcp(TargetAddr::Domain("ul.bench".into(), 443))
        .await
        .unwrap();
    let chunk = vec![0x77u8; 16 * 1024];
    let mut rem = 32 * 1024 * 1024usize;
    while rem > 0 {
        let n = rem.min(chunk.len());
        stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    stream.shutdown().await.unwrap();
    let _ = stream.read(&mut [0u8; 64]).await;
    let dt = t0.elapsed();
    println!(
        "h3_upload_1   (1x32MiB):  {:7.2} MiB/s ({:.2}s)",
        32.0 / dt.as_secs_f64(),
        dt.as_secs_f64()
    );

    outbound.shutdown().await;
}
