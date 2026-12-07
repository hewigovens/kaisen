use crate::config::{setting, DIAL_TIMEOUT};
use bytes::BytesMut;
use kaisen_vpn_core::outbound::{Outbound, TargetAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const BULK_HOST: &str = "speed.cloudflare.com";
const BULK_BYTES: usize = 4 * 1024 * 1024;
const CONCURRENT_STREAMS: usize = 8;

struct HttpResponse {
    status: u16,
    body_len: usize,
}

/// Plain-HTTP host for small requests; `KAISEN_TARGET` must be a `host:80` pair to be used.
fn http_host() -> String {
    setting("KAISEN_TARGET")
        .and_then(|t| t.strip_suffix(":80").map(str::to_string))
        .unwrap_or_else(|| "ifconfig.me".to_string())
}

/// One HTTP/1.1 exchange through the tunnel, driven the way the TUN bridge drives it:
/// `write_all` without `flush`, and `read_buf` into an uninitialised `BytesMut`.
async fn http_exchange(
    outbound: &dyn Outbound,
    host: &str,
    request_line: &str,
    body: &[u8],
) -> HttpResponse {
    let target = TargetAddr::Domain(host.to_string(), 80);
    let mut stream = tokio::time::timeout(DIAL_TIMEOUT, outbound.dial_tcp(target))
        .await
        .expect("CONNECT timed out")
        .expect("CONNECT failed");

    let head = format!(
        "{request_line} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let response = tokio::time::timeout(TRANSFER_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        let mut buf = BytesMut::with_capacity(64 * 1024);
        let mut head_end = None;
        let mut total = 0usize;
        let mut head_bytes = Vec::new();
        loop {
            buf.clear();
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                break;
            }
            total += n;
            if head_end.is_none() {
                head_bytes.extend_from_slice(&buf);
                head_end = head_bytes
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4);
            }
        }
        std::io::Result::Ok((head_bytes, head_end, total))
    })
    .await
    .expect("HTTP exchange timed out")
    .expect("HTTP exchange failed");

    let (head_bytes, head_end, total) = response;
    let head_end = head_end.expect("response has no header terminator");
    let status = std::str::from_utf8(&head_bytes[..head_end])
        .ok()
        .and_then(|head| head.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("response has no HTTP status");
    HttpResponse {
        status,
        body_len: total - head_end,
    }
}

/// Shown with `--nocapture`; throughput is reported, not asserted, because it depends on the path.
fn report(outbound: &dyn Outbound, what: &str, bytes: usize, started: Instant) {
    let secs = started.elapsed().as_secs_f64();
    let kib = bytes as f64 / 1024.0;
    println!(
        "{} {what}: {kib:.0} KiB in {secs:.2}s ({:.0} KiB/s)",
        outbound.name(),
        kib / secs
    );
}

pub(crate) async fn assert_get(outbound: &dyn Outbound) {
    let response = http_exchange(outbound, &http_host(), "GET /", &[]).await;
    assert_eq!(response.status, 200);
    assert!(response.body_len > 0, "empty body");
}

pub(crate) async fn assert_concurrent_gets(outbound: Arc<dyn Outbound>) {
    let tasks: Vec<_> = (0..CONCURRENT_STREAMS)
        .map(|_| {
            let outbound = Arc::clone(&outbound);
            tokio::spawn(async move { assert_get(outbound.as_ref()).await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

pub(crate) async fn assert_bulk_download(outbound: &dyn Outbound) {
    let request = format!("GET /__down?bytes={BULK_BYTES}");
    let started = Instant::now();
    let response = http_exchange(outbound, BULK_HOST, &request, &[]).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body_len, BULK_BYTES);
    report(outbound, "download", BULK_BYTES, started);
}

pub(crate) async fn assert_bulk_upload(outbound: &dyn Outbound) {
    let body = vec![0x5au8; BULK_BYTES];
    let started = Instant::now();
    let response = http_exchange(outbound, BULK_HOST, "POST /__up", &body).await;
    assert_eq!(response.status, 200);
    report(outbound, "upload", BULK_BYTES, started);
}
