use crate::config::DEFAULT_USER_AGENT;
use crate::pool::SessionPool;
use crate::tls;
use async_trait::async_trait;
use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Uri};
use kaisen_vpn_core::outbound::{connect_tcp_protected, SocketProtector};
use kaisen_vpn_core::rules::DnsTransport;
use rustls_pki_types::ServerName;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const DOH_DEFAULT_PATH: &str = "/dns-query";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub authority: String,
}

impl DohEndpoint {
    /// Parse an `https://host[:port][/path]` DoH URL.
    pub fn parse(url: &str) -> io::Result<Self> {
        let trimmed = url.trim();
        let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
            invalid_url(format!(
                "DoH URL must start with https:// (got '{trimmed}')"
            ))
        })?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => rest.split_at(idx),
            None => (rest, DOH_DEFAULT_PATH),
        };
        if host_port.is_empty() {
            return Err(invalid_url("DoH URL missing host"));
        }
        let (host, port) = split_host_port(host_port)?;
        if host.is_empty() || port == 0 {
            return Err(invalid_url("invalid host or port in DoH URL"));
        }

        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let authority = if port == 443 {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };

        Ok(Self {
            host: host.to_string(),
            port,
            path: path.to_string(),
            authority,
        })
    }
}

fn invalid_url(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// Splits `host`, `host:port`, `[v6]` or `[v6]:port`; the port defaults to 443.
fn split_host_port(host_port: &str) -> io::Result<(&str, u16)> {
    let parse_port = |port: &str| {
        port.parse::<u16>()
            .map_err(|_| invalid_url("invalid port in DoH URL"))
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| invalid_url("invalid IPv6 host in DoH URL"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None => 443,
        };
        return Ok((host, port));
    }
    match host_port.rsplit_once(':') {
        Some((host, port)) => Ok((host, parse_port(port)?)),
        None => Ok((host_port, 443)),
    }
}

/// Pooled RFC 8484 DNS-over-HTTPS (HTTP/2 POST `application/dns-message`) client.
pub struct DohClient {
    endpoint: DohEndpoint,
    tls_connector: TlsConnector,
    protector: Option<Arc<dyn SocketProtector>>,
    pool: SessionPool<SendRequest<Bytes>>,
}

impl DohClient {
    pub fn new(url: &str, protector: Option<Arc<dyn SocketProtector>>) -> io::Result<Self> {
        let endpoint = DohEndpoint::parse(url)?;
        let tls_cfg = tls::client_config(None, b"h2")?;

        Ok(Self {
            endpoint,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            protector,
            pool: SessionPool::new(),
        })
    }

    async fn get_or_connect(&self) -> io::Result<(u64, SendRequest<Bytes>)> {
        self.pool
            .get_or_connect(
                |_| true,
                |_| {},
                |session_id| async move {
                    tokio::time::timeout(DOH_TIMEOUT, self.establish_h2(session_id))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "DoH connect timed out")
                        })?
                },
            )
            .await
    }

    async fn establish_h2(&self, session_id: u64) -> io::Result<SendRequest<Bytes>> {
        let addrs: Vec<_> =
            tokio::net::lookup_host((self.endpoint.host.as_str(), self.endpoint.port))
                .await?
                .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("failed to resolve DoH host '{}'", self.endpoint.host),
            ));
        }

        let mut last_err = None;
        let mut tcp = None;
        for addr in addrs {
            match connect_tcp_protected(addr, self.protector.as_deref()).await {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp =
            tcp.ok_or_else(|| last_err.unwrap_or_else(|| io::Error::other("DoH TCP failed")))?;

        let server_name = ServerName::try_from(self.endpoint.host.clone()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}"))
        })?;
        let tls = self.tls_connector.connect(server_name, tcp).await?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(io::Error::other("DoH server did not negotiate ALPN h2"));
        }

        let (send_request, connection) = h2::client::Builder::new()
            .handshake(tls)
            .await
            .map_err(|e| io::Error::other(format!("DoH h2 handshake failed: {e}")))?;

        let evictor = self.pool.evictor();
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                debug!(error = %err, "DoH h2 connection closed");
            }
            evictor.evict(session_id).await;
        });

        Ok(send_request)
    }

    async fn query_once(
        &self,
        sender: SendRequest<Bytes>,
        wire_query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut ready = sender
            .ready()
            .await
            .map_err(|e| io::Error::other(format!("DoH sender not ready: {e}")))?;

        let uri = Uri::builder()
            .scheme("https")
            .authority(self.endpoint.authority.as_str())
            .path_and_query(self.endpoint.path.as_str())
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("DoH URI: {e}")))?;

        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, wire_query.len())
            .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
            .body(())
            .map_err(|e| io::Error::other(format!("DoH request build failed: {e}")))?;

        let (response_fut, mut send_stream) = ready
            .send_request(request, false)
            .map_err(|e| io::Error::other(format!("DoH send_request failed: {e}")))?;

        send_stream
            .send_data(Bytes::copy_from_slice(wire_query), true)
            .map_err(|e| io::Error::other(format!("DoH send_data failed: {e}")))?;

        let response = tokio::time::timeout(DOH_TIMEOUT, response_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoH response timed out"))?
            .map_err(|e| io::Error::other(format!("DoH response failed: {e}")))?;

        if response.status() != StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("DoH HTTP status {}", response.status()),
            ));
        }

        let mut body = response.into_body();
        let mut out = Vec::with_capacity(512);
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| io::Error::other(format!("DoH body read: {e}")))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
            if out.len() > 65_535 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DoH response too large",
                ));
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl DnsTransport for DohClient {
    async fn query(&self, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let (session_id, sender) = self.get_or_connect().await?;
        match self.query_once(sender, wire_query).await {
            Ok(resp) => Ok(resp),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                warn!(host = %self.endpoint.host, error = %err, "DoH query rejected");
                Err(err)
            }
            Err(first_err) => {
                debug!(host = %self.endpoint.host, error = %first_err, "DoH query failed, reconnecting once");
                self.pool.evict_if(session_id, |_| {}).await;
                let (_session_id2, sender2) = self.get_or_connect().await?;
                self.query_once(sender2, wire_query).await
            }
        }
    }

    fn on_network_changed(&self) {
        self.pool.on_network_changed(|_| {});
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doh_endpoint_parse() {
        let ep = DohEndpoint::parse("https://phus.lu/dns-query").unwrap();
        assert_eq!(ep.host, "phus.lu");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/dns-query");
        assert_eq!(ep.authority, "phus.lu");

        let ep2 = DohEndpoint::parse("https://dns.example.com:8443/custom").unwrap();
        assert_eq!(ep2.host, "dns.example.com");
        assert_eq!(ep2.port, 8443);
        assert_eq!(ep2.path, "/custom");
        assert_eq!(ep2.authority, "dns.example.com:8443");

        let ep3 = DohEndpoint::parse("https://[2606:4700:4700::1111]/dns-query").unwrap();
        assert_eq!(ep3.host, "2606:4700:4700::1111");
        assert_eq!(ep3.port, 443);
        assert_eq!(ep3.authority, "[2606:4700:4700::1111]");

        let ep4 = DohEndpoint::parse("https://[2606:4700:4700::1111]:8443/dns-query").unwrap();
        assert_eq!(ep4.authority, "[2606:4700:4700::1111]:8443");

        assert!(DohEndpoint::parse("http://phus.lu/dns-query").is_err());
    }
}
