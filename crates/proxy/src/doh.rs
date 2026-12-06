use crate::pool::SessionPool;
use async_trait::async_trait;
use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Uri};
use kaisen_vpn_core::outbound::{connect_tcp_protected, SocketProtector};
use kaisen_vpn_core::rules::DnsTransport;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const DOH_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("DoH URL must start with https:// (got '{trimmed}')"),
            )
        })?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        if host_port.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DoH URL missing host",
            ));
        }
        let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
            let end = stripped.find(']').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 host in DoH URL")
            })?;
            let h = &stripped[..end];
            let port_part = &stripped[end + 1..];
            let p = if let Some(ps) = port_part.strip_prefix(':') {
                ps.parse::<u16>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid port in DoH URL")
                })?
            } else {
                443
            };
            (h.to_string(), p)
        } else if let Some((h, ps)) = host_port.rsplit_once(':') {
            let p = ps.parse::<u16>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid port in DoH URL")
            })?;
            (h.to_string(), p)
        } else {
            (host_port.to_string(), 443)
        };

        if host.is_empty() || port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid host or port in DoH URL",
            ));
        }

        let authority = if host.contains(':') {
            if port == 443 {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let path = if path.is_empty() {
            "/dns-query".to_string()
        } else {
            path.to_string()
        };

        Ok(Self {
            host,
            port,
            path,
            authority,
        })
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
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(format!("rustls protocol version error: {e}")))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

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
            .header(http::header::USER_AGENT, DOH_USER_AGENT)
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
