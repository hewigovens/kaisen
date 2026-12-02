use crate::outbound::SocketProtector;
use async_trait::async_trait;
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const CACHE_MAX_ENTRIES: usize = 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);
const UPSTREAM_DNS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

/// Pluggable DNS wire-format transport (UDP/53 or RFC 8484 DoH).
#[async_trait]
pub trait DnsTransport: Send + Sync {
    async fn query(&self, wire_query: &[u8]) -> io::Result<Vec<u8>>;
    fn on_network_changed(&self) {}
}

struct UdpDnsTransport {
    protector: Option<Arc<dyn SocketProtector>>,
}

#[async_trait]
impl DnsTransport for UdpDnsTransport {
    async fn query(&self, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        if let Some(p) = &self.protector {
            let fd = socket.as_raw_fd();
            if !p.protect_fd(fd) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("protect_fd({fd}) failed"),
                ));
            }
        }
        let bind_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        socket.bind(&bind_addr.into())?;
        let std_udp: std::net::UdpSocket = socket.into();
        let udp = UdpSocket::from_std(std_udp)?;

        udp.send_to(wire_query, UPSTREAM_DNS).await?;

        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??;

        Ok(buf[..n].to_vec())
    }
}

struct DnsCacheState {
    entries: HashMap<String, (IpAddr, Instant)>,
    order: VecDeque<String>,
}

/// Bounded LRU DNS resolver for lazy GeoIP evaluation on Fake-IP domains.
/// Supports both `SocketProtector`-protected UDP/53 and DoH (`DnsTransport`).
pub struct LazyDnsResolver {
    transport: Arc<dyn DnsTransport>,
    cache: Mutex<DnsCacheState>,
}

impl LazyDnsResolver {
    pub fn new(protector: Option<Arc<dyn SocketProtector>>) -> Self {
        Self::with_transport(Arc::new(UdpDnsTransport { protector }))
    }

    pub fn with_transport(transport: Arc<dyn DnsTransport>) -> Self {
        Self {
            transport,
            cache: Mutex::new(DnsCacheState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub fn on_network_changed(&self) {
        self.transport.on_network_changed();
    }

    pub async fn resolve_a(&self, domain: &str) -> Option<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();

        if let Some((ip, expires)) = self.cache.lock().entries.get(&key).copied() {
            if now < expires {
                return Some(ip);
            }
        }

        let wire_query = encode_dns_a_query(0x4b53, &key);
        let resp = self.transport.query(&wire_query).await.ok()?;
        let resolved = decode_first_a_record(&resp).map(IpAddr::V4)?;

        let mut guard = self.cache.lock();
        if guard.order.len() >= CACHE_MAX_ENTRIES {
            if let Some(old) = guard.order.pop_front() {
                guard.entries.remove(&old);
            }
        }
        guard
            .entries
            .insert(key.clone(), (resolved, now + CACHE_TTL));
        guard.order.push_back(key);
        Some(resolved)
    }
}

pub fn encode_dns_a_query(tx_id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(domain.len() + 20);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in domain.split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
    pkt
}

pub fn decode_first_a_record(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return None;
    }

    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_dns_name(resp, off)?;
        off = off.checked_add(4)?;
        if off > resp.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        off = skip_dns_name(resp, off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                resp[off],
                resp[off + 1],
                resp[off + 2],
                resp[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut steps = 0;
    while off < pkt.len() && steps < 64 {
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return off.checked_add(2).filter(|&end| end <= pkt.len());
        }
        off = off.checked_add(1 + len as usize)?;
        steps += 1;
    }
    None
}
