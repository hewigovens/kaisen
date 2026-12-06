use crate::outbound::{bind_udp_protected, SocketProtector};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::watch;

const CACHE_MAX_ENTRIES: usize = 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(15);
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
        let std_udp = bind_udp_protected(false, self.protector.as_deref())?;
        let udp = UdpSocket::from_std(std_udp)?;
        udp.connect(UPSTREAM_DNS).await?;
        udp.send(wire_query).await?;

        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??;

        Ok(buf[..n].to_vec())
    }
}

struct DnsCacheState {
    entries: HashMap<String, (Option<IpAddr>, Instant)>,
    order: VecDeque<String>,
    in_flight: HashMap<String, watch::Receiver<Option<Option<IpAddr>>>>,
}

/// Bounded LRU DNS resolver for lazy GeoIP / IP-rule evaluation on Fake-IP domains.
/// Supports both `SocketProtector`-protected UDP/53 and DoH (`DnsTransport`), with
/// transaction-id/QR/question validation, short negative caching, and in-flight de-dup.
pub struct LazyDnsResolver {
    transport: Arc<dyn DnsTransport>,
    cache: Mutex<DnsCacheState>,
    tx_counter: AtomicU64,
}

impl LazyDnsResolver {
    pub fn new(protector: Option<Arc<dyn SocketProtector>>) -> Self {
        Self::with_transport(Arc::new(UdpDnsTransport { protector }))
    }

    pub fn with_transport(transport: Arc<dyn DnsTransport>) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x4b53_9e37);
        Self {
            transport,
            cache: Mutex::new(DnsCacheState {
                entries: HashMap::new(),
                order: VecDeque::new(),
                in_flight: HashMap::new(),
            }),
            tx_counter: AtomicU64::new(seed),
        }
    }

    pub fn on_network_changed(&self) {
        self.transport.on_network_changed();
    }

    fn next_tx_id(&self) -> u16 {
        let mut x = self.tx_counter.fetch_add(1, Ordering::Relaxed);
        x ^= x >> 17;
        x = x.wrapping_mul(0xed5a_d4bb);
        x ^= x >> 11;
        let id = (x as u16) ^ ((x >> 16) as u16);
        if id == 0 {
            1
        } else {
            id
        }
    }

    pub async fn resolve_a(&self, domain: &str) -> Option<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();

        enum LookupRole {
            Hit(Option<IpAddr>),
            Wait(watch::Receiver<Option<Option<IpAddr>>>),
            Lead(watch::Sender<Option<Option<IpAddr>>>),
        }

        let role = {
            let mut guard = self.cache.lock();
            if let Some(&(cached, _)) = guard.entries.get(&key).filter(|(_, exp)| now < *exp) {
                LookupRole::Hit(cached)
            } else if let Some(rx) = guard.in_flight.get(&key) {
                LookupRole::Wait(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.in_flight.insert(key.clone(), rx);
                LookupRole::Lead(tx)
            }
        };

        let leader_tx = match role {
            LookupRole::Hit(cached) => return cached,
            LookupRole::Wait(mut rx) => {
                return rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).flatten());
            }
            LookupRole::Lead(tx) => tx,
        };

        // Always remove the in-flight entry even if this future is cancelled/dropped mid-query.
        struct InFlightGuard<'a> {
            cache: &'a Mutex<DnsCacheState>,
            key: String,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.cache.lock().in_flight.remove(&self.key);
            }
        }
        let _in_flight_guard = InFlightGuard {
            cache: &self.cache,
            key: key.clone(),
        };

        let tx_id = self.next_tx_id();
        let wire_query = encode_dns_a_query(tx_id, &key);
        let resolved = match self.transport.query(&wire_query).await {
            Ok(resp) => decode_validated_a_record(&resp, tx_id, &key).map(IpAddr::V4),
            Err(_) => None,
        };

        let ttl = if resolved.is_some() {
            CACHE_TTL
        } else {
            NEGATIVE_CACHE_TTL
        };
        let expires = Instant::now() + ttl;

        {
            let mut guard = self.cache.lock();
            if guard.entries.contains_key(&key) {
                guard.order.retain(|k| k != &key);
            } else if guard.order.len() >= CACHE_MAX_ENTRIES {
                if let Some(old) = guard.order.pop_front() {
                    guard.entries.remove(&old);
                }
            }
            guard.entries.insert(key.clone(), (resolved, expires));
            guard.order.push_back(key);
        }

        drop(_in_flight_guard);
        let _ = leader_tx.send(Some(resolved));
        resolved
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

/// Decode the first IPv4 A record after validating transaction ID, QR=1 (response),
/// RCODE=0, and matching question QNAME/QTYPE/QCLASS.
fn decode_validated_a_record(
    resp: &[u8],
    expected_tx_id: u16,
    expected_domain: &str,
) -> Option<Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_tx_id {
        return None;
    }
    // QR bit must be 1 (response) and RCODE must be 0 (NOERROR).
    if (resp[2] & 0x80) == 0 || (resp[3] & 0x0F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if qdcount == 0 || ancount == 0 {
        return None;
    }

    let (qname, off) = crate::dns::parse_qname(resp, 12)?;
    if off + 4 > resp.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
    let qclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
    if qtype != 1 || qclass != 1 || !qname.eq_ignore_ascii_case(expected_domain) {
        return None;
    }

    decode_first_a_record(resp)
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
    let mut jumps = 0;
    loop {
        if off >= pkt.len() || jumps > 128 {
            return None;
        }
        let b = pkt[off];
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if off + 2 <= pkt.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        off = off.checked_add(1 + b as usize)?;
        jumps += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct MockDnsTransport {
        calls: AtomicUsize,
        override_tx_id: Option<u16>,
        override_domain: Option<String>,
        answer_ip: Option<Ipv4Addr>,
        delay: Duration,
    }

    #[async_trait]
    impl DnsTransport for MockDnsTransport {
        async fn query(&self, wire_query: &[u8]) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let Some(ip) = self.answer_ip else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"));
            };
            let tx_id = self
                .override_tx_id
                .unwrap_or_else(|| u16::from_be_bytes([wire_query[0], wire_query[1]]));
            let mut resp = if let Some(ref d) = self.override_domain {
                encode_dns_a_query(tx_id, d)
            } else {
                let mut r = wire_query.to_vec();
                r[0..2].copy_from_slice(&tx_id.to_be_bytes());
                r
            };
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x80; // RA=1, NOERROR
            resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip.octets());
            Ok(resp)
        }
    }

    #[tokio::test]
    async fn test_lazy_dns_validates_txid_and_question() {
        let bad_tx = Arc::new(MockDnsTransport {
            calls: AtomicUsize::new(0),
            override_tx_id: Some(0x9999),
            override_domain: None,
            answer_ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
            delay: Duration::ZERO,
        });
        let resolver = LazyDnsResolver::with_transport(bad_tx);
        assert_eq!(resolver.resolve_a("example.com").await, None);

        let bad_q = Arc::new(MockDnsTransport {
            calls: AtomicUsize::new(0),
            override_tx_id: None,
            override_domain: Some("evil.example".to_string()),
            answer_ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
            delay: Duration::ZERO,
        });
        let resolver = LazyDnsResolver::with_transport(bad_q);
        assert_eq!(resolver.resolve_a("example.com").await, None);
    }

    #[tokio::test]
    async fn test_lazy_dns_dedups_inflight_and_negative_caches() {
        let transport = Arc::new(MockDnsTransport {
            calls: AtomicUsize::new(0),
            override_tx_id: None,
            override_domain: None,
            answer_ip: None,
            delay: Duration::from_millis(40),
        });
        let resolver = Arc::new(LazyDnsResolver::with_transport(transport.clone()));

        let (r1, r2) = tokio::join!(
            resolver.resolve_a("unreachable.test"),
            resolver.resolve_a("unreachable.test"),
        );
        assert_eq!(r1, None);
        assert_eq!(r2, None);
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);

        // Negative-cached: subsequent lookup should not hit transport again.
        assert_eq!(resolver.resolve_a("unreachable.test").await, None);
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_lazy_dns_cancelled_leader_does_not_poison_domain() {
        let transport = Arc::new(MockDnsTransport {
            calls: AtomicUsize::new(0),
            override_tx_id: None,
            override_domain: None,
            answer_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            delay: Duration::from_millis(100),
        });
        let resolver = Arc::new(LazyDnsResolver::with_transport(transport.clone()));

        let r_clone = Arc::clone(&resolver);
        let leader = tokio::spawn(async move { r_clone.resolve_a("cancelled.test").await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        leader.abort();
        let _ = leader.await;

        // A subsequent lookup for the same domain must succeed instead of hanging/failing forever.
        assert_eq!(
            resolver.resolve_a("cancelled.test").await,
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
    }
}
