use super::dns_wire::{decode_validated_a_record, encode_dns_a_query};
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

/// Outcome of a lookup: `None` until it finishes, then the address or `None` for a failure.
type LookupResult = Option<Option<IpAddr>>;

#[derive(Default)]
struct DnsCacheState {
    entries: HashMap<String, (Option<IpAddr>, Instant)>,
    order: VecDeque<String>,
    in_flight: HashMap<String, watch::Receiver<LookupResult>>,
}

impl DnsCacheState {
    /// Caches a result (failures only briefly), evicting the oldest entry when full.
    fn store(&mut self, key: String, resolved: Option<IpAddr>) {
        let ttl = if resolved.is_some() {
            CACHE_TTL
        } else {
            NEGATIVE_CACHE_TTL
        };
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else if self.order.len() >= CACHE_MAX_ENTRIES {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
        self.entries
            .insert(key.clone(), (resolved, Instant::now() + ttl));
        self.order.push_back(key);
    }
}

/// How a caller takes part in a lookup: served from cache, waiting on another caller's query,
/// or running the query itself.
enum LookupRole {
    Hit(Option<IpAddr>),
    Wait(watch::Receiver<LookupResult>),
    Lead(watch::Sender<LookupResult>),
}

/// Clears the in-flight marker when the leading lookup ends, including when its future is
/// cancelled mid-query, so the domain is never left permanently "in flight".
struct InFlightGuard<'a> {
    cache: &'a Mutex<DnsCacheState>,
    key: String,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.cache.lock().in_flight.remove(&self.key);
    }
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
            cache: Mutex::default(),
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
        let leader_tx = match self.join_lookup(&key) {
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
        let in_flight_guard = InFlightGuard {
            cache: &self.cache,
            key: key.clone(),
        };

        let tx_id = self.next_tx_id();
        let wire_query = encode_dns_a_query(tx_id, &key);
        let resolved = match self.transport.query(&wire_query).await {
            Ok(resp) => decode_validated_a_record(&resp, tx_id, &key).map(IpAddr::V4),
            Err(_) => None,
        };

        self.cache.lock().store(key, resolved);
        drop(in_flight_guard);
        let _ = leader_tx.send(Some(resolved));
        resolved
    }

    fn join_lookup(&self, key: &str) -> LookupRole {
        let now = Instant::now();
        let mut guard = self.cache.lock();
        if let Some(&(cached, _)) = guard.entries.get(key).filter(|(_, exp)| now < *exp) {
            LookupRole::Hit(cached)
        } else if let Some(rx) = guard.in_flight.get(key) {
            LookupRole::Wait(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            guard.in_flight.insert(key.to_string(), rx);
            LookupRole::Lead(tx)
        }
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
