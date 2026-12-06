use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

/// Virtual DNS server IP configured on the TUN interface.
pub const VIRTUAL_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Start of the Fake-IP allocation range (`198.18.0.10` .. `198.19.255.254`).
const FAKE_IP_START: u32 = u32::from_be_bytes([198, 18, 0, 10]);
const FAKE_IP_END: u32 = u32::from_be_bytes([198, 19, 255, 254]);

/// Returns true if `ip` belongs to the RFC 2544 benchmark range `198.18.0.0/15` used for Fake-IP.
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

struct FakeIpState {
    next_ip: u32,
    max_entries: usize,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    order: VecDeque<(Ipv4Addr, String)>,
}

/// Thread-safe, bounded Fake-IP pool (`198.18.0.0/15`).
pub struct FakeIpPool {
    state: Mutex<FakeIpState>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl FakeIpPool {
    pub fn new(max_entries: usize) -> Self {
        let span = (FAKE_IP_END - FAKE_IP_START) as u64;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let start_offset = (nanos % span) as u32;
        Self {
            state: Mutex::new(FakeIpState {
                next_ip: FAKE_IP_START + start_offset,
                max_entries: max_entries.max(64),
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn touch_lru(order: &mut VecDeque<(Ipv4Addr, String)>, ip: Ipv4Addr) {
        if let Some(pos) = order.iter().position(|(i, _)| *i == ip) {
            if let Some(entry) = order.remove(pos) {
                order.push_back(entry);
            }
        }
    }

    /// Allocate (or return existing) Fake-IP for `domain`, refreshing LRU recency on hit.
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut guard = self.state.lock();
        if let Some(&ip) = guard.domain_to_ip.get(&normalized) {
            Self::touch_lru(&mut guard.order, ip);
            return ip;
        }

        if guard.order.len() >= guard.max_entries {
            if let Some((old_ip, old_domain)) = guard.order.pop_front() {
                guard.ip_to_domain.remove(&old_ip);
                guard.domain_to_ip.remove(&old_domain);
            }
        }

        let ip = Ipv4Addr::from(guard.next_ip);
        guard.next_ip = if guard.next_ip >= FAKE_IP_END {
            FAKE_IP_START
        } else {
            guard.next_ip + 1
        };

        // If the wrapped IP was still occupied, remove its stale reverse mapping.
        if let Some(prev_domain) = guard.ip_to_domain.remove(&ip) {
            guard.domain_to_ip.remove(&prev_domain);
            guard.order.retain(|(i, _)| *i != ip);
        }

        guard.domain_to_ip.insert(normalized.clone(), ip);
        guard.ip_to_domain.insert(ip, normalized.clone());
        guard.order.push_back((ip, normalized));
        ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut guard = self.state.lock();
        let domain = guard.ip_to_domain.get(&ip).cloned()?;
        Self::touch_lru(&mut guard.order, ip);
        Some(domain)
    }

    /// Resolve a destination IP if it is in the Fake-IP range.
    /// Returns `Ok(Some(domain))` for mapped Fake-IPs, `Ok(None)` for real IPs,
    /// and `Err(())` for unmapped Fake-IPs (which callers must drop).
    pub(crate) fn resolve_dst_ip(&self, ip: IpAddr) -> Result<Option<String>, ()> {
        match ip {
            IpAddr::V4(v4) if is_fake_ip(ip) => self.lookup_domain(v4).map(Some).ok_or(()),
            _ => Ok(None),
        }
    }
}

/// Minimal DNS dispatcher that responds to A/AAAA queries using `FakeIpPool`
/// and optional static local-dev host overrides.
pub struct DnsDispatcher {
    pool: std::sync::Arc<FakeIpPool>,
    local_dev_hosts: HashMap<String, Ipv4Addr>,
}

impl DnsDispatcher {
    pub fn new(
        pool: std::sync::Arc<FakeIpPool>,
        local_dev_hosts: HashMap<String, Ipv4Addr>,
    ) -> Self {
        let normalized = local_dev_hosts
            .into_iter()
            .map(|(k, v)| (k.trim_end_matches('.').to_ascii_lowercase(), v))
            .collect();
        Self {
            pool,
            local_dev_hosts: normalized,
        }
    }

    pub fn pool(&self) -> &std::sync::Arc<FakeIpPool> {
        &self.pool
    }

    /// Process a raw DNS wire-format query and build a raw DNS wire-format response.
    pub fn handle_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let tx_id = [query[0], query[1]];
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount == 0 {
            return None;
        }

        let (qname, offset) = match parse_qname(query, 12) {
            Some(parsed) => parsed,
            None => return Some(build_formerr_response(query)),
        };
        if offset + 4 > query.len() {
            return Some(build_formerr_response(query));
        }
        let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
        let qclass = u16::from_be_bytes([query[offset + 2], query[offset + 3]]);
        let question_end = offset + 4;

        let normalized = qname.trim_end_matches('.').to_ascii_lowercase();

        // Build DNS response header:
        // Flags: QR=1 (0x8000), RD copied from query (0x0100), RA=1 (0x0080), RCODE=0 (NOERROR).
        let rd_bit = query[2] & 0x01;
        let mut resp = Vec::with_capacity(question_end + 32);
        resp.extend_from_slice(&tx_id);
        resp.push(0x80 | rd_bit); // QR=1, Opcode=0, AA=0, TC=0, RD=copied
        resp.push(0x80); // RA=1, Z=0, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1

        // For A records (qtype=1, qclass=1): return static local-dev IP or allocated Fake-IP.
        // For AAAA (qtype=28) or other types: return NODATA (ANCOUNT=0) so clients use the IPv4 Fake-IP.
        if qtype == 1 && qclass == 1 && !normalized.is_empty() {
            let ip = self
                .local_dev_hosts
                .get(&normalized)
                .copied()
                .unwrap_or_else(|| self.pool.allocate(&normalized));

            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
                                                         // Echo original question bytes verbatim.
            resp.extend_from_slice(&query[12..question_end]);

            // Answer RR: pointer to QNAME at offset 12 (0xC00C)
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE = A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60s
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
            resp.extend_from_slice(&ip.octets());
        } else {
            resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
            resp.extend_from_slice(&query[12..question_end]);
        }

        Some(resp)
    }
}

fn build_formerr_response(query: &[u8]) -> Vec<u8> {
    let rd_bit = query[2] & 0x01;
    let mut resp = Vec::with_capacity(12);
    resp.extend_from_slice(&query[0..2]);
    resp.push(0x80 | rd_bit); // QR=1, RD copied
    resp.push(0x81); // RA=1, RCODE=1 (FORMERR)
    resp.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    resp
}

pub(crate) fn parse_qname(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    loop {
        if offset >= packet.len() {
            return None;
        }
        let len = packet[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        // Reject compression pointers in question section for simplicity/safety.
        if (len & 0xC0) != 0 {
            return None;
        }
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        offset += 1;
        if offset + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + len]).ok()?;
        labels.push(label);
        offset += len;
    }
    Some((labels.join("."), offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&tx_id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn test_fake_ip_allocation_and_reverse_lookup() {
        let pool = FakeIpPool::new(128);
        let ip1 = pool.allocate("nas.my-tailnet.ts.net");
        let ip2 = pool.allocate("NAS.MY-TAILNET.TS.NET.");
        let ip3 = pool.allocate("example.com");

        assert_eq!(ip1, ip2);
        assert_ne!(ip1, ip3);
        assert!(is_fake_ip(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(ip1).as_deref(),
            Some("nas.my-tailnet.ts.net")
        );
        assert_eq!(pool.lookup_domain(ip3).as_deref(), Some("example.com"));
    }

    #[test]
    fn test_dns_dispatcher_a_and_aaaa_and_local_dev() {
        let pool = Arc::new(FakeIpPool::default());
        let mut local_hosts = HashMap::new();
        local_hosts.insert("dev.local".to_string(), Ipv4Addr::new(10, 7, 0, 1));
        let dispatcher = DnsDispatcher::new(Arc::clone(&pool), local_hosts);

        // 1. Tailnet domain A query -> Fake-IP
        let q = build_dns_query(0x1234, "box.tailnet.ts.net", 1);
        let resp = dispatcher.handle_query(&q).unwrap();
        assert_eq!(&resp[0..2], &0x1234u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT=1
        let ip = Ipv4Addr::new(
            resp[resp.len() - 4],
            resp[resp.len() - 3],
            resp[resp.len() - 2],
            resp[resp.len() - 1],
        );
        assert!(is_fake_ip(IpAddr::V4(ip)));
        assert_eq!(
            pool.lookup_domain(ip).as_deref(),
            Some("box.tailnet.ts.net")
        );

        // 2. LocalDev host A query -> 10.7.0.1
        let q_dev = build_dns_query(0x5678, "dev.local", 1);
        let resp_dev = dispatcher.handle_query(&q_dev).unwrap();
        let dev_ip = Ipv4Addr::new(
            resp_dev[resp_dev.len() - 4],
            resp_dev[resp_dev.len() - 3],
            resp_dev[resp_dev.len() - 2],
            resp_dev[resp_dev.len() - 1],
        );
        assert_eq!(dev_ip, Ipv4Addr::new(10, 7, 0, 1));

        // 3. AAAA query -> NODATA (ANCOUNT=0)
        let q_aaaa = build_dns_query(0x9abc, "box.tailnet.ts.net", 28);
        let resp_aaaa = dispatcher.handle_query(&q_aaaa).unwrap();
        assert_eq!(u16::from_be_bytes([resp_aaaa[6], resp_aaaa[7]]), 0);

        // 4. >16-label ip6.arpa PTR query -> valid NODATA (not dropped)
        let ip6_arpa = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";
        let q_ptr = build_dns_query(0x4242, ip6_arpa, 12);
        let resp_ptr = dispatcher.handle_query(&q_ptr).unwrap();
        assert_eq!(resp_ptr[3] & 0x0F, 0); // NOERROR

        // 5. Malformed question (compression pointer) -> FORMERR (RCODE=1)
        let mut bad = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        bad.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let resp_bad = dispatcher.handle_query(&bad).unwrap();
        assert_eq!(resp_bad[3] & 0x0F, 1); // FORMERR
    }

    #[test]
    fn test_fake_ip_pool_lru_recency_refresh() {
        let pool = FakeIpPool::new(64);
        let first = pool.allocate("hot.example.com");
        for i in 1..64 {
            pool.allocate(&format!("d{i}.example.com"));
        }
        // Touch `hot.example.com` so it becomes most-recently-used.
        assert_eq!(
            pool.lookup_domain(first).as_deref(),
            Some("hot.example.com")
        );
        // Allocate one more domain: should evict `d1`, NOT `hot.example.com`.
        pool.allocate("new.example.com");
        assert_eq!(
            pool.lookup_domain(first).as_deref(),
            Some("hot.example.com")
        );
    }
}
