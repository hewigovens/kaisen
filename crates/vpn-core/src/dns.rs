use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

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
    state: RwLock<FakeIpState>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl FakeIpPool {
    pub fn new(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(FakeIpState {
                next_ip: FAKE_IP_START,
                max_entries: max_entries.max(64),
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Allocate (or return existing) Fake-IP for `domain`.
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        {
            let guard = self.state.read();
            if let Some(&ip) = guard.domain_to_ip.get(&normalized) {
                return ip;
            }
        }

        let mut guard = self.state.write();
        if let Some(&ip) = guard.domain_to_ip.get(&normalized) {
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
        }

        guard.domain_to_ip.insert(normalized.clone(), ip);
        guard.ip_to_domain.insert(ip, normalized.clone());
        guard.order.push_back((ip, normalized));
        ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        self.state.read().ip_to_domain.get(&ip).cloned()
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

        let (qname, offset) = parse_qname(query, 12)?;
        if offset + 4 > query.len() {
            return None;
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

fn parse_qname(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumps = 0;
    loop {
        if offset >= packet.len() || jumps > 16 {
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
        offset += 1;
        if offset + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + len]).ok()?;
        labels.push(label);
        offset += len;
        jumps += 1;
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
    }
}
