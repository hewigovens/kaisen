use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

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
