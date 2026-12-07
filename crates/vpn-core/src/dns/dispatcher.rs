use super::fake_ip::FakeIpPool;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// Virtual DNS server IP configured on the TUN interface.
pub const VIRTUAL_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
/// Short, so a Fake-IP that gets recycled is not kept by clients for long.
const ANSWER_TTL_SECS: u32 = 60;

/// Minimal DNS dispatcher that responds to A/AAAA queries using `FakeIpPool`
/// and optional static local-dev host overrides.
pub struct DnsDispatcher {
    pool: Arc<FakeIpPool>,
    local_dev_hosts: HashMap<String, Ipv4Addr>,
}

impl DnsDispatcher {
    pub fn new(pool: Arc<FakeIpPool>, local_dev_hosts: HashMap<String, Ipv4Addr>) -> Self {
        let normalized = local_dev_hosts
            .into_iter()
            .map(|(k, v)| (k.trim_end_matches('.').to_ascii_lowercase(), v))
            .collect();
        Self {
            pool,
            local_dev_hosts: normalized,
        }
    }

    pub fn pool(&self) -> &Arc<FakeIpPool> {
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

        // Only A queries are answered, from the local-dev hosts or a Fake-IP. AAAA and other
        // types get NODATA so clients fall back to the IPv4 Fake-IP.
        let answer = (qtype == TYPE_A && qclass == CLASS_IN && !normalized.is_empty()).then(|| {
            self.local_dev_hosts
                .get(&normalized)
                .copied()
                .unwrap_or_else(|| self.pool.allocate(&normalized))
        });

        let rd_bit = query[2] & 0x01;
        let mut resp = Vec::with_capacity(question_end + 32);
        resp.extend_from_slice(&tx_id);
        resp.push(0x80 | rd_bit); // QR=1, Opcode=0, AA=0, TC=0, RD copied from the query
        resp.push(0x80); // RA=1, Z=0, RCODE=0 (NOERROR)
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        resp.extend_from_slice(&query[12..question_end]);

        if let Some(ip) = answer {
            resp.extend_from_slice(&[0xC0, 0x0C]); // NAME: pointer to the question's QNAME
            resp.extend_from_slice(&TYPE_A.to_be_bytes());
            resp.extend_from_slice(&CLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ANSWER_TTL_SECS.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&ip.octets());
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
