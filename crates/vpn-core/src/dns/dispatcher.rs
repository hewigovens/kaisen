use super::fake_ip::FakeIpPool;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

pub const VIRTUAL_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

pub(crate) const DNS_HEADER_LEN: usize = 12;
pub(crate) const DNS_TYPE_A: u16 = 1;
pub(crate) const DNS_CLASS_IN: u16 = 1;
pub(crate) const DNS_FLAG_QR: u8 = 0x80;
pub(crate) const DNS_FLAG_RD: u8 = 0x01;
pub(crate) const DNS_FLAG_RA: u8 = 0x80;
pub(crate) const DNS_RCODE_MASK: u8 = 0x0F;
pub(crate) const DNS_RCODE_NOERROR: u8 = 0;
pub(crate) const DNS_RCODE_FORMERR: u8 = 1;
pub(crate) const DNS_COMPRESSION_MASK: u8 = 0xC0;
pub(crate) const DNS_QNAME_POINTER: [u8; 2] = [0xC0, DNS_HEADER_LEN as u8];
pub(crate) const IPV4_RDATA_LEN: u16 = 4;
pub(crate) const DNS_SINGLE_QUESTION_COUNT: u16 = 1;
// Short, so a Fake-IP that gets recycled is not kept by clients for long.
const ANSWER_TTL_SECS: u32 = 60;

pub struct DnsDispatcher {
    pool: Arc<FakeIpPool>,
    local_hosts: HashMap<String, Ipv4Addr>,
}

impl DnsDispatcher {
    pub fn new(pool: Arc<FakeIpPool>, local_hosts: HashMap<String, Ipv4Addr>) -> Self {
        let normalized = local_hosts
            .into_iter()
            .map(|(k, v)| (k.trim_end_matches('.').to_ascii_lowercase(), v))
            .collect();
        Self {
            pool,
            local_hosts: normalized,
        }
    }

    pub fn pool(&self) -> &Arc<FakeIpPool> {
        &self.pool
    }

    pub fn handle_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < DNS_HEADER_LEN {
            return None;
        }
        let tx_id = [query[0], query[1]];
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount == 0 {
            return None;
        }

        let (qname, offset) = match parse_qname(query, DNS_HEADER_LEN) {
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

        // AAAA and other non-A queries get NODATA so clients fall back to the IPv4 Fake-IP.
        let answer = (qtype == DNS_TYPE_A && qclass == DNS_CLASS_IN && !normalized.is_empty())
            .then(|| {
                self.local_hosts
                    .get(&normalized)
                    .copied()
                    .unwrap_or_else(|| self.pool.allocate(&normalized))
            });

        let rd_bit = query[2] & DNS_FLAG_RD;
        let mut resp = Vec::with_capacity(question_end + 32);
        resp.extend_from_slice(&tx_id);
        resp.push(DNS_FLAG_QR | rd_bit);
        resp.push(DNS_FLAG_RA | DNS_RCODE_NOERROR);
        resp.extend_from_slice(&DNS_SINGLE_QUESTION_COUNT.to_be_bytes());
        resp.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&query[DNS_HEADER_LEN..question_end]);

        if let Some(ip) = answer {
            resp.extend_from_slice(&DNS_QNAME_POINTER);
            resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ANSWER_TTL_SECS.to_be_bytes());
            resp.extend_from_slice(&IPV4_RDATA_LEN.to_be_bytes());
            resp.extend_from_slice(&ip.octets());
        }

        Some(resp)
    }
}

fn build_formerr_response(query: &[u8]) -> Vec<u8> {
    let rd_bit = query[2] & DNS_FLAG_RD;
    let mut resp = Vec::with_capacity(DNS_HEADER_LEN);
    resp.extend_from_slice(&query[0..2]);
    resp.push(DNS_FLAG_QR | rd_bit);
    resp.push(DNS_FLAG_RA | DNS_RCODE_FORMERR);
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
        if (len & DNS_COMPRESSION_MASK as usize) != 0 {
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
