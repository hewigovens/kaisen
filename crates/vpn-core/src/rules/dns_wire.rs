use crate::dns::parse_qname;
use std::net::Ipv4Addr;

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
pub(super) fn decode_validated_a_record(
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

    let (qname, off) = parse_qname(resp, 12)?;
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
