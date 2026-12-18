use crate::dns::{
    parse_qname, DNS_CLASS_IN, DNS_COMPRESSION_MASK, DNS_FLAG_QR, DNS_FLAG_RD, DNS_HEADER_LEN,
    DNS_RCODE_MASK, DNS_RCODE_NOERROR, DNS_SINGLE_QUESTION_COUNT, DNS_TYPE_A, IPV4_RDATA_LEN,
};
use std::net::Ipv4Addr;

pub fn encode_dns_a_query(tx_id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(domain.len() + 20);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[DNS_FLAG_RD, 0x00]);
    pkt.extend_from_slice(&DNS_SINGLE_QUESTION_COUNT.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in domain.split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt
}

pub(super) fn decode_validated_a_record(
    resp: &[u8],
    expected_tx_id: u16,
    expected_domain: &str,
) -> Option<Ipv4Addr> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_tx_id {
        return None;
    }
    if (resp[2] & DNS_FLAG_QR) == 0 || (resp[3] & DNS_RCODE_MASK) != DNS_RCODE_NOERROR {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if qdcount == 0 || ancount == 0 {
        return None;
    }

    let (qname, off) = parse_qname(resp, DNS_HEADER_LEN)?;
    if off + 4 > resp.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
    let qclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
    if qtype != DNS_TYPE_A || qclass != DNS_CLASS_IN || !qname.eq_ignore_ascii_case(expected_domain)
    {
        return None;
    }

    decode_first_a_record(resp)
}

pub fn decode_first_a_record(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return None;
    }

    let mut off = DNS_HEADER_LEN;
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
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == usize::from(IPV4_RDATA_LEN) {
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
        if (b & DNS_COMPRESSION_MASK) == DNS_COMPRESSION_MASK {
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
