use crate::dns::{DnsDispatcher, VIRTUAL_DNS_IP};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct TcpFlowKey {
    pub(super) src_ip: IpAddr,
    pub(super) src_port: u16,
    pub(super) dst_ip: IpAddr,
    pub(super) dst_port: u16,
}

/// Inspect an incoming raw IPv4/IPv6 packet for a TCP SYN (new connection).
pub(super) fn parse_tcp_syn(pkt: &[u8]) -> Option<TcpFlowKey> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.syn() && !tcp.ack() {
                return Some(TcpFlowKey {
                    src_ip: IpAddr::V4(ip.src_addr()),
                    src_port: tcp.src_port(),
                    dst_ip: IpAddr::V4(ip.dst_addr()),
                    dst_port: tcp.dst_port(),
                });
            }
            None
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.syn() && !tcp.ack() {
                return Some(TcpFlowKey {
                    src_ip: IpAddr::V6(ip.src_addr()),
                    src_port: tcp.src_port(),
                    dst_ip: IpAddr::V6(ip.dst_addr()),
                    dst_port: tcp.dst_port(),
                });
            }
            None
        }
        _ => None,
    }
}

/// Intercept UDP/53 packets destined for `VIRTUAL_DNS_IP` and craft a raw IPv4+UDP DNS response.
pub fn try_handle_dns_udp_packet(pkt: &[u8], dns: &DnsDispatcher) -> Option<Vec<u8>> {
    try_handle_dns_udp_packet_with_domain(pkt, dns).map(|(resp, _)| resp)
}

/// Same as `try_handle_dns_udp_packet`, also returning the queried domain name if parseable.
pub fn try_handle_dns_udp_packet_with_domain(
    pkt: &[u8],
    dns: &DnsDispatcher,
) -> Option<(Vec<u8>, Option<String>)> {
    if pkt.first()? >> 4 != 4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(pkt).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let dst_ip = ip.dst_addr();
    if dst_ip != VIRTUAL_DNS_IP {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.dst_port() != 53 {
        return None;
    }

    let domain = parse_dns_qname(udp.payload());
    let dns_resp = dns.handle_query(udp.payload())?;
    let src_ip = ip.src_addr();
    let src_port = udp.src_port();

    Some((
        build_ipv4_udp_packet(dst_ip, 53, src_ip, src_port, &dns_resp),
        domain,
    ))
}

fn parse_dns_qname(dns_payload: &[u8]) -> Option<String> {
    if dns_payload.len() < 13 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < dns_payload.len() {
        let len = dns_payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > dns_payload.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&dns_payload[pos..pos + len]).ok()?);
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

pub(super) fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut buf = vec![0u8; total_len as usize];

    buf[0] = 0x45;
    buf[1] = 0x00;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = 17;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
    buf[28..].copy_from_slice(payload);

    let udp_cksum = udp_ipv4_checksum(src_ip, dst_ip, &buf[20..]);
    buf[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    buf
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for &[a, b] in chunks {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    let src_octets = src.octets();
    for &[a, b] in src_octets.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    let dst_octets = dst.octets();
    for &[a, b] in dst_octets.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    sum += 17u32;
    sum += udp_segment.len() as u32;

    let (chunks, rem) = udp_segment.as_chunks::<2>();
    for &[a, b] in chunks {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xFFFF
    } else {
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::FakeIpPool;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn test_dns_udp_packet_interception() {
        let pool = Arc::new(FakeIpPool::default());
        let dns = DnsDispatcher::new(Arc::clone(&pool), HashMap::new());

        let mut dns_query = Vec::new();
        dns_query.extend_from_slice(&0xBEEFu16.to_be_bytes());
        dns_query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in ["router", "tailnet", "ts", "net"] {
            dns_query.push(label.len() as u8);
            dns_query.extend_from_slice(label.as_bytes());
        }
        dns_query.push(0);
        dns_query.extend_from_slice(&1u16.to_be_bytes());
        dns_query.extend_from_slice(&1u16.to_be_bytes());

        let raw_ip_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            54321,
            VIRTUAL_DNS_IP,
            53,
            &dns_query,
        );

        let reply_pkt = try_handle_dns_udp_packet(&raw_ip_pkt, &dns).expect("expected DNS reply");
        let reply_ip = Ipv4Packet::new_checked(&reply_pkt).unwrap();
        assert_eq!(reply_ip.src_addr(), VIRTUAL_DNS_IP);
        assert_eq!(reply_ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 1));
        let reply_udp = UdpPacket::new_checked(reply_ip.payload()).unwrap();
        assert_eq!(reply_udp.src_port(), 53);
        assert_eq!(reply_udp.dst_port(), 54321);
        assert_eq!(&reply_udp.payload()[..2], &0xBEEFu16.to_be_bytes());
    }
}
