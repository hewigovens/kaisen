use crate::dns::{DnsDispatcher, VIRTUAL_DNS_IP};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

const LOCAL_DEV_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const LOCAL_DEV_TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
const TUNNEL_PRIMARY_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Fast-path L3 reflector for LocalDevVPN parity (`{198.18.0.1, 10.7.0.2} <-> 10.7.0.1`).
///
/// Swapping source and destination IPv4 addresses preserves 1's-complement
/// checksums for both the IPv4 header and any TCP/UDP/QUIC/ICMP payload,
/// allowing iOS SideStore / AltStore / StikDebug / CoreDevice RSD traffic to
/// loop back through the `utun` interface as a real peer (`10.7.0.1`) instead
/// of `127.0.0.1` (which iOS `lockdownd` rejects with early EOF).
pub fn try_reflect_local_dev_packet(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.first()? >> 4 != 4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(pkt).ok()?;
    let src = ip.src_addr();
    let dst = ip.dst_addr();
    let is_local_dev_pair = (dst == LOCAL_DEV_PEER_IP
        && (src == TUNNEL_PRIMARY_IP || src == LOCAL_DEV_TUNNEL_IP))
        || (src == LOCAL_DEV_PEER_IP && (dst == TUNNEL_PRIMARY_IP || dst == LOCAL_DEV_TUNNEL_IP));
    if !is_local_dev_pair {
        return None;
    }

    let mut reflected = pkt.to_vec();
    let mut out = Ipv4Packet::new_unchecked(&mut reflected);
    out.set_src_addr(dst);
    out.set_dst_addr(src);
    Some(reflected)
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

/// Inspect an incoming raw IPv4/IPv6 packet for a UDP datagram.
pub(super) fn parse_udp_packet(pkt: &[u8]) -> Option<(TcpFlowKey, &[u8])> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp || ip.frag_offset() != 0 || ip.more_frags() {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            Some((
                TcpFlowKey {
                    src_ip: IpAddr::V4(ip.src_addr()),
                    src_port: udp.src_port(),
                    dst_ip: IpAddr::V4(ip.dst_addr()),
                    dst_port: udp.dst_port(),
                },
                udp.payload(),
            ))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            Some((
                TcpFlowKey {
                    src_ip: IpAddr::V6(ip.src_addr()),
                    src_port: udp.src_port(),
                    dst_ip: IpAddr::V6(ip.dst_addr()),
                    dst_port: udp.dst_port(),
                },
                udp.payload(),
            ))
        }
        _ => None,
    }
}

pub(super) fn build_ip_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            if 28 + payload.len() > u16::MAX as usize {
                return None;
            }
            Some(build_ipv4_udp_packet(s, src_port, d, dst_port, payload))
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            if 8 + payload.len() > u16::MAX as usize {
                return None;
            }
            Some(build_ipv6_udp_packet(s, src_port, d, dst_port, payload))
        }
        _ => None,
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

fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut buf = vec![0u8; 40 + udp_len as usize];

    buf[0] = 0x60;
    buf[4..6].copy_from_slice(&udp_len.to_be_bytes());
    buf[6] = 17; // Next Header: UDP
    buf[7] = 64; // Hop Limit
    buf[8..24].copy_from_slice(&src_ip.octets());
    buf[24..40].copy_from_slice(&dst_ip.octets());

    buf[40..42].copy_from_slice(&src_port.to_be_bytes());
    buf[42..44].copy_from_slice(&dst_port.to_be_bytes());
    buf[44..46].copy_from_slice(&udp_len.to_be_bytes());
    buf[48..].copy_from_slice(payload);

    let udp_cksum = udp_ipv6_checksum(src_ip, dst_ip, &buf[40..]);
    buf[46..48].copy_from_slice(&udp_cksum.to_be_bytes());

    buf
}

fn udp_ipv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for &[a, b] in src.octets().as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    for &[a, b] in dst.octets().as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    sum += udp_segment.len() as u32;
    sum += 17u32;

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

    #[test]
    fn test_local_dev_l3_packet_reflection() {
        for local_src in [TUNNEL_PRIMARY_IP, LOCAL_DEV_TUNNEL_IP] {
            let raw =
                build_ipv4_udp_packet(local_src, 51000, LOCAL_DEV_PEER_IP, 62078, b"rsd-quic");

            let reflected = try_reflect_local_dev_packet(&raw).expect("expected reflection");
            let ip = Ipv4Packet::new_checked(&reflected).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.src_addr(), LOCAL_DEV_PEER_IP);
            assert_eq!(ip.dst_addr(), local_src);

            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            assert!(udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ));
            assert_eq!(udp.src_port(), 51000);
            assert_eq!(udp.dst_port(), 62078);
            assert_eq!(udp.payload(), b"rsd-quic");
        }

        // Non-pair 10.7.0.x traffic must NOT be reflected (handled by LocalDevOutbound).
        let other = build_ipv4_udp_packet(
            TUNNEL_PRIMARY_IP,
            51000,
            Ipv4Addr::new(10, 7, 0, 3),
            8080,
            b"dev",
        );
        assert!(try_reflect_local_dev_packet(&other).is_none());
    }
}
