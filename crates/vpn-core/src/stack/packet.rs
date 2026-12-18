use crate::dns::{parse_qname, DnsDispatcher, DNS_HEADER_LEN, VIRTUAL_DNS_IP};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) const IPV4_HEADER_LEN: usize = 20;
pub(super) const IPV6_HEADER_LEN: usize = 40;
pub(super) const UDP_HEADER_LEN: usize = 8;
const IPV4_VERSION_IHL: u8 = 0x45;
const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const IPV6_VERSION_BYTE: u8 = 0x60;
const IP_PROTO_UDP: u8 = 17;
const DEFAULT_TTL: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct TcpFlowKey {
    pub(super) src_ip: IpAddr,
    pub(super) src_port: u16,
    pub(super) dst_ip: IpAddr,
    pub(super) dst_port: u16,
}

struct IpView<'a> {
    src: IpAddr,
    dst: IpAddr,
    protocol: IpProtocol,
    payload: &'a [u8],
    is_fragment: bool,
}

impl<'a> IpView<'a> {
    fn parse(pkt: &'a [u8]) -> Option<Self> {
        match pkt.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(pkt).ok()?;
                Some(Self {
                    src: IpAddr::V4(ip.src_addr()),
                    dst: IpAddr::V4(ip.dst_addr()),
                    protocol: ip.next_header(),
                    payload: ip.payload(),
                    is_fragment: ip.frag_offset() != 0 || ip.more_frags(),
                })
            }
            6 => {
                let ip = Ipv6Packet::new_checked(pkt).ok()?;
                Some(Self {
                    src: IpAddr::V6(ip.src_addr()),
                    dst: IpAddr::V6(ip.dst_addr()),
                    protocol: ip.next_header(),
                    payload: ip.payload(),
                    is_fragment: false,
                })
            }
            _ => None,
        }
    }

    fn flow(&self, src_port: u16, dst_port: u16) -> TcpFlowKey {
        TcpFlowKey {
            src_ip: self.src,
            src_port,
            dst_ip: self.dst,
            dst_port,
        }
    }
}

pub(super) fn parse_tcp_syn(pkt: &[u8]) -> Option<TcpFlowKey> {
    let ip = IpView::parse(pkt)?;
    if ip.protocol != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload).ok()?;
    (tcp.syn() && !tcp.ack()).then(|| ip.flow(tcp.src_port(), tcp.dst_port()))
}

const LOCALHOST_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const LOCALHOST_TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
const TUNNEL_PRIMARY_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

// Reflects {198.18.0.1, 10.7.0.2} <-> 10.7.0.1 so on-device developer tools reach local services
// through a real peer (iOS lockdownd rejects 127.0.0.1 with early EOF). Swapping IPv4 src/dst
// preserves the 1's-complement IPv4 and L4 checksums, so nothing else needs rewriting.
pub fn try_reflect_localhost_packet(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.first()? >> 4 != 4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(pkt).ok()?;
    let src = ip.src_addr();
    let dst = ip.dst_addr();
    let is_localhost_pair = (dst == LOCALHOST_PEER_IP
        && (src == TUNNEL_PRIMARY_IP || src == LOCALHOST_TUNNEL_IP))
        || (src == LOCALHOST_PEER_IP && (dst == TUNNEL_PRIMARY_IP || dst == LOCALHOST_TUNNEL_IP));
    if !is_localhost_pair {
        return None;
    }

    let mut reflected = pkt.to_vec();
    let mut out = Ipv4Packet::new_unchecked(&mut reflected);
    out.set_src_addr(dst);
    out.set_dst_addr(src);
    Some(reflected)
}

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

    let domain = parse_qname(udp.payload(), DNS_HEADER_LEN)
        .map(|(name, _)| name)
        .filter(|name| !name.is_empty());
    let dns_resp = dns.handle_query(udp.payload())?;
    let src_ip = ip.src_addr();
    let src_port = udp.src_port();

    Some((
        build_ipv4_udp_packet(dst_ip, 53, src_ip, src_port, &dns_resp),
        domain,
    ))
}

pub(super) fn parse_udp_packet(pkt: &[u8]) -> Option<(TcpFlowKey, &[u8])> {
    let ip = IpView::parse(pkt)?;
    if ip.protocol != IpProtocol::Udp || ip.is_fragment {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload).ok()?;
    Some((ip.flow(udp.src_port(), udp.dst_port()), udp.payload()))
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
            if IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len() > u16::MAX as usize {
                return None;
            }
            Some(build_ipv4_udp_packet(s, src_port, d, dst_port, payload))
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            if UDP_HEADER_LEN + payload.len() > u16::MAX as usize {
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

pub(super) fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
    let total_len = IPV4_HEADER_LEN as u16 + udp_len;
    let mut buf = vec![0u8; total_len as usize];

    buf[0] = IPV4_VERSION_IHL;
    buf[1] = 0x00;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes());
    buf[6..8].copy_from_slice(&IPV4_DONT_FRAGMENT.to_be_bytes());
    buf[8] = DEFAULT_TTL;
    buf[9] = IP_PROTO_UDP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = !fold_checksum(sum_be_words(0, &buf[..IPV4_HEADER_LEN]));
    buf[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
    buf[28..].copy_from_slice(payload);

    let udp_cksum = udp_checksum(&src_ip.octets(), &dst_ip.octets(), &buf[IPV4_HEADER_LEN..]);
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
    let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
    let mut buf = vec![0u8; IPV6_HEADER_LEN + udp_len as usize];

    buf[0] = IPV6_VERSION_BYTE;
    buf[4..6].copy_from_slice(&udp_len.to_be_bytes());
    buf[6] = IP_PROTO_UDP;
    buf[7] = DEFAULT_TTL;
    buf[8..24].copy_from_slice(&src_ip.octets());
    buf[24..40].copy_from_slice(&dst_ip.octets());

    buf[40..42].copy_from_slice(&src_port.to_be_bytes());
    buf[42..44].copy_from_slice(&dst_port.to_be_bytes());
    buf[44..46].copy_from_slice(&udp_len.to_be_bytes());
    buf[48..].copy_from_slice(payload);

    let udp_cksum = udp_checksum(&src_ip.octets(), &dst_ip.octets(), &buf[IPV6_HEADER_LEN..]);
    buf[46..48].copy_from_slice(&udp_cksum.to_be_bytes());

    buf
}

fn sum_be_words(mut sum: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<2>();
    for &word in words {
        sum += u32::from(u16::from_be_bytes(word));
    }
    if let Some(&last) = tail.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn udp_checksum(src: &[u8], dst: &[u8], udp_segment: &[u8]) -> u16 {
    let pseudo_header = sum_be_words(sum_be_words(0, src), dst)
        + u32::from(IP_PROTO_UDP)
        + udp_segment.len() as u32;
    match !fold_checksum(sum_be_words(pseudo_header, udp_segment)) {
        // RFC 768 / RFC 8200: a computed zero UDP checksum is sent as 0xFFFF (0 means no checksum).
        0 => 0xFFFF,
        checksum => checksum,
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

        let (reply_pkt, domain) =
            try_handle_dns_udp_packet_with_domain(&raw_ip_pkt, &dns).expect("expected DNS reply");
        assert_eq!(domain.as_deref(), Some("router.tailnet.ts.net"));
        let reply_ip = Ipv4Packet::new_checked(&reply_pkt).unwrap();
        assert_eq!(reply_ip.src_addr(), VIRTUAL_DNS_IP);
        assert_eq!(reply_ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 1));
        let reply_udp = UdpPacket::new_checked(reply_ip.payload()).unwrap();
        assert_eq!(reply_udp.src_port(), 53);
        assert_eq!(reply_udp.dst_port(), 54321);
        assert_eq!(&reply_udp.payload()[..2], &0xBEEFu16.to_be_bytes());
    }

    #[test]
    fn test_localhost_l3_packet_reflection() {
        for local_src in [TUNNEL_PRIMARY_IP, LOCALHOST_TUNNEL_IP] {
            let raw =
                build_ipv4_udp_packet(local_src, 51000, LOCALHOST_PEER_IP, 62078, b"rsd-quic");

            let reflected = try_reflect_localhost_packet(&raw).expect("expected reflection");
            let ip = Ipv4Packet::new_checked(&reflected).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.src_addr(), LOCALHOST_PEER_IP);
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

        let other = build_ipv4_udp_packet(
            TUNNEL_PRIMARY_IP,
            51000,
            Ipv4Addr::new(10, 7, 0, 3),
            8080,
            b"dev",
        );
        assert!(try_reflect_localhost_packet(&other).is_none());
    }

    #[test]
    fn test_ipv6_udp_packet_round_trips_with_valid_checksum() {
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let raw = build_ip_udp_packet(IpAddr::V6(src), 40000, IpAddr::V6(dst), 443, b"quic!")
            .expect("expected IPv6 packet");

        let ip = Ipv6Packet::new_checked(&raw).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(&IpAddress::Ipv6(src), &IpAddress::Ipv6(dst)));

        let (flow, payload) = parse_udp_packet(&raw).expect("expected UDP flow");
        assert_eq!((flow.src_ip, flow.src_port), (IpAddr::V6(src), 40000));
        assert_eq!((flow.dst_ip, flow.dst_port), (IpAddr::V6(dst), 443));
        assert_eq!(payload, b"quic!");
    }
}
