use super::{is_fake_ip, DnsDispatcher, FakeIpPool};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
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
