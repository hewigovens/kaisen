use crate::config::{setting, DIAL_TIMEOUT};
use kaisen_proxy::DohClient;
use kaisen_vpn_core::rules::{decode_first_a_record, encode_dns_a_query, DnsTransport};

const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";

#[tokio::test]
#[ignore = "live: needs network access, run with --ignored"]
async fn resolves_a_record() {
    kaisen_proxy::ensure_crypto_provider();
    let url = setting("KAISEN_DOH_URL").unwrap_or_else(|| DEFAULT_DOH_URL.to_string());
    let doh = DohClient::new(&url, None).unwrap();
    for txid in [0x4b53u16, 0x4b54] {
        let query = encode_dns_a_query(txid, "example.com");
        let answer = tokio::time::timeout(DIAL_TIMEOUT, doh.query(&query))
            .await
            .expect("DoH query timed out")
            .expect("DoH query failed");
        assert!(decode_first_a_record(&answer).is_some(), "no A record");
    }
}
