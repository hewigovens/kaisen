mod dispatcher;
mod fake_ip;
#[cfg(test)]
mod tests;

pub(crate) use dispatcher::{
    parse_qname, DNS_CLASS_IN, DNS_COMPRESSION_MASK, DNS_FLAG_QR, DNS_FLAG_RD, DNS_HEADER_LEN,
    DNS_RCODE_MASK, DNS_RCODE_NOERROR, DNS_SINGLE_QUESTION_COUNT, DNS_TYPE_A, IPV4_RDATA_LEN,
};
pub use dispatcher::{DnsDispatcher, VIRTUAL_DNS_IP};
#[cfg(test)]
pub(crate) use dispatcher::{DNS_FLAG_RA, DNS_QNAME_POINTER};
pub use fake_ip::{is_fake_ip, FakeIpPool};
